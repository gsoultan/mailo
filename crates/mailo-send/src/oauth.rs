//! OAuth access tokens, fetched once and reused until they expire.

use std::cell::{Cell, RefCell};
use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio::sync::Semaphore;
use kinetio::time::timeout;

use crate::{Error, Retryable};

/// An access token as the login service returned it.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    /// The token.
    pub access: String,
    /// How long it is valid from now (`expires_in`). `None` for a token
    /// that does not expire.
    pub expires_in: Option<Duration>,
}

impl Token {
    /// A token valid for `expires_in`.
    pub fn new(access: impl Into<String>, expires_in: Duration) -> Token {
        Token { access: access.into(), expires_in: Some(expires_in) }
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print secrets.
        f.debug_struct("Token").field("expires_in", &self.expires_in).finish_non_exhaustive()
    }
}

/// Why there is no token. Everyone who waited for the same refresh gets the
/// same error, so it can be cloned.
#[derive(Debug, Clone)]
pub struct TokenError(Arc<Error>);

impl TokenError {
    /// Wrap the refresh's own error.
    pub fn new(e: Error) -> TokenError {
        TokenError(Arc::new(e))
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot get an access token: {}", self.0)
    }
}

impl StdError for TokenError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&*self.0)
    }
}

impl Retryable for TokenError {
    fn is_retryable(&self) -> bool {
        self.0.is_retryable()
    }
    fn retry_after(&self) -> Option<Duration> {
        self.0.retry_after()
    }
}

/// What [`TokenSource::token`] returns.
pub type TokenFuture<'a> = Pin<Box<dyn Future<Output = Result<Rc<str>, TokenError>> + 'a>>;

/// Gives access tokens to [`OAuth`]. [`TokenCache`] is the usual one.
pub trait TokenSource {
    /// A token that is valid now.
    fn token(&self) -> TokenFuture<'_>;

    /// A server refused `token`. Return true if [`token`](Self::token) will
    /// now give another one, which is then tried once.
    fn refused(&self, token: &str) -> bool {
        let _ = token;
        false
    }
}

struct Cached {
    access: Rc<str>,
    renew_at: Option<Instant>,
}

/// Keeps an access token until shortly before it expires.
///
/// Tasks that find it expired wait for one refresh between them, and share
/// its error if it fails, so a login service that is down gets one request
/// at a time. The cache stays on its core; make one per core.
///
/// ```
/// use std::time::Duration;
/// use mailo_send::{Token, TokenCache};
/// # kinetio::block_on(async {
/// let cache = TokenCache::new(async || {
///     // Ask the login service, for example with mailo-http.
///     Ok(Token::new("ya29.a0Af", Duration::from_secs(3600)))
/// });
/// assert_eq!(&*cache.get().await?, "ya29.a0Af");
/// # Ok::<(), mailo_send::TokenError>(())
/// # }).unwrap();
/// ```
pub struct TokenCache<F> {
    refresh: F,
    leeway: Duration,
    timeout: Duration,
    token: RefCell<Option<Cached>>,
    /// Held while refreshing.
    turn: Semaphore,
    /// Refreshes finished, and the error of the last one.
    done: Cell<u64>,
    failed: RefCell<Option<TokenError>>,
}

impl<F> fmt::Debug for TokenCache<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenCache")
            .field("cached", &self.token.borrow().is_some())
            .field("leeway", &self.leeway)
            .finish_non_exhaustive()
    }
}

impl<F: AsyncFn() -> Result<Token, Error>> TokenCache<F> {
    /// Get tokens from `refresh`. Its error should say whether trying again
    /// may help: [`Error::transient`] when the login service cannot be
    /// reached, [`Error::permanent`] when it says no.
    pub fn new(refresh: F) -> TokenCache<F> {
        TokenCache {
            refresh,
            leeway: Duration::from_secs(60),
            timeout: Duration::from_secs(30),
            token: RefCell::new(None),
            turn: Semaphore::new(1),
            done: Cell::new(0),
            failed: RefCell::new(None),
        }
    }

    /// Renew a token this long before it expires, so that it does not
    /// expire on its way (default 60 s). Never more than half its lifetime.
    #[must_use]
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Give one refresh this long (default 30 s).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn cached(&self) -> Option<Rc<str>> {
        let token = self.token.borrow();
        let t = token.as_ref().filter(|t| t.renew_at.is_none_or(|at| Instant::now() < at))?;
        Some(Rc::clone(&t.access))
    }

    /// A valid token: the cached one, or a new one.
    pub async fn get(&self) -> Result<Rc<str>, TokenError> {
        if let Some(t) = self.cached() {
            return Ok(t);
        }
        let before = self.done.get();
        // Never closed, so this always gets its turn. If the task that is
        // refreshing is dropped, the next one refreshes.
        let _turn = self.turn.acquire().await;
        if let Some(t) = self.cached() {
            return Ok(t);
        }
        if self.done.get() != before {
            if let Some(e) = &*self.failed.borrow() {
                return Err(e.clone());
            }
        }
        let asked = Instant::now();
        let r = match timeout(self.timeout, (self.refresh)()).await {
            Err(_) => Err(Error::transient("the token refresh timed out")),
            Ok(Ok(t)) if t.access.is_empty() => Err(Error::permanent("the login service returned an empty token")),
            Ok(r) => r,
        };
        self.done.set(self.done.get().wrapping_add(1));
        match r {
            Ok(t) => {
                let access: Rc<str> = t.access.into();
                let renew_at = t.expires_in.and_then(|d| asked.checked_add(d - self.leeway.min(d / 2)));
                *self.token.borrow_mut() = Some(Cached { access: Rc::clone(&access), renew_at });
                *self.failed.borrow_mut() = None;
                Ok(access)
            }
            Err(e) => {
                let e = TokenError::new(e);
                *self.failed.borrow_mut() = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Forget the cached token, so the next [`get`](Self::get) refreshes.
    pub fn invalidate(&self) {
        *self.token.borrow_mut() = None;
    }
}

impl<F: AsyncFn() -> Result<Token, Error>> TokenSource for TokenCache<F> {
    fn token(&self) -> TokenFuture<'_> {
        Box::pin(self.get())
    }

    fn refused(&self, token: &str) -> bool {
        // Only this token: another task may have renewed it already.
        let mut cached = self.token.borrow_mut();
        if cached.as_ref().is_some_and(|c| *c.access == *token) {
            *cached = None;
        }
        true
    }
}

/// Logs in to a mailbox with access tokens from a [`TokenSource`], over
/// SMTP, IMAP or POP3. Clones share the source.
///
/// With SMTP, give it to `mailo_smtp::Pool::with_credentials`, which asks
/// for a token each time it opens a connection. `mailo-receive` takes one
/// in its receivers. A token that a server refuses is dropped from the
/// cache and a new one tried once.
#[derive(Clone)]
pub struct OAuth {
    user: Rc<str>,
    source: Rc<dyn TokenSource>,
    bearer: bool,
}

impl fmt::Debug for OAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth").field("user", &self.user).field("bearer", &self.bearer).finish_non_exhaustive()
    }
}

impl OAuth {
    /// Log in as `user` (usually the mail address) with XOAUTH2, which
    /// Google and Microsoft use.
    pub fn new(user: &str, source: impl TokenSource + 'static) -> OAuth {
        OAuth { user: user.into(), source: Rc::new(source), bearer: false }
    }

    /// Use OAUTHBEARER (RFC 7628) instead of XOAUTH2.
    #[must_use]
    pub fn bearer(mut self) -> Self {
        self.bearer = true;
        self
    }

    /// The user.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Whether to use OAUTHBEARER.
    pub fn is_bearer(&self) -> bool {
        self.bearer
    }

    /// A token that is valid now.
    pub async fn token(&self) -> Result<Rc<str>, TokenError> {
        self.source.token().await
    }

    /// Report that a server refused `token`; see [`TokenSource::refused`].
    pub fn refused(&self, token: &str) -> bool {
        self.source.refused(token)
    }
}

#[cfg(feature = "smtp")]
impl mailo_smtp::CredentialSource for OAuth {
    fn credentials(&self) -> mailo_smtp::CredentialFuture<'_> {
        use mailo_smtp::Credentials;
        Box::pin(async {
            let token = self
                .token()
                .await
                .map_err(|e| mailo_smtp::Error::Credentials { transient: e.is_retryable(), source: Box::new(e) })?;
            let (user, token) = (self.user.to_string(), token.to_string());
            Ok(if self.bearer { Credentials::OAuthBearer { user, token } } else { Credentials::OAuth2 { user, token } })
        })
    }

    fn refused(&self, credentials: &mailo_smtp::Credentials) -> bool {
        use mailo_smtp::Credentials;
        match credentials {
            Credentials::OAuth2 { token, .. } | Credentials::OAuthBearer { token, .. } => self.source.refused(token),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinetio::time::sleep;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn one_refresh_for_everyone_until_it_expires() {
        kinetio::block_on(async {
            let calls = Rc::new(Cell::new(0));
            let n = Rc::clone(&calls);
            let c = TokenCache::new(async move || {
                n.set(n.get() + 1);
                sleep(ms(5)).await;
                Ok(Token::new(format!("t{}", n.get()), ms(200)))
            });
            let (a, b, d) = kinetio::join!(c.get(), c.get(), c.get());
            assert_eq!([&*a.unwrap(), &*b.unwrap(), &*d.unwrap()], ["t1"; 3]);
            assert_eq!(calls.get(), 1);
            // Renewed at half its life, as the leeway of 60 s is longer.
            sleep(ms(110)).await;
            assert_eq!(&*c.get().await.unwrap(), "t2");
            // A refusal of the old one leaves the new one alone.
            assert!(TokenSource::refused(&c, "t1"));
            assert_eq!(&*c.get().await.unwrap(), "t2");
            assert!(TokenSource::refused(&c, "t2"));
            assert_eq!(&*c.get().await.unwrap(), "t3");
            c.invalidate();
            assert_eq!(&*c.get().await.unwrap(), "t4");
        });
    }

    #[test]
    fn failures_are_shared_and_not_kept() {
        kinetio::block_on(async {
            let calls = Rc::new(Cell::new(0));
            let n = Rc::clone(&calls);
            let c = TokenCache::new(async move || {
                n.set(n.get() + 1);
                sleep(ms(5)).await;
                match n.get() {
                    1 => Err(Error::transient("service is down")),
                    2 => Ok(Token { access: String::new(), expires_in: None }),
                    3 => std::future::pending().await,
                    _ => Ok(Token { access: "ok".into(), expires_in: None }),
                }
            })
            .timeout(ms(20));
            let (a, b) = kinetio::join!(c.get(), c.get());
            let (a, b) = (a.unwrap_err(), b.unwrap_err());
            assert!(a.is_retryable() && b.is_retryable() && calls.get() == 1);
            assert_eq!(b.to_string(), "cannot get an access token: service is down");
            let e = c.get().await.unwrap_err();
            assert!(!e.is_retryable() && e.to_string().contains("empty"), "{e}");
            let e = c.get().await.unwrap_err();
            assert!(e.is_retryable() && e.to_string().contains("timed out"), "{e}");
            assert_eq!(&*c.get().await.unwrap(), "ok");
            assert_eq!((&*c.get().await.unwrap(), calls.get()), ("ok", 4));
        });
    }

    #[test]
    fn a_dropped_refresh_hands_over() {
        kinetio::block_on(async {
            let calls = Rc::new(Cell::new(0));
            let n = Rc::clone(&calls);
            let c = Rc::new(TokenCache::new(async move || {
                n.set(n.get() + 1);
                if n.get() == 1 { std::future::pending().await } else { Ok(Token::new("t", Duration::MAX)) }
            }));
            let first = Rc::clone(&c);
            let waiter = Rc::clone(&c);
            let (a, b) = kinetio::join!(timeout(ms(20), first.get()), waiter.get());
            assert!(a.is_err());
            assert_eq!(&*b.unwrap(), "t");
        });
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let t = Token::new("sekrit", ms(1));
        let o = OAuth::new("me@example.com", TokenCache::new(async || Ok(Token::new("sekrit", ms(1)))));
        assert!(!format!("{t:?}{o:?}").contains("sekrit"));
    }
}
