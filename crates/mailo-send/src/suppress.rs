//! Withholding mail from addresses that bounced or complained.

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error as StdError;
use std::fmt;
use std::rc::Rc;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::{Email, Envelope, Error, Outgoing, Receipt, Sender, recycle};

/// Decides whether mail to an address is withheld. [`Suppress`] asks once
/// per recipient on every send, so back it with something fast.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Suppressor {
    /// Why a lookup failed.
    type Error: StdError + Send + Sync + 'static;

    /// Whether `address` is suppressed. It arrives already passed through
    /// [`normalize_address`].
    async fn suppressed(&self, address: &str) -> Result<bool, Self::Error>;
}

impl<S: Suppressor + ?Sized> Suppressor for Arc<S> {
    type Error = S::Error;
    async fn suppressed(&self, address: &str) -> Result<bool, S::Error> {
        S::suppressed(self, address).await
    }
}

impl<S: Suppressor + ?Sized> Suppressor for Rc<S> {
    type Error = S::Error;
    async fn suppressed(&self, address: &str) -> Result<bool, S::Error> {
        S::suppressed(self, address).await
    }
}

/// An async function as a [`Suppressor`], for a list in a database:
/// `SuppressFn(async |address: &str| db.is_suppressed(address).await)`.
#[derive(Debug, Clone, Copy)]
pub struct SuppressFn<F>(pub F);

impl<F, E> Suppressor for SuppressFn<F>
where
    F: AsyncFn(&str) -> Result<bool, E>,
    E: StdError + Send + Sync + 'static,
{
    type Error = E;
    async fn suppressed(&self, address: &str) -> Result<bool, E> {
        (self.0)(address).await
    }
}

fn normalize_into(address: &str, out: &mut String) {
    let bare = mailo_addr::parse(address).map_or(address.trim(), |a| a.email);
    out.clear();
    out.extend(bare.chars().flat_map(char::to_lowercase));
}

/// The form a suppression list is keyed by: the bare address, lowercased.
/// `Alice <Alice@Example.COM>` and `alice@example.com` are one mailbox.
pub fn normalize_address(address: &str) -> String {
    let mut s = String::with_capacity(address.len());
    normalize_into(address, &mut s);
    s
}

/// Called with each recipient [`Suppress`] removes.
type OnSuppressed = Box<dyn FnMut(&str)>;

/// Removes suppressed recipients from To, Cc and Bcc before the message
/// reaches the inner sender. If the message has an [`Envelope`] with its
/// own recipients, those are the ones checked and removed. A message with nobody left fails with
/// [`Error::AllSuppressed`].
///
/// When the list cannot be read the send fails: a list that is down is not
/// evidence that an address is safe to mail. See
/// [`allow_on_error`](Self::allow_on_error).
pub struct Suppress<S, L> {
    inner: S,
    list: L,
    allow_on_error: bool,
    on_suppressed: Option<OnSuppressed>,
    key: String,
    spare: [Vec<&'static str>; 3],
}

impl<S: fmt::Debug, L> fmt::Debug for Suppress<S, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Suppress")
            .field("inner", &self.inner)
            .field("allow_on_error", &self.allow_on_error)
            .finish_non_exhaustive()
    }
}

impl<S, L> Suppress<S, L> {
    /// Check every recipient of `inner`'s messages against `list`.
    pub fn new(inner: S, list: L) -> Suppress<S, L> {
        Suppress {
            inner,
            list,
            allow_on_error: false,
            on_suppressed: None,
            key: String::new(),
            spare: Default::default(),
        }
    }

    /// Send to an address whose lookup failed, instead of failing the send.
    #[must_use]
    pub fn allow_on_error(mut self) -> Self {
        self.allow_on_error = true;
        self
    }

    /// Call `f` with each recipient removed. Without it removal is silent:
    /// a message that still has recipients succeeds.
    #[must_use]
    pub fn on_suppressed(mut self, f: impl FnMut(&str) + 'static) -> Self {
        self.on_suppressed = Some(Box::new(f));
        self
    }

    /// The wrapped sender.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S, L: Suppressor> Suppress<S, L> {
    /// Append the recipients of `from` that may be mailed to `kept`.
    async fn keep<'a>(&mut self, from: &[&'a str], kept: &mut Vec<&'a str>) -> Result<(), Error> {
        for &addr in from {
            normalize_into(addr, &mut self.key);
            match self.list.suppressed(&self.key).await {
                Ok(true) => {
                    if let Some(f) = &mut self.on_suppressed {
                        f(addr);
                    }
                }
                Ok(false) => kept.push(addr),
                Err(_) if self.allow_on_error => kept.push(addr),
                Err(e) => return Err(Error::SuppressionLookup(Box::new(e))),
            }
        }
        Ok(())
    }
}

impl<S: Sender, L: Suppressor> Sender for Suppress<S, L> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        if !m.envelope.to.is_empty() {
            let mut to: Vec<&str> = recycle(std::mem::take(&mut self.spare[0]));
            self.keep(m.envelope.to, &mut to).await?;
            // An empty envelope would mean "everyone in the headers".
            let r = if to.is_empty() {
                Err(Error::AllSuppressed)
            } else {
                self.inner.send(&Outgoing { envelope: Envelope { to: &to, ..m.envelope }, ..*m }).await
            };
            self.spare[0] = recycle(to);
            return r;
        }
        let [mut to, mut cc, mut bcc]: [Vec<&str>; 3] = std::mem::take(&mut self.spare);
        self.keep(m.email.to, &mut to).await?;
        self.keep(m.email.cc, &mut cc).await?;
        self.keep(m.bcc, &mut bcc).await?;
        let r = if m.recipients() > 0 && to.is_empty() && cc.is_empty() && bcc.is_empty() {
            Err(Error::AllSuppressed)
        } else {
            self.inner.send(&Outgoing { email: Email { to: &to, cc: &cc, ..m.email }, bcc: &bcc, ..*m }).await
        };
        self.spare = [recycle(to), recycle(cc), recycle(bcc)];
        r
    }

    async fn ping(&mut self) -> Result<(), Error> {
        self.inner.ping().await
    }
}

/// Why an address is suppressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// Delivery failed for good.
    HardBounce,
    /// The recipient reported spam. Mailing them again is what gets a
    /// sending domain blocked.
    Complaint,
    /// The recipient opted out.
    Unsubscribe,
    /// An operator's decision.
    Manual,
}

/// One suppressed address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The address, normalised when it is added.
    pub address: String,
    /// Why.
    pub reason: Reason,
    /// When, in Unix seconds; 0 if unknown.
    pub at: i64,
    /// The provider's explanation, if there is one.
    pub detail: String,
}

/// A suppression list in memory, for tests and small deployments.
///
/// It forgets on restart, and a list that forgets mails people who
/// complained. Keep the real one in durable storage, behind
/// [`Suppressor`], or save [`entries`](Self::entries) and add them back.
///
/// Share one between cores in an [`Arc`]: a bounce seen on one core must
/// stop mail from all of them.
#[derive(Debug, Default)]
pub struct SuppressionList {
    entries: RwLock<HashMap<String, Entry>>,
}

impl SuppressionList {
    /// An empty list.
    pub fn new() -> SuppressionList {
        SuppressionList::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, HashMap<String, Entry>> {
        self.entries.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, HashMap<String, Entry>> {
        self.entries.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Suppress `address` from now on.
    pub fn add(&self, address: &str, reason: Reason) {
        self.add_entry(Entry { address: address.to_owned(), reason, at: mailo_time::now(), detail: String::new() });
    }

    /// Suppress an address with full detail. Replaces an earlier entry for
    /// the same address. An empty address is ignored; returns whether the
    /// entry was stored.
    pub fn add_entry(&self, mut e: Entry) -> bool {
        e.address = normalize_address(&e.address);
        if e.address.is_empty() {
            return false;
        }
        self.write().insert(e.address.clone(), e);
        true
    }

    /// Take an address off the list, for example after it subscribes
    /// again. Returns its entry.
    pub fn remove(&self, address: &str) -> Option<Entry> {
        self.write().remove(&normalize_address(address))
    }

    /// Whether `address` is on the list.
    pub fn contains(&self, address: &str) -> bool {
        self.read().contains_key(&normalize_address(address))
    }

    /// The entry for `address`.
    pub fn get(&self, address: &str) -> Option<Entry> {
        self.read().get(&normalize_address(address)).cloned()
    }

    /// How many addresses are suppressed.
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// Whether nothing is suppressed.
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// A copy of every entry, in no particular order.
    pub fn entries(&self) -> Vec<Entry> {
        self.read().values().cloned().collect()
    }

    /// Suppress the recipients a delivery status notification says failed
    /// for good, and return how many. Soft bounces (a full mailbox, a
    /// greylisting relay) are ignored: suppressing on one cuts off a live
    /// recipient.
    ///
    /// Anyone can send a forged bounce to the address bounces go to. Feed
    /// this only reports you have tied to a message you sent.
    #[cfg(feature = "bounce")]
    pub fn record_dsn(&self, dsn: &mailo_bounce::Dsn<'_>) -> usize {
        let at = mailo_time::parse_rfc5322(dsn.arrival_date).unwrap_or(0);
        dsn.recipients()
            .filter(|r| r.class() == mailo_bounce::Class::Hard && (r.action.is_empty() || r.failed()))
            .filter(|r| {
                let mut detail = Vec::new();
                mailo_bounce::unfold(r.diagnostic, &mut detail);
                self.add_entry(Entry {
                    address: String::from_utf8_lossy(r.address).into_owned(),
                    reason: Reason::HardBounce,
                    at,
                    detail: String::from_utf8_lossy(&detail).into_owned(),
                })
            })
            .count()
    }

    /// Suppress the recipient of an abuse report (RFC 5965), and return
    /// whether it named one. A `not-spam` report is no complaint and is
    /// ignored. The warning on [`record_dsn`](Self::record_dsn) applies
    /// here too.
    #[cfg(feature = "bounce")]
    pub fn record_arf(&self, arf: &mailo_bounce::Arf<'_>) -> bool {
        let address = String::from_utf8_lossy(arf.recipient()).into_owned();
        if arf.feedback_type.eq_ignore_ascii_case(b"not-spam") || mailo_addr::parse(&address).is_err() {
            return false;
        }
        self.add_entry(Entry {
            address,
            reason: Reason::Complaint,
            at: mailo_time::now(),
            detail: String::from_utf8_lossy(arf.feedback_type).into_owned(),
        })
    }

    /// Suppress the recipient of a webhook event if it is a hard bounce or
    /// a complaint, and return whether it was. Verify the webhook's
    /// signature first.
    ///
    /// Unsubscribe events are left to the caller: they often cover one
    /// list or topic, and this list stops every message, receipts and
    /// password resets included.
    #[cfg(feature = "webhook")]
    pub fn record_event(&self, ev: &mailo_webhook::Event<'_>) -> bool {
        let text = |s: &mailo_webhook::json::Str<'_>| {
            let mut v = Vec::new();
            s.unescape_into(&mut v);
            String::from_utf8_lossy(&v).into_owned()
        };
        let (reason, detail) = match ev.kind {
            mailo_webhook::Kind::Complaint if ev.feedback_type.is_ignore_case("not-spam") => return false,
            mailo_webhook::Kind::Complaint => (Reason::Complaint, text(&ev.feedback_type)),
            _ if ev.is_hard_bounce() => (Reason::HardBounce, text(&ev.reason)),
            _ => return false,
        };
        self.add_entry(Entry { address: text(&ev.recipient), reason, at: ev.timestamp, detail })
    }
}

impl Suppressor for SuppressionList {
    type Error = Infallible;
    async fn suppressed(&self, address: &str) -> Result<bool, Infallible> {
        Ok(self.read().contains_key(address))
    }
}
