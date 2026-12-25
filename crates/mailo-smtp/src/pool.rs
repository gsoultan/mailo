//! Reusable SMTP connections for one thread.
//!
//! kinetio runs one single-threaded runtime per core, so a pool is not
//! `Send`: make one per core. Nothing here locks or uses atomics.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::rc::Rc;
use std::time::{Duration, Instant};

use kinetio::JoinSet;
use kinetio::sync::{Semaphore, SemaphorePermit};
use kinetio::time::timeout;

use crate::client::{Client, Config, Credentials, Error};

/// Pool limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolConfig {
    /// Most connections in use at once; `usize::MAX` for no limit.
    pub max_open: usize,
    /// Most idle connections kept.
    pub max_idle: usize,
    /// Close a connection idle this long. Servers commonly drop idle
    /// sessions after 5 minutes (RFC 5321 §4.5.3.2.7), so stay under that.
    pub idle_timeout: Duration,
    /// Close a connection this old, however busy.
    pub max_lifetime: Duration,
    /// Send NOOP before reusing a connection idle at least this long.
    pub ping_after: Duration,
    /// How long [`Pool::get`] waits for a connection when `max_open` are
    /// in use. Zero fails at once, with [`Error::PoolFull`].
    pub wait_timeout: Duration,
    /// Messages sent on one connection before it is replaced (many
    /// providers cap this, for example at 100).
    pub max_messages: u32,
}

impl Default for PoolConfig {
    fn default() -> Self {
        PoolConfig {
            max_open: 8,
            max_idle: 8,
            idle_timeout: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(30 * 60),
            ping_after: Duration::from_secs(15),
            wait_timeout: Duration::from_secs(30),
            max_messages: 100,
        }
    }
}

/// Counters, for metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Connections opened.
    pub opened: u64,
    /// Connections closed (expired, broken, or over a limit).
    pub closed: u64,
    /// Times an idle connection was reused.
    pub reused: u64,
    /// Idle connections that failed their NOOP check.
    pub failed_pings: u64,
    /// Times [`Pool::get`] had to wait for a connection to come back. When
    /// this grows, `max_open` is too low for the load.
    pub waits: u64,
    /// Time spent in those waits.
    pub waited: Duration,
    /// Connections idle now.
    pub idle: usize,
    /// Connections in use now.
    pub in_use: usize,
}

impl PoolStats {
    /// Connections open now, idle or in use.
    pub fn open(&self) -> usize {
        self.idle + self.in_use
    }
}

/// What [`CredentialSource::credentials`] returns.
pub type CredentialFuture<'a> = Pin<Box<dyn Future<Output = Result<Credentials, Error>> + 'a>>;

/// Gives a [`Pool`] credentials for each connection it opens, for logins
/// that expire, such as OAuth tokens. `mailo_send::OAuth` is one that
/// caches them.
pub trait CredentialSource {
    /// Credentials for a new connection. The pool gives this
    /// [`Timeouts::connect`](crate::Timeouts::connect) to finish. Use
    /// [`Error::Credentials`] when there are none.
    fn credentials(&self) -> CredentialFuture<'_>;

    /// The server refused `credentials` for good. Return true if
    /// [`credentials`](Self::credentials) will now give different ones; the
    /// pool then tries once more.
    fn refused(&self, credentials: &Credentials) -> bool {
        let _ = credentials;
        false
    }
}

struct Idle {
    client: Client,
    born: Instant,
    since: Instant,
    sent: u32,
}

struct Inner {
    cfg: Config,
    source: Option<Box<dyn CredentialSource>>,
    limits: PoolConfig,
    slots: Semaphore,
    idle: RefCell<Vec<Idle>>,
    stats: Cell<PoolStats>,
}

impl Inner {
    async fn connect(&self) -> Result<Client, Error> {
        let Some(source) = &self.source else { return Client::connect(&self.cfg).await };
        let limit = self.cfg.timeouts.connect;
        let mut again = true;
        loop {
            let cred = timeout(limit, source.credentials())
                .await
                .map_err(|_| Error::Timeout("fetching credentials"))??;
            match Client::connect_as(&self.cfg, Some(&cred)).await {
                Err(Error::Rejected { step: "AUTH", code, .. })
                    if again && (500..600).contains(&code) && source.refused(&cred) =>
                {
                    again = false;
                }
                r => return r,
            }
        }
    }

    fn bump(&self, f: impl FnOnce(&mut PoolStats)) {
        let mut s = self.stats.get();
        f(&mut s);
        self.stats.set(s);
    }
}

/// A pool of connections to one server. Cheap to clone (all clones share
/// the connections).
#[derive(Clone)]
pub struct Pool {
    inner: Rc<Inner>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool").field("host", &self.inner.cfg.host).field("stats", &self.stats()).finish_non_exhaustive()
    }
}

impl Pool {
    /// A pool for `cfg`. Opens nothing until the first [`get`](Pool::get).
    pub fn new(cfg: Config, limits: PoolConfig) -> Pool {
        Pool::build(cfg, limits, None)
    }

    /// A pool that logs in with credentials from `source` instead of those
    /// in `cfg`, asking for them each time it opens a connection.
    pub fn with_credentials(cfg: Config, limits: PoolConfig, source: impl CredentialSource + 'static) -> Pool {
        Pool::build(cfg, limits, Some(Box::new(source)))
    }

    fn build(cfg: Config, limits: PoolConfig, source: Option<Box<dyn CredentialSource>>) -> Pool {
        let limits = PoolConfig { max_open: limits.max_open.max(1), ..limits };
        Pool {
            inner: Rc::new(Inner {
                cfg,
                source,
                limits,
                slots: Semaphore::new(limits.max_open),
                idle: RefCell::new(Vec::with_capacity(limits.max_idle.min(64))),
                stats: Cell::new(PoolStats::default()),
            }),
        }
    }

    /// Current counters.
    pub fn stats(&self) -> PoolStats {
        let mut s = self.inner.stats.get();
        s.idle = self.inner.idle.borrow().len();
        // Idle connections hold no permit; every held permit is a connection in use.
        s.in_use = self.inner.limits.max_open.saturating_sub(self.inner.slots.available_permits());
        s
    }

    /// A connection: an idle one if a healthy one exists, a new one
    /// otherwise. Waits up to `wait_timeout` when `max_open` are in use.
    /// Whoever waits longest is served first.
    pub async fn get(&self) -> Result<Pooled, Error> {
        let inner = &self.inner;
        let permit = match inner.slots.try_acquire() {
            Some(p) => p,
            None if inner.slots.is_closed() => return Err(Error::PoolClosed),
            None if inner.limits.wait_timeout.is_zero() => return Err(Error::PoolFull),
            None => {
                let begun = Instant::now();
                let r = timeout(inner.limits.wait_timeout, inner.slots.acquire()).await;
                inner.bump(|s| {
                    s.waits += 1;
                    s.waited += begun.elapsed();
                });
                r.map_err(|_| Error::PoolFull)?.map_err(|_| Error::PoolClosed)?
            }
        };
        let now = Instant::now();
        loop {
            // Newest first: the most recently used is the likeliest alive.
            let next = inner.idle.borrow_mut().pop();
            let Some(mut idle) = next else { break };
            if now.duration_since(idle.since) >= inner.limits.idle_timeout
                || now.duration_since(idle.born) >= inner.limits.max_lifetime
            {
                inner.bump(|s| s.closed += 1);
                drop(kinetio::spawn(idle.client.quit()));
                continue;
            }
            if now.duration_since(idle.since) >= inner.limits.ping_after && idle.client.noop().await.is_err() {
                inner.bump(|s| {
                    s.failed_pings += 1;
                    s.closed += 1;
                });
                continue;
            }
            inner.bump(|s| s.reused += 1);
            return Ok(Pooled { pool: inner.clone(), conn: idle, _permit: permit });
        }
        let client = inner.connect().await?;
        inner.bump(|s| s.opened += 1);
        let now = Instant::now();
        Ok(Pooled { pool: inner.clone(), conn: Idle { client, born: now, since: now, sent: 0 }, _permit: permit })
    }

    /// Close the pool for good: idle connections now, those in use when
    /// they come back. Every waiting and later [`get`](Self::get) fails
    /// with [`Error::PoolClosed`].
    pub async fn close(&self) {
        self.inner.slots.close();
        self.close_idle().await;
    }

    /// Send QUIT on every idle connection and close them. The pool stays
    /// open, and connections in use are not affected.
    pub async fn close_idle(&self) {
        let idle = std::mem::take(&mut *self.inner.idle.borrow_mut());
        self.inner.bump(|s| s.closed += idle.len() as u64);
        // All at once, so one dead server connection does not hold up the rest.
        let mut quits = JoinSet::new();
        for i in idle {
            quits.spawn(i.client.quit());
        }
        quits.join_all().await;
    }
}

/// A connection borrowed from a [`Pool`]. Derefs to [`Client`]; returns to
/// the pool when dropped, unless it broke.
pub struct Pooled {
    pool: Rc<Inner>,
    conn: Idle,
    _permit: SemaphorePermit,
}

impl fmt::Debug for Pooled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pooled")
            .field("client", &self.conn.client)
            .field("sent", &self.conn.sent)
            .finish_non_exhaustive()
    }
}

impl Pooled {
    /// Send one message on this connection; see [`Client::send`].
    pub async fn send(
        &mut self,
        env: &crate::client::Envelope<'_>,
        message: &[u8],
    ) -> Result<crate::client::Sent, Error> {
        let r = self.conn.client.send(env, message).await;
        self.conn.sent = self.conn.sent.saturating_add(1);
        r
    }
}

impl Deref for Pooled {
    type Target = Client;
    fn deref(&self) -> &Client {
        &self.conn.client
    }
}

impl DerefMut for Pooled {
    fn deref_mut(&mut self) -> &mut Client {
        &mut self.conn.client
    }
}

impl Drop for Pooled {
    fn drop(&mut self) {
        // The placeholder is nearly free; see `Client::closed`.
        let mut idle = Idle {
            client: std::mem::replace(&mut self.conn.client, Client::closed()),
            born: self.conn.born,
            since: self.conn.since,
            sent: self.conn.sent,
        };
        let p = &self.pool;
        let now = Instant::now();
        let keep = !idle.client.is_broken()
            && !p.slots.is_closed()
            && idle.sent < p.limits.max_messages
            && now.duration_since(idle.born) < p.limits.max_lifetime
            && p.idle.borrow().len() < p.limits.max_idle;
        if keep {
            idle.since = now;
            p.idle.borrow_mut().push(idle);
        } else {
            p.bump(|s| s.closed += 1);
            if !idle.client.is_broken() {
                drop(kinetio::spawn(idle.client.quit()));
            }
        }
    }
}
