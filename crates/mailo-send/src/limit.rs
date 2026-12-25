//! Pacing sends.

use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::{Error, Outgoing, Receipt, Sender};

/// Decides when the next message may go. [`TokenBucket`] covers the common
/// case; implement this to share a limit between machines, for example.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Limiter {
    /// Return when one more message may be sent, or an error that fails
    /// it. Dropping the future must not use up a turn.
    async fn wait(&self) -> Result<(), Error>;
}

macro_rules! forward {
    ($($t:ty),*) => {$(
        impl<L: Limiter + ?Sized> Limiter for $t {
            async fn wait(&self) -> Result<(), Error> {
                L::wait(self).await
            }
        }
    )*};
}
forward!(&L, Rc<L>, Arc<L>);

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Allows a steady rate, plus a burst after a quiet spell.
///
/// One atomic number is all its state, so an [`Arc`] of it can pace every
/// core at once without a lock.
#[derive(Debug)]
pub struct TokenBucket {
    start: Instant,
    /// Nanoseconds between messages; 0 for no limit.
    interval: u64,
    /// How far `next` may run ahead of the clock: `burst - 1` intervals.
    ahead: u64,
    /// When the bucket is full again, in nanoseconds since `start`.
    next: AtomicU64,
}

impl TokenBucket {
    /// One message per `interval`, or up to `burst` at once after a quiet
    /// spell. A burst of 0 counts as 1, and an interval of 0 means no
    /// limit.
    pub fn new(interval: Duration, burst: u32) -> TokenBucket {
        let interval = nanos(interval);
        TokenBucket {
            start: Instant::now(),
            interval,
            ahead: interval.saturating_mul(u64::from(burst.max(1) - 1)),
            next: AtomicU64::new(0),
        }
    }

    /// `rate` messages a second, or up to `burst` at once after a quiet
    /// spell. A rate of 0 counts as 1.
    pub fn per_second(rate: u32, burst: u32) -> TokenBucket {
        TokenBucket::new(Duration::from_secs(1) / rate.max(1), burst)
    }

    /// Take a turn if one is free, or say how long until one may be.
    pub fn try_take(&self) -> Result<(), Duration> {
        self.take_at(nanos(self.start.elapsed()))
    }

    fn take_at(&self, now: u64) -> Result<(), Duration> {
        if self.interval == 0 {
            return Ok(());
        }
        let mut next = self.next.load(Ordering::Relaxed);
        loop {
            let free = next.saturating_sub(self.ahead);
            if free > now {
                return Err(Duration::from_nanos(free - now));
            }
            let after = next.max(now).saturating_add(self.interval);
            match self.next.compare_exchange_weak(next, after, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Ok(()),
                Err(seen) => next = seen,
            }
        }
    }
}

impl Limiter for TokenBucket {
    async fn wait(&self) -> Result<(), Error> {
        // Turns are taken when they come, never booked ahead: a waiter that
        // gives up leaves nothing behind that would delay the others.
        while let Err(d) = self.try_take() {
            kinetio::time::sleep(d).await;
        }
        Ok(())
    }
}

/// Waits for a [`Limiter`] before each message.
///
/// Providers count refused requests against you, so not exceeding a limit
/// is better than being told to slow down. Pings are not limited, and
/// neither are the retries a sender makes inside one send.
#[derive(Debug, Clone)]
pub struct RateLimited<S, L> {
    inner: S,
    limiter: L,
}

impl<S, L: Limiter> RateLimited<S, L> {
    /// Pace `inner`. To pace several senders together, give each an `Rc`
    /// or `Arc` of one limiter.
    pub fn new(inner: S, limiter: L) -> RateLimited<S, L> {
        RateLimited { inner, limiter }
    }

    /// The wrapped sender.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Sender, L: Limiter> Sender for RateLimited<S, L> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        self.limiter.wait().await?;
        self.inner.send(m).await
    }

    async fn ping(&mut self) -> Result<(), Error> {
        self.inner.ping().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    #[test]
    fn burst_then_steady() {
        let b = TokenBucket::new(Duration::from_millis(10), 3);
        for _ in 0..3 {
            assert_eq!(b.take_at(0), Ok(()));
        }
        assert_eq!(b.take_at(0), Err(Duration::from_millis(10)));
        assert_eq!(b.take_at(4 * MS), Err(Duration::from_millis(6)));
        assert_eq!(b.take_at(10 * MS), Ok(()));
        assert_eq!(b.take_at(10 * MS), Err(Duration::from_millis(10)));
        // A long rest refills the burst and no more.
        for _ in 0..3 {
            assert_eq!(b.take_at(10_000 * MS), Ok(()));
        }
        assert!(b.take_at(10_000 * MS).is_err());
    }

    #[test]
    fn odd_settings() {
        let none = TokenBucket::new(Duration::ZERO, 0);
        for _ in 0..1000 {
            assert_eq!(none.try_take(), Ok(()));
        }
        let one = TokenBucket::new(Duration::MAX, u32::MAX);
        assert_eq!(one.take_at(0), Ok(()));
        let one = TokenBucket::new(Duration::from_secs(1), 0);
        assert_eq!(one.take_at(0), Ok(()));
        assert!(one.take_at(0).is_err());
        assert_eq!(TokenBucket::per_second(0, 1).interval, 1_000 * MS);
        assert_eq!(TokenBucket::per_second(14, 1).interval, 71_428_571);
    }

    #[test]
    fn shared_by_threads_without_going_over() {
        let b = TokenBucket::new(Duration::from_secs(3600), 1000);
        let taken: usize = std::thread::scope(|s| {
            let all: Vec<_> =
                (0..4).map(|_| s.spawn(|| (0..5000).filter(|_| b.take_at(0).is_ok()).count())).collect();
            all.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(taken, 1000);
    }
}
