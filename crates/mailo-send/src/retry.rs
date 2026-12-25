//! The retry loop every mailo sender shares.

use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

/// How often and how fast a failed operation is repeated. The defaults
/// match gsmail's: 3 retries, 500 ms doubling up to 5 s.
///
/// Each wait is jittered: a random time between half the interval and all
/// of it, so clients that failed together do not come back together.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetryConfig {
    /// Retries after the first attempt (0 for none).
    pub max_retries: u32,
    /// Longest wait before the first retry.
    pub initial_interval: Duration,
    /// Longest wait between retries.
    pub max_interval: Duration,
    /// Growth of the wait after each retry (at least 1).
    pub multiplier: f64,
    /// Longest `Retry-After` obeyed; a longer one fails the send at once,
    /// so a server cannot stall the caller.
    pub max_retry_after: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_retries: 3,
            initial_interval: Duration::from_millis(500),
            max_interval: Duration::from_secs(5),
            multiplier: 2.0,
            max_retry_after: Duration::from_secs(60),
        }
    }
}

impl RetryConfig {
    /// One attempt, no retries.
    pub fn none() -> RetryConfig {
        RetryConfig { max_retries: 0, ..RetryConfig::default() }
    }

    fn next(&self, wait: Duration) -> Duration {
        let m = if self.multiplier.is_finite() && self.multiplier >= 1.0 { self.multiplier } else { 2.0 };
        // Clamped first, so the product cannot overflow.
        wait.min(Duration::from_secs(86_400)).mul_f64(m.min(1e6)).min(self.max_interval)
    }
}

/// Between half of `d` and `d`.
fn jitter(d: Duration) -> Duration {
    // Each RandomState has its own keys, which is all the randomness a
    // backoff needs.
    let r = std::collections::hash_map::RandomState::new().build_hasher().finish();
    let unit = (r >> 32) as f64 / f64::from(u32::MAX);
    d.div_f64(2.0) + d.div_f64(2.0).mul_f64(unit)
}

/// An error that knows whether trying again may help.
pub trait Retryable {
    /// Whether the same operation may succeed later.
    fn is_retryable(&self) -> bool;

    /// The delay the server asked for (HTTP `Retry-After`).
    fn retry_after(&self) -> Option<Duration> {
        None
    }
}

#[cfg(feature = "smtp")]
impl Retryable for mailo_smtp::Error {
    fn is_retryable(&self) -> bool {
        self.is_transient()
    }
}

#[cfg(feature = "imap")]
impl Retryable for mailo_imap::client::Error {
    fn is_retryable(&self) -> bool {
        self.is_transient()
    }
}

#[cfg(feature = "pop3")]
impl Retryable for mailo_pop3::client::Error {
    fn is_retryable(&self) -> bool {
        self.is_transient()
    }
}

/// Run `op` until it succeeds, fails for good, or runs out of retries, and
/// return its last result. A `Retry-After` replaces the backoff for that
/// attempt. Must run on a kinetio runtime. Drop the future to cancel.
///
/// ```no_run
/// # use mailo_send::{retry, Retryable, RetryConfig};
/// # async fn fetch() -> Result<u32, mailo_send::Error> { Ok(1) }
/// # kinetio::block_on(async {
/// let n = retry(&RetryConfig::default(), async || fetch().await).await?;
/// # Ok::<(), mailo_send::Error>(())
/// # });
/// ```
pub async fn retry<T, E: Retryable>(cfg: &RetryConfig, mut op: impl AsyncFnMut() -> Result<T, E>) -> Result<T, E> {
    let mut wait = cfg.initial_interval.min(cfg.max_interval);
    let mut left = cfg.max_retries;
    loop {
        let err = match op().await {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        if left == 0 || !err.is_retryable() {
            return Err(err);
        }
        let pause = match err.retry_after() {
            Some(d) if d > cfg.max_retry_after => return Err(err),
            Some(d) => d,
            None => jitter(wait),
        };
        kinetio::time::sleep(pause).await;
        wait = cfg.next(wait);
        left -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[derive(Debug, PartialEq)]
    struct E(bool, Option<Duration>);
    impl Retryable for E {
        fn is_retryable(&self) -> bool {
            self.0
        }
        fn retry_after(&self) -> Option<Duration> {
            self.1
        }
    }

    const FAST: RetryConfig = RetryConfig {
        max_retries: 3,
        initial_interval: Duration::from_millis(1),
        max_interval: Duration::from_millis(2),
        multiplier: 2.0,
        max_retry_after: Duration::from_millis(200),
    };

    /// Attempts made when the first `fails` of them fail with `e`.
    fn attempts(cfg: RetryConfig, fails: u32, e: fn() -> E) -> (u32, Result<(), E>) {
        let mut n = 0;
        let r = kinetio::block_on(retry(&cfg, async || {
            n += 1;
            if n <= fails { Err(e()) } else { Ok(()) }
        }));
        (n, r)
    }

    #[test]
    fn counts_attempts() {
        assert_eq!(attempts(FAST, 0, || E(true, None)), (1, Ok(())));
        assert_eq!(attempts(FAST, 2, || E(true, None)), (3, Ok(())));
        assert_eq!(attempts(FAST, 9, || E(true, None)), (4, Err(E(true, None))));
        assert_eq!(attempts(FAST, 9, || E(false, None)), (1, Err(E(false, None))));
        assert_eq!(attempts(RetryConfig::none(), 9, || E(true, None)), (1, Err(E(true, None))));
    }

    #[test]
    fn retry_after_replaces_backoff_up_to_its_cap() {
        let t = Instant::now();
        assert_eq!(attempts(FAST, 1, || E(true, Some(Duration::from_millis(80)))).0, 2);
        assert!(t.elapsed() >= Duration::from_millis(75));
        let t = Instant::now();
        assert_eq!(attempts(FAST, 1, || E(true, Some(Duration::from_secs(3600)))).0, 1);
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn backoff_grows_to_the_cap_and_survives_bad_settings() {
        let c = RetryConfig::default();
        let mut w = c.initial_interval;
        let mut seen = Vec::new();
        for _ in 0..5 {
            seen.push(w.as_millis());
            w = c.next(w);
        }
        assert_eq!(seen, [500, 1000, 2000, 4000, 5000]);
        for m in [f64::NAN, f64::INFINITY, -1.0, 0.0, 1e300] {
            let c = RetryConfig { multiplier: m, max_interval: Duration::MAX, ..c };
            assert!(c.next(Duration::MAX) > Duration::ZERO);
        }
    }

    #[test]
    fn jitter_stays_in_range_and_varies() {
        let d = Duration::from_millis(100);
        let all: Vec<_> = (0..200).map(|_| jitter(d)).collect();
        assert!(all.iter().all(|j| (d / 2..=d).contains(j)));
        assert!(all.iter().max().unwrap().abs_diff(*all.iter().min().unwrap()) > d / 5);
        assert!(jitter(Duration::MAX) > Duration::ZERO);
    }
}
