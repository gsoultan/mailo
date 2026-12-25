//! Counters and histograms kept in atomics.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::{Kind, Observer, Operation, Outcome, Status};

/// Names for exporting a [`Snapshot`], so that dashboards agree. They are
/// gsmail's, with its prefix replaced.
pub mod names {
    /// Messages submitted, by [`Status`](crate::Status).
    pub const SEND_COUNT: &str = "mailo.send.count";
    /// Seconds spent sending, retries included.
    pub const SEND_DURATION: &str = "mailo.send.duration";
    /// Body size of each message.
    pub const SEND_BYTES: &str = "mailo.send.bytes";
    /// Recipients of each message.
    pub const SEND_RECIPIENTS: &str = "mailo.send.recipients";
    /// Recipients refused by sends that reached others.
    pub const SEND_REJECTED: &str = "mailo.send.rejected";
    /// Receive operations, by [`Status`](crate::Status).
    pub const RECEIVE_COUNT: &str = "mailo.receive.count";
    /// Messages received.
    pub const RECEIVE_MESSAGES: &str = "mailo.receive.messages";
    /// Pings, by [`Status`](crate::Status).
    pub const PING_COUNT: &str = "mailo.ping.count";
}

/// How many operations ended each way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Counts {
    /// Ended in [`Status::Success`].
    pub success: u64,
    /// Ended in [`Status::Permanent`].
    pub permanent: u64,
    /// Ended in [`Status::Retryable`].
    pub retryable: u64,
    /// Ended in [`Status::Cancelled`].
    pub cancelled: u64,
}

impl Counts {
    /// All of them.
    pub fn total(&self) -> u64 {
        self.success + self.permanent + self.retryable + self.cancelled
    }
}

/// A distribution of values.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Histogram {
    /// Upper bound of each bucket and how many values fell in it (above
    /// the bound before it, up to and including this one). The last bound
    /// is infinite.
    pub buckets: Vec<(f64, u64)>,
    /// Number of values.
    pub count: u64,
    /// Sum of the values.
    pub sum: f64,
}

/// The state of a [`Metrics`] at one moment.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Snapshot {
    /// Sends.
    pub send: Counts,
    /// Receives.
    pub receive: Counts,
    /// Pings.
    pub ping: Counts,
    /// Seconds per send.
    pub send_duration: Histogram,
    /// Body bytes per send.
    pub send_bytes: Histogram,
    /// Recipients per send.
    pub send_recipients: Histogram,
    /// Recipients refused by sends that reached others.
    pub rejected_recipients: u64,
    /// Messages received.
    pub received_messages: u64,
}

/// An [`Observer`] that counts. Share one through an `Arc`, also between
/// cores, and read it with [`snapshot`](Metrics::snapshot). Recording
/// takes a few atomic additions and never allocates.
///
/// It does not split by transport: keep one per transport to compare them.
#[derive(Debug, Default)]
pub struct Metrics {
    send: AtomicCounts,
    receive: AtomicCounts,
    ping: AtomicCounts,
    duration: Buckets,
    bytes: Buckets,
    recipients: Buckets,
    rejected: AtomicU64,
    messages: AtomicU64,
}

impl Metrics {
    /// All zero.
    pub fn new() -> Metrics {
        Metrics::default()
    }

    /// Read everything. Operations that end meanwhile may be counted in
    /// some fields and not yet in others.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            send: self.send.read(),
            receive: self.receive.read(),
            ping: self.ping.read(),
            send_duration: self.duration.read(&DURATION, 1e-9),
            send_bytes: self.bytes.read(&BYTES, 1.0),
            send_recipients: self.recipients.read(&RECIPIENTS, 1.0),
            rejected_recipients: self.rejected.load(Relaxed),
            received_messages: self.messages.load(Relaxed),
        }
    }
}

impl Observer for Metrics {
    type Span = ();

    fn start(&self, _: &Operation) {}

    fn end(&self, (): (), op: &Operation, o: &Outcome) {
        match op.kind {
            Kind::Send => {
                self.send.add(o.status);
                self.duration.record(&DURATION, u64::try_from(o.elapsed.as_nanos()).unwrap_or(u64::MAX));
                self.bytes.record(&BYTES, op.bytes as u64);
                self.recipients.record(&RECIPIENTS, op.recipients as u64);
                self.rejected.fetch_add(o.rejected as u64, Relaxed);
            }
            Kind::Receive => {
                self.receive.add(o.status);
                self.messages.fetch_add(o.messages as u64, Relaxed);
            }
            Kind::Ping => self.ping.add(o.status),
        }
    }
}

#[derive(Debug, Default)]
struct AtomicCounts {
    success: AtomicU64,
    permanent: AtomicU64,
    retryable: AtomicU64,
    cancelled: AtomicU64,
}

impl AtomicCounts {
    fn add(&self, s: Status) {
        match s {
            Status::Success => &self.success,
            Status::Permanent => &self.permanent,
            Status::Retryable => &self.retryable,
            Status::Cancelled => &self.cancelled,
        }
        .fetch_add(1, Relaxed);
    }

    fn read(&self) -> Counts {
        Counts {
            success: self.success.load(Relaxed),
            permanent: self.permanent.load(Relaxed),
            retryable: self.retryable.load(Relaxed),
            cancelled: self.cancelled.load(Relaxed),
        }
    }
}

const BOUNDS: usize = 12;

const MS: u64 = 1_000_000;
/// Nanoseconds: 5 ms to 60 s.
const DURATION: [u64; BOUNDS] = [
    5 * MS,
    10 * MS,
    25 * MS,
    50 * MS,
    100 * MS,
    250 * MS,
    500 * MS,
    1_000 * MS,
    2_500 * MS,
    5_000 * MS,
    10_000 * MS,
    60_000 * MS,
];
/// 256 bytes to 1 GiB, by fours.
const BYTES: [u64; BOUNDS] =
    [1 << 8, 1 << 10, 1 << 12, 1 << 14, 1 << 16, 1 << 18, 1 << 20, 1 << 22, 1 << 24, 1 << 26, 1 << 28, 1 << 30];
const RECIPIENTS: [u64; BOUNDS] = [1, 2, 3, 5, 10, 20, 50, 100, 200, 500, 1_000, 5_000];

#[derive(Debug, Default)]
struct Buckets {
    counts: [AtomicU64; BOUNDS],
    over: AtomicU64,
    sum: AtomicU64,
}

impl Buckets {
    fn record(&self, bounds: &[u64; BOUNDS], v: u64) {
        let i = bounds.iter().position(|&b| v <= b);
        i.and_then(|i| self.counts.get(i)).unwrap_or(&self.over).fetch_add(1, Relaxed);
        self.sum.fetch_add(v, Relaxed);
    }

    fn read(&self, bounds: &[u64; BOUNDS], scale: f64) -> Histogram {
        let buckets: Vec<_> = bounds
            .iter()
            .map(|&b| b as f64 * scale)
            .chain([f64::INFINITY])
            .zip(self.counts.iter().chain([&self.over]).map(|c| c.load(Relaxed)))
            .collect();
        Histogram { count: buckets.iter().map(|b| b.1).sum(), buckets, sum: self.sum.load(Relaxed) as f64 * scale }
    }
}
