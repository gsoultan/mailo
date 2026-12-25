//! Tracing and metrics for mailo, without choosing a backend.
//!
//! * [`Observer`]: called when an operation starts and when it ends.
//!   Implement it to open spans or feed a metrics library.
//! * [`Observed`]: a layer around a [`Sender`] or [`Receiver`] that reports
//!   to an observer. Put it outermost to time retries and see suppressed
//!   mail.
//! * [`receive`]: the same around any future that reads mail.
//! * [`Metrics`]: an observer that keeps counters and histograms itself.
//!
//! Observers see counts, sizes and outcomes. They are never given an
//! address, a subject or any content, so nothing personal can end up in a
//! metric label or a trace. If you do want them recorded, wrap the sender
//! in a [`mailo_send::Around`], whose function sees the whole message.
//!
//! ```
//! use std::sync::Arc;
//! use mailo_observe::{Metrics, Observed};
//! use mailo_send::{Email, Outgoing, Sender};
//! # use mailo_send::{Error, Receipt};
//! # struct Transport;
//! # impl Sender for Transport {
//! #     async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> { Ok(Receipt::default()) }
//! #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
//! # }
//! # kinetio::block_on(async {
//! let metrics = Arc::new(Metrics::new());
//! let mut sender = Observed::new(Transport, "smtp", Arc::clone(&metrics));
//!
//! let email = Email { from: "me@example.com", to: &["you@example.com"], text: b"Hi", ..Email::default() };
//! sender.send(&Outgoing::from(email)).await?;
//!
//! let seen = metrics.snapshot();
//! assert_eq!(seen.send.success, 1);
//! assert_eq!(seen.send_bytes.sum, 2.0);
//! # Ok::<(), Error>(())
//! # }).unwrap();
//! ```
#![forbid(unsafe_code)]

mod metrics;

use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio::sync::CancellationToken;
use mailo_receive::{Batch, Receiver, Search};
use mailo_send::{Error, Outgoing, Receipt, Retryable, Sender};

pub use metrics::{Counts, Histogram, Metrics, Snapshot, names};

/// What kind of work an [`Operation`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Sending one message, retries included.
    Send,
    /// Fetching messages.
    Receive,
    /// Checking a connection.
    Ping,
}

/// One operation, described by numbers alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Operation {
    /// The kind of work.
    pub kind: Kind,
    /// The name given to [`Observed::new`] or [`receive`], such as
    /// `"smtp"`. Safe as a metric label.
    pub transport: &'static str,
    /// Recipients of the message (To, Cc and Bcc).
    pub recipients: usize,
    /// Size of the text and HTML bodies, attachments not included.
    pub bytes: usize,
    /// Number of attachments.
    pub attachments: usize,
    /// The most messages a receive asked for.
    pub limit: usize,
}

impl Operation {
    fn new(kind: Kind, transport: &'static str) -> Operation {
        Operation { kind, transport, recipients: 0, bytes: 0, attachments: 0, limit: 0 }
    }
}

/// How an operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Status {
    /// It worked.
    Success,
    /// It failed, and repeating it will not help.
    Permanent,
    /// It failed, and may work later.
    Retryable,
    /// Its future was dropped first, by a timeout for example.
    Cancelled,
}

impl Status {
    /// The status in lower case, for a metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Success => "success",
            Status::Permanent => "permanent",
            Status::Retryable => "retryable",
            Status::Cancelled => "cancelled",
        }
    }

    fn of<T, E: Retryable>(r: &Result<T, E>) -> Status {
        match r {
            Ok(_) => Status::Success,
            Err(e) if e.is_retryable() => Status::Retryable,
            Err(_) => Status::Permanent,
        }
    }
}

/// The end of an [`Operation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outcome {
    /// Whether it worked.
    pub status: Status,
    /// How long it took.
    pub elapsed: Duration,
    /// Recipients refused by a send that reached others.
    pub rejected: usize,
    /// Messages fetched by a receive.
    pub messages: usize,
}

/// Hears about every operation. Both calls are made on the task doing the
/// work, so they should be quick.
pub trait Observer {
    /// What `start` hands to `end`: an open tracing span, say, or `()`.
    type Span;

    /// An operation begins.
    fn start(&self, op: &Operation) -> Self::Span;

    /// It ended, or was cancelled. Called exactly once per `start`.
    fn end(&self, span: Self::Span, op: &Operation, outcome: &Outcome);
}

macro_rules! forward {
    ($($t:ty),*) => {$(
        impl<O: Observer + ?Sized> Observer for $t {
            type Span = O::Span;
            fn start(&self, op: &Operation) -> O::Span {
                (**self).start(op)
            }
            fn end(&self, span: O::Span, op: &Operation, outcome: &Outcome) {
                (**self).end(span, op, outcome);
            }
        }
    )*};
}
forward!(&O, Rc<O>, Arc<O>);

/// Two observers at once, such as tracing and [`Metrics`]. Spans nest:
/// the first starts first and ends last.
impl<A: Observer, B: Observer> Observer for (A, B) {
    type Span = (A::Span, B::Span);
    fn start(&self, op: &Operation) -> Self::Span {
        (self.0.start(op), self.1.start(op))
    }
    fn end(&self, (a, b): Self::Span, op: &Operation, outcome: &Outcome) {
        self.1.end(b, op, outcome);
        self.0.end(a, op, outcome);
    }
}

/// Ends the span however the operation ends, a dropped future included.
struct Running<'a, O: Observer> {
    observer: &'a O,
    op: Operation,
    span: Option<O::Span>,
    started: Instant,
    outcome: Outcome,
}

impl<'a, O: Observer> Running<'a, O> {
    fn start(observer: &'a O, op: Operation) -> Self {
        let outcome = Outcome { status: Status::Cancelled, elapsed: Duration::ZERO, rejected: 0, messages: 0 };
        let started = Instant::now();
        Running { observer, op, span: Some(observer.start(&op)), started, outcome }
    }
}

impl<O: Observer> Drop for Running<'_, O> {
    fn drop(&mut self) {
        if let Some(span) = self.span.take() {
            self.outcome.elapsed = self.started.elapsed();
            self.observer.end(span, &self.op, &self.outcome);
        }
    }
}

/// A [`Sender`] or [`Receiver`] that reports what it does to an
/// [`Observer`]: each send, receive, search and ping, but not
/// [`idle`](Receiver::idle), whose duration is that of a wait.
#[derive(Debug, Clone)]
pub struct Observed<S, O> {
    inner: S,
    transport: &'static str,
    observer: O,
}

impl<S, O> Observed<S, O> {
    /// Observe `inner`, naming it `transport` in every [`Operation`].
    pub fn new(inner: S, transport: &'static str, observer: O) -> Observed<S, O> {
        Observed { inner, transport, observer }
    }

    /// The sender or receiver inside.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Sender, O: Observer> Sender for Observed<S, O> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        let mut op = Operation::new(Kind::Send, self.transport);
        op.recipients = m.recipients();
        op.bytes = m.email.text.len() + m.email.html.len();
        op.attachments = m.email.attachments.len();
        let mut run = Running::start(&self.observer, op);
        let r = self.inner.send(m).await;
        run.outcome.status = Status::of(&r);
        run.outcome.rejected = r.as_ref().map_or(0, |r| r.rejected.len());
        r
    }

    async fn ping(&mut self) -> Result<(), Error> {
        let mut run = Running::start(&self.observer, Operation::new(Kind::Ping, self.transport));
        let r = self.inner.ping().await;
        run.outcome.status = Status::of(&r);
        r
    }
}

impl<R, O: Observer> Observed<R, O> {
    /// Observe reading into `mail`.
    async fn reading(
        &mut self,
        limit: usize,
        mail: &mut Batch,
        work: impl AsyncFnOnce(&mut R, &mut Batch) -> Result<(), mailo_receive::Error>,
    ) -> Result<(), mailo_receive::Error> {
        let mut op = Operation::new(Kind::Receive, self.transport);
        op.limit = limit;
        let mut run = Running::start(&self.observer, op);
        let r = work(&mut self.inner, mail).await;
        run.outcome.status = Status::of(&r);
        run.outcome.messages = if r.is_ok() { mail.len() } else { 0 };
        r
    }
}

impl<R: Receiver, O: Observer> Receiver for Observed<R, O> {
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), mailo_receive::Error> {
        self.reading(limit, mail, async |r, mail| r.receive(limit, mail).await).await
    }

    async fn search(&mut self, what: &Search<'_>, limit: usize, mail: &mut Batch) -> Result<(), mailo_receive::Error> {
        self.reading(limit, mail, async |r, mail| r.search(what, limit, mail).await).await
    }

    async fn idle(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<(), mailo_receive::Error> {
        self.inner.idle(stop, mail).await
    }

    async fn ping(&mut self) -> Result<(), mailo_receive::Error> {
        let mut run = Running::start(&self.observer, Operation::new(Kind::Ping, self.transport));
        let r = self.inner.ping().await;
        run.outcome.status = Status::of(&r);
        r
    }
}

/// Observe a receive: await `work` and report it. `count` says how many
/// messages a successful result holds.
///
/// ```
/// # use mailo_send::Error;
/// # async fn fetch() -> Result<usize, Error> { Ok(3) }
/// # kinetio::block_on(async {
/// let metrics = mailo_observe::Metrics::new();
/// // `fetch` stands for a mailo-imap or mailo-pop3 call.
/// mailo_observe::receive(&metrics, "imap", fetch(), |fetched| *fetched).await?;
/// assert_eq!(metrics.snapshot().received_messages, 3);
/// # Ok::<(), Error>(())
/// # }).unwrap();
/// ```
pub async fn receive<T, E: Retryable>(
    observer: &impl Observer,
    transport: &'static str,
    work: impl Future<Output = Result<T, E>>,
    count: impl FnOnce(&T) -> usize,
) -> Result<T, E> {
    let mut run = Running::start(observer, Operation::new(Kind::Receive, transport));
    let r = work.await;
    run.outcome.status = Status::of(&r);
    run.outcome.messages = r.as_ref().map_or(0, count);
    r
}
