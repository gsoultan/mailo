//! Logging sends, and surviving senders that panic.

use std::any::Any;
use std::fmt::{self, Write as _};
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::{Error, Outgoing, Receipt, Retryable, Sender};

/// One send, for a log. Its `Display` is the log line:
///
/// ```text
/// send recipients=2 attachments=0 bytes=512 duration=81ms result=retryable
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct LogEntry<'a> {
    /// How many recipients the message has.
    pub recipients: usize,
    /// How many attachments.
    pub attachments: usize,
    /// Size of the text and HTML bodies.
    pub bytes: usize,
    /// How long the send took.
    pub elapsed: Duration,
    /// What came of it; `None` if it was cancelled.
    pub result: Option<Result<&'a Receipt, &'a Error>>,
    /// The message, if the log is [`verbose`](Logged::verbose).
    pub message: Option<&'a Outgoing<'a>>,
}

/// Writes text with control characters escaped, so nobody can forge log
/// lines through a subject or a server reply.
struct Escaped<'a, T: ?Sized>(&'a T);

impl<T: fmt::Display + ?Sized> fmt::Display for Escaped<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct W<'a, 'b>(&'a mut fmt::Formatter<'b>);
        impl fmt::Write for W<'_, '_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                s.chars().try_for_each(|c| match c {
                    '"' | '\\' => write!(self.0, "\\{c}"),
                    c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                        write!(self.0, "{}", c.escape_default())
                    }
                    c => self.0.write_char(c),
                })
            }
        }
        f.write_char('"')?;
        write!(W(f), "{}", self.0)?;
        f.write_char('"')
    }
}

impl fmt::Display for LogEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "send recipients={} attachments={} bytes={} duration={:?} result={}",
            self.recipients,
            self.attachments,
            self.bytes,
            self.elapsed,
            match self.result {
                None => "cancelled",
                Some(Ok(_)) => "success",
                Some(Err(e)) if e.is_retryable() => "retryable",
                Some(Err(_)) => "permanent",
            }
        )?;
        if let Some(Ok(r)) = self.result {
            if !r.rejected.is_empty() {
                write!(f, " rejected={}", r.rejected.len())?;
            }
        }
        let Some(m) = self.message else { return Ok(()) };
        write!(f, " from={} to=[", Escaped(m.email.from))?;
        for (i, to) in m.email.to.iter().enumerate() {
            write!(f, "{}{}", if i > 0 { ", " } else { "" }, Escaped(*to))?;
        }
        write!(f, "] subject={}", Escaped(m.email.subject))?;
        if let Some(Err(e)) = self.result {
            write!(f, " error={}", Escaped(e))?;
        }
        Ok(())
    }
}

/// Reports every send to a function, cancelled ones included. Pings are
/// not reported.
///
/// ```
/// # use mailo_send::{Error, Logged, Outgoing, Receipt, Sender};
/// # struct Transport;
/// # impl Sender for Transport {
/// #     async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> { Ok(Receipt::default()) }
/// #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
/// # }
/// let sender = Logged::new(Transport, |entry| eprintln!("{entry}"));
/// ```
///
/// The line has no personal data: logs are usually kept far longer than
/// mail. That is also why it names the kind of failure but not the error,
/// since servers quote addresses in their replies. The error is in
/// [`LogEntry::result`], and [`verbose`](Self::verbose) prints everything.
#[derive(Clone)]
pub struct Logged<S, F> {
    inner: S,
    log: F,
    verbose: bool,
}

impl<S: fmt::Debug, F> fmt::Debug for Logged<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Logged").field("inner", &self.inner).field("verbose", &self.verbose).finish_non_exhaustive()
    }
}

impl<S, F: FnMut(&LogEntry<'_>)> Logged<S, F> {
    /// Call `log` after each send through `inner`.
    pub fn new(inner: S, log: F) -> Logged<S, F> {
        Logged { inner, log, verbose: false }
    }

    /// Also log the sender, the To recipients, the subject and the error.
    /// These are personal data: check that your log's retention and access
    /// rules allow them.
    #[must_use]
    pub fn verbose(mut self) -> Self {
        self.verbose = true;
        self
    }

    /// The wrapped sender.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

/// Logs a send that is dropped before it ends.
struct Pending<'a, F: FnMut(&LogEntry<'_>)> {
    log: &'a mut F,
    entry: LogEntry<'a>,
    started: Instant,
    done: bool,
}

impl<F: FnMut(&LogEntry<'_>)> Pending<'_, F> {
    fn finish(&mut self, result: Option<&Result<Receipt, Error>>) {
        self.done = true;
        let entry = LogEntry { elapsed: self.started.elapsed(), result: result.map(Result::as_ref), ..self.entry };
        (self.log)(&entry);
    }
}

impl<F: FnMut(&LogEntry<'_>)> Drop for Pending<'_, F> {
    fn drop(&mut self) {
        if !self.done {
            self.finish(None);
        }
    }
}

impl<S: Sender, F: FnMut(&LogEntry<'_>)> Sender for Logged<S, F> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        let mut pending = Pending {
            log: &mut self.log,
            entry: LogEntry {
                recipients: m.recipients(),
                attachments: m.email.attachments.len(),
                bytes: m.email.text.len() + m.email.html.len(),
                elapsed: Duration::ZERO,
                result: None,
                message: self.verbose.then_some(m),
            },
            started: Instant::now(),
            done: false,
        };
        let r = self.inner.send(m).await;
        pending.finish(Some(&r));
        r
    }

    async fn ping(&mut self) -> Result<(), Error> {
        self.inner.ping().await
    }
}

/// Turns a panic in the inner sender into [`Error::Panicked`], which is
/// not retryable. Use it around senders you do not control;
/// [`Background`](crate::Background) already does this for its workers.
///
/// Rust's panic hook runs first, so the message and backtrace still go
/// wherever it sends them. With `panic = "abort"` there is nothing to
/// catch and the process ends.
#[derive(Debug, Clone)]
pub struct CatchPanic<S> {
    inner: S,
}

impl<S> CatchPanic<S> {
    /// Catch panics in `inner`.
    pub fn new(inner: S) -> CatchPanic<S> {
        CatchPanic { inner }
    }

    /// The wrapped sender.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Sender> Sender for CatchPanic<S> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        no_panic(self.inner.send(m)).await
    }

    async fn ping(&mut self) -> Result<(), Error> {
        no_panic(self.inner.ping()).await
    }
}

/// Await `f`, turning a panic into an error.
pub(crate) async fn no_panic<T>(f: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    let mut f = pin!(f);
    poll_fn(|cx| match catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(cx))) {
        Ok(p) => p,
        Err(payload) => Poll::Ready(Err(Error::Panicked(panic_text(&*payload)))),
    })
    .await
}

fn panic_text(p: &(dyn Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_owned())
}
