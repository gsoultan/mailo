//! What sits between an application and a mailo transport.
//!
//! * [`Sender`]: one trait for SMTP, the provider APIs and test doubles, so
//!   the layers below work with all of them.
//! * [`retry()`]: the shared retry loop, with jittered backoff and
//!   `Retry-After`. Every built-in sender uses it.
//! * [`Suppress`]: withholds mail from addresses on a [`Suppressor`], such
//!   as [`SuppressionList`], which learns from bounces and complaints.
//! * [`OneClick`] and [`RequireOneClick`]: the RFC 8058 header pair bulk
//!   senders must set, and a layer that refuses mail without it.
//! * [`Failover`]: tries the next sender when one is down.
//! * [`RateLimited`]: paces sends with a [`Limiter`], such as
//!   [`TokenBucket`].
//! * [`Logged`] and [`CatchPanic`]: a log line per send, and panics turned
//!   into errors.
//! * [`Around`]: a layer made of one function.
//! * [`TokenCache`] and [`OAuth`]: access tokens fetched once and used for
//!   every new connection until they expire.
//! * [`Background`]: a bounded queue and workers, with a graceful stop.
//!
//! Layers wrap a sender and are senders themselves:
//!
//! ```
//! use std::sync::Arc;
//! use mailo_send::{Email, OneClick, Outgoing, Reason, RequireOneClick, Sender, Suppress, SuppressionList};
//! # use mailo_send::{Error, Receipt};
//! # struct Transport;
//! # impl Sender for Transport {
//! #     async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
//! #         assert_eq!(m.email.to, ["ok@example.com"]);
//! #         Ok(Receipt::default())
//! #     }
//! #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
//! # }
//! # kinetio::block_on(async {
//! let list = Arc::new(SuppressionList::new());
//! list.add("gone@example.com", Reason::HardBounce);
//!
//! let mut sender = RequireOneClick::new(Suppress::new(Transport, Arc::clone(&list)));
//! let unsubscribe = OneClick::new(&["https://example.com/u?t=abc"])?;
//! let email = Email {
//!     from: "news@example.com",
//!     to: &["ok@example.com", "gone@example.com"],
//!     subject: "News",
//!     text: b"Hello",
//!     headers: &unsubscribe.headers(),
//!     ..Email::default()
//! };
//! sender.send(&Outgoing::from(email)).await?; // goes to ok@example.com only
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```
//!
//! Like kinetio's tasks, senders stay on one core and are not `Send`.
//! Cancelling is dropping: a dropped send stops where it is, waits
//! included.
#![forbid(unsafe_code)]

mod around;
mod failover;
mod limit;
mod log;
mod message;
mod oauth;
mod retry;
#[cfg(feature = "smtp")]
mod smtp;
mod suppress;
mod unsubscribe;
mod worker;

use std::error::Error as StdError;
use std::fmt;
use std::time::Duration;

pub use around::Around;
pub use failover::{BoxSender, Failover, Senders};
pub use limit::{Limiter, RateLimited, TokenBucket};
pub use log::{CatchPanic, LogEntry, Logged};
pub use mailo_mime::{Attachment, Email};
pub use message::{OwnedAttachment, OwnedMessage, View};
pub use oauth::{OAuth, Token, TokenCache, TokenError, TokenFuture, TokenSource};
pub use retry::{RetryConfig, Retryable, retry};
#[cfg(feature = "smtp")]
pub use smtp::SmtpSender;
pub use suppress::{Entry, Reason, Suppress, SuppressFn, SuppressionList, Suppressor, normalize_address};
pub use unsubscribe::{LIST_UNSUBSCRIBE_POST, OneClick, RequireOneClick, TargetError, has_one_click, list_unsubscribe};
pub use worker::{Background, BackgroundConfig, Queue, QueueError};

/// A message on its way out: the [`Email`] plus the recipients that appear
/// in no header.
#[derive(Debug, Clone, Copy, Default)]
pub struct Outgoing<'a> {
    /// The message.
    pub email: Email<'a>,
    /// Blind-copy recipients.
    pub bcc: &'a [&'a str],
    /// Who the message is really from and to, where that differs from its
    /// headers.
    pub envelope: Envelope<'a>,
}

impl<'a> From<Email<'a>> for Outgoing<'a> {
    fn from(email: Email<'a>) -> Self {
        Outgoing { email, ..Outgoing::default() }
    }
}

impl Outgoing<'_> {
    /// How many recipients the message goes to, valid or not.
    pub fn recipients(&self) -> usize {
        match self.envelope.to.len() {
            0 => self.email.to.len() + self.email.cc.len() + self.bcc.len(),
            n => n,
        }
    }
}

/// The SMTP envelope, separate from the headers people see. The default
/// derives it from them.
///
/// Set [`to`](Self::to) to deliver one copy per recipient while each still
/// shows the whole To line, and [`from`](Self::from) for a return path that
/// tells you which recipient bounced. Provider APIs cannot do either: they
/// refuse the message with [`Error::EnvelopeUnsupported`] rather than mail
/// people the envelope leaves out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// The return path, where bounces go; `Some("")` for none (`<>`).
    /// `None` uses [`Email::from`].
    pub from: Option<&'a str>,
    /// Exactly who gets the message. Unless empty, it replaces To, Cc and
    /// Bcc for delivery, so a Bcc recipient must be named here too.
    pub to: &'a [&'a str],
}

impl Envelope<'_> {
    /// Whether nothing is overridden.
    pub fn is_default(&self) -> bool {
        self.from.is_none() && self.to.is_empty()
    }
}

/// A recipient the message did not go to, although it went to others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    /// The recipient, as the server saw it or as given.
    pub address: String,
    /// The SMTP reply code, or 0 when the address is malformed and was
    /// never offered to the server.
    pub code: u16,
    /// The server's words.
    pub text: String,
}

impl Rejected {
    /// Whether trying this recipient again is pointless (5xx, or a
    /// malformed address).
    pub fn is_permanent(&self) -> bool {
        !(400..500).contains(&self.code)
    }
}

/// What came of a successful send.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Receipt {
    /// Recipients refused while others were accepted. Provider APIs
    /// report these later, through webhooks.
    pub rejected: Vec<Rejected>,
}

/// Anything that can deliver a message.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Sender {
    /// Deliver `message`. Senders that reach a network retry transient
    /// failures themselves, so an error is final.
    async fn send(&mut self, message: &Outgoing<'_>) -> Result<Receipt, Error>;

    /// Check that the sender can reach and log in to its server.
    async fn ping(&mut self) -> Result<(), Error>;
}

impl<S: Sender> Sender for &mut S {
    async fn send(&mut self, message: &Outgoing<'_>) -> Result<Receipt, Error> {
        S::send(self, message).await
    }
    async fn ping(&mut self) -> Result<(), Error> {
        S::ping(self).await
    }
}

/// Why a message was not sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The transport failed. [`Error::downcast_ref`] gives its own error.
    Transport {
        /// Whether sending later may work.
        retryable: bool,
        /// The delay the server asked for.
        retry_after: Option<Duration>,
        /// The transport's error.
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Every sender [`Failover`] tried failed, in order.
    Failover(Vec<Error>),
    /// [`Failover`] has no senders.
    NoSenders,
    /// This sender cannot deliver to an [`Envelope`] of your own.
    EnvelopeUnsupported,
    /// The message names nobody to send to.
    NoRecipients,
    /// Every recipient is on the suppression list.
    AllSuppressed,
    /// The suppression list could not be read, so nothing was sent.
    SuppressionLookup(Box<dyn StdError + Send + Sync>),
    /// [`RequireOneClick`] saw a message without the RFC 8058 headers.
    OneClickRequired,
    /// [`Background::stop_now`] interrupted the send. It may or may not
    /// have been delivered.
    Interrupted,
    /// The sender panicked, with this message.
    Panicked(String),
}

impl Error {
    /// Wrap a transport's error, keeping its retry classification.
    pub fn transport<E: Retryable + StdError + Send + Sync + 'static>(e: E) -> Error {
        Error::Transport { retryable: e.is_retryable(), retry_after: e.retry_after(), source: Box::new(e) }
    }

    /// A failure that sending again will not fix.
    pub fn permanent(e: impl Into<Box<dyn StdError + Send + Sync>>) -> Error {
        Error::Transport { retryable: false, retry_after: None, source: e.into() }
    }

    /// A failure that may pass.
    pub fn transient(e: impl Into<Box<dyn StdError + Send + Sync>>) -> Error {
        Error::Transport { retryable: true, retry_after: None, source: e.into() }
    }

    /// The transport's own error, if it is an `E`. After a failover, the
    /// first `E` of any sender.
    pub fn downcast_ref<E: StdError + 'static>(&self) -> Option<&E> {
        match self {
            Error::Transport { source, .. } | Error::SuppressionLookup(source) => source.downcast_ref(),
            Error::Failover(all) => all.iter().find_map(Error::downcast_ref),
            _ => None,
        }
    }
}

impl Retryable for Error {
    fn is_retryable(&self) -> bool {
        match self {
            Error::Transport { retryable, .. } => *retryable,
            Error::SuppressionLookup(_) => true,
            // The last one either gave up on the message or was the last hope.
            Error::Failover(all) => all.last().is_some_and(Retryable::is_retryable),
            _ => false,
        }
    }

    fn retry_after(&self) -> Option<Duration> {
        match self {
            Error::Transport { retry_after, .. } => *retry_after,
            // Worth trying again as soon as one sender is.
            Error::Failover(all) if self.is_retryable() => all
                .iter()
                .filter(|e| e.is_retryable())
                .map(Retryable::retry_after)
                .reduce(|a, b| a.zip(b).map(|(a, b)| a.min(b)))
                .flatten(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Transport { source, .. } => write!(f, "{source}"),
            Error::Failover(all) => {
                f.write_str("every sender failed: ")?;
                all.iter().enumerate().try_for_each(|(i, e)| write!(f, "{}{e}", if i > 0 { "; " } else { "" }))
            }
            Error::NoSenders => f.write_str("there are no senders"),
            Error::EnvelopeUnsupported => {
                f.write_str("this sender cannot deliver to a separate envelope, only to To, Cc and Bcc")
            }
            Error::NoRecipients => f.write_str("the message has no recipients"),
            Error::AllSuppressed => f.write_str("every recipient is suppressed"),
            Error::SuppressionLookup(e) => write!(f, "suppression lookup failed: {e}"),
            Error::OneClickRequired => {
                f.write_str("bulk mail needs List-Unsubscribe (https) and List-Unsubscribe-Post headers; see OneClick")
            }
            Error::Interrupted => f.write_str("the send was interrupted"),
            Error::Panicked(what) => write!(f, "the sender panicked: {what}"),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            // `Transport` prints its source, so its source is one deeper.
            Error::Transport { source, .. } => source.source(),
            Error::SuppressionLookup(e) => Some(&**e),
            _ => None,
        }
    }
}

/// Empty `v` and hand its storage on for elements borrowed for another
/// lifetime. The standard library reuses the allocation when the layouts
/// match, as they do here (`tests/alloc.rs` checks).
pub(crate) fn recycle<A, B>(mut v: Vec<A>) -> Vec<B> {
    v.clear();
    v.into_iter().filter_map(|_| None).collect()
}
