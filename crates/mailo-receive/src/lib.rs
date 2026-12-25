//! Reading mail, whatever the protocol.
//!
//! * [`Receiver`]: the trait. Code that reads mail takes one, so tests can
//!   pass `mailo_test::Inbox` instead of a server.
//! * [`ImapReceiver`] (feature `imap`) and [`Pop3Receiver`] (feature
//!   `pop3`): they connect when needed, log in with a password or OAuth,
//!   and retry what may work the second time.
//! * [`Batch`]: the messages. Keep it for the next call and reading mail
//!   allocates nothing once its buffers have grown.
//! * [`AroundReceive`]: your own function around every call.
//!
//! ```no_run
//! use mailo_receive::{Batch, ImapReceiver, Receiver, imap};
//! # use mailo_receive::Error;
//! # async fn handle(_: &mailo_mime::Extracted) {}
//! # async fn run() -> Result<(), Error> {
//! let mut config = imap::Config::new("imap.example.com", 993);
//! config.credentials = Some(imap::Credentials::Password { user: "me".into(), pass: "secret".into() });
//! let mut inbox = ImapReceiver::new(config);
//!
//! let mut mail = Batch::new();
//! inbox.receive(10, &mut mail).await?;
//! for m in mail.iter() {
//!     match m.content() {
//!         Ok(content) => handle(content).await,
//!         Err(why) => eprintln!("message {} left alone: {why}", m.uid),
//!     }
//! }
//! inbox.mark_seen(mail.uids()).await?;
//! # Ok(())
//! # }
//! ```
//!
//! A mail server is not trusted: there are limits on the size of a message
//! and of a batch, and on every wait. A message that is over a limit or
//! cannot be read is in the batch all the same, with the [`Unread`] reason,
//! so nothing goes missing silently.
#![forbid(unsafe_code)]

mod batch;
#[cfg(feature = "imap")]
mod imap_receiver;
#[cfg(feature = "pop3")]
mod pop3_receiver;

use std::error::Error as StdError;
use std::fmt;
use std::time::Duration;

use kinetio::sync::CancellationToken;
use mailo_send::{Retryable, TokenError};

pub use batch::{Batch, Received, Unread};
#[cfg(feature = "imap")]
pub use imap_receiver::ImapReceiver;
/// The IMAP client, for its configuration.
#[cfg(feature = "imap")]
pub use mailo_imap::client as imap;
/// The POP3 client, for its configuration.
#[cfg(feature = "pop3")]
pub use mailo_pop3::client as pop3;
#[cfg(feature = "pop3")]
pub use pop3_receiver::Pop3Receiver;

/// Which messages [`Receiver::search`] finds: those that match everything
/// that is set. The default matches all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Search<'a> {
    /// Text in From, in any letter case.
    pub from: Option<&'a str>,
    /// Text in To.
    pub to: Option<&'a str>,
    /// Text in Subject.
    pub subject: Option<&'a str>,
    /// Text in Message-ID.
    pub message_id: Option<&'a str>,
    /// Arrived on this day or later (Unix time; servers look at the date
    /// only).
    pub since: Option<i64>,
    /// Arrived before this day (Unix time).
    pub before: Option<i64>,
    /// Not read yet.
    pub unseen: bool,
}

/// A source of messages.
///
/// Every call empties the [`Batch`] it is given and fills it again. Reading
/// changes nothing on the server, unless the receiver was told to: messages
/// are not marked as read.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Receiver {
    /// Get the newest messages, at most `limit`, newest first. A limit of 0
    /// is an error.
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error>;

    /// Get the newest messages that match, at most `limit`, newest first.
    async fn search(&mut self, what: &Search<'_>, limit: usize, mail: &mut Batch) -> Result<(), Error>;

    /// Wait for mail that has not been read or returned by an earlier call,
    /// in the order it arrived. `mail` is empty only when `stop` was
    /// cancelled.
    ///
    /// ```
    /// # use kinetio::sync::CancellationToken;
    /// # use mailo_receive::{Batch, Error, Receiver};
    /// async fn watch(inbox: &mut impl Receiver, stop: &CancellationToken) -> Result<(), Error> {
    ///     let mut mail = Batch::new();
    ///     loop {
    ///         inbox.idle(stop, &mut mail).await?;
    ///         if mail.is_empty() {
    ///             return Ok(());
    ///         }
    ///         println!("{} new", mail.len());
    ///     }
    /// }
    /// ```
    async fn idle(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<(), Error>;

    /// Check that the server can be reached and lets us in.
    async fn ping(&mut self) -> Result<(), Error>;
}

impl<R: Receiver> Receiver for &mut R {
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        R::receive(self, limit, mail).await
    }
    async fn search(&mut self, what: &Search<'_>, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        R::search(self, what, limit, mail).await
    }
    async fn idle(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<(), Error> {
        R::idle(self, stop, mail).await
    }
    async fn ping(&mut self) -> Result<(), Error> {
        R::ping(self).await
    }
}

/// A call [`AroundReceive`] was asked to make.
#[derive(Debug, Clone, Copy)]
pub enum Call<'a> {
    /// [`Receiver::receive`] with this limit.
    Receive(usize),
    /// [`Receiver::search`] with this limit.
    Search(&'a Search<'a>, usize),
    /// [`Receiver::idle`].
    Idle(&'a CancellationToken),
}

impl Call<'_> {
    /// Make the call.
    pub async fn run(self, receiver: &mut impl Receiver, mail: &mut Batch) -> Result<(), Error> {
        match self {
            Call::Receive(limit) => receiver.receive(limit, mail).await,
            Call::Search(what, limit) => receiver.search(what, limit, mail).await,
            Call::Idle(stop) => receiver.idle(stop, mail).await,
        }
    }
}

/// Runs a function around each call that reads mail: to log it, time it,
/// drop messages from the batch or refuse it. Pings go straight through.
///
/// ```
/// use mailo_receive::{AroundReceive, Batch, Call, Receiver};
/// # use mailo_receive::{Error, Search};
/// # use kinetio::sync::CancellationToken;
/// # struct Inbox;
/// # impl Receiver for Inbox {
/// #     async fn receive(&mut self, _: usize, m: &mut Batch) -> Result<(), Error> { m.clear(); m.add(b"From: a@b.c\r\n\r\n", |m| m.uid = 1); Ok(()) }
/// #     async fn search(&mut self, _: &Search<'_>, _: usize, _: &mut Batch) -> Result<(), Error> { Ok(()) }
/// #     async fn idle(&mut self, _: &CancellationToken, _: &mut Batch) -> Result<(), Error> { Ok(()) }
/// #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
/// # }
/// # kinetio::block_on(async {
/// let mut seen = 0;
/// let mut inbox = AroundReceive::new(Inbox, async |next: &mut Inbox, call: Call<'_>, mail: &mut Batch| {
///     call.run(next, mail).await?;
///     seen += mail.len();
///     Ok(())
/// });
/// inbox.receive(10, &mut Batch::new()).await?;
/// drop(inbox);
/// assert_eq!(seen, 1);
/// # Ok::<(), Error>(())
/// # }).unwrap();
/// ```
#[derive(Clone)]
pub struct AroundReceive<R, F> {
    inner: R,
    f: F,
}

impl<R: fmt::Debug, F> fmt::Debug for AroundReceive<R, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AroundReceive").field("inner", &self.inner).finish_non_exhaustive()
    }
}

impl<R, F: AsyncFnMut(&mut R, Call<'_>, &mut Batch) -> Result<(), Error>> AroundReceive<R, F> {
    /// Call `f` instead of `inner`, which it is given.
    pub fn new(inner: R, f: F) -> AroundReceive<R, F> {
        AroundReceive { inner, f }
    }

    /// The wrapped receiver.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Receiver, F: AsyncFnMut(&mut R, Call<'_>, &mut Batch) -> Result<(), Error>> Receiver for AroundReceive<R, F> {
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        (self.f)(&mut self.inner, Call::Receive(limit), mail).await
    }
    async fn search(&mut self, what: &Search<'_>, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        (self.f)(&mut self.inner, Call::Search(what, limit), mail).await
    }
    async fn idle(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<(), Error> {
        (self.f)(&mut self.inner, Call::Idle(stop), mail).await
    }
    async fn ping(&mut self) -> Result<(), Error> {
        self.inner.ping().await
    }
}

/// Why mail could not be read.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The IMAP connection failed or the server said no.
    #[cfg(feature = "imap")]
    Imap(mailo_imap::client::Error),
    /// The POP3 connection failed or the server said no.
    #[cfg(feature = "pop3")]
    Pop3(mailo_pop3::client::Error),
    /// There is no access token to log in with.
    Token(TokenError),
    /// The messages were received, and are in the batch, but may not have
    /// been deleted from the server.
    NotDeleted(Box<dyn StdError + Send + Sync>),
    /// The limit is 0.
    InvalidLimit,
    /// No UIDs were given, or one of them is 0. An empty list is refused
    /// because it is more likely a mistake than a wish to do nothing.
    InvalidUids,
    /// The server renumbered the mailbox since the messages were received,
    /// so their UIDs may now name other messages. Nothing was changed;
    /// receive them again.
    UidsChanged,
    /// This receiver cannot do that.
    Unsupported(&'static str),
    /// Another receiver's error.
    Other {
        /// Whether trying again may help.
        retryable: bool,
        /// The error.
        source: Box<dyn StdError + Send + Sync>,
    },
}

impl Error {
    /// A failure of a receiver of your own that may pass.
    pub fn transient(e: impl Into<Box<dyn StdError + Send + Sync>>) -> Error {
        Error::Other { retryable: true, source: e.into() }
    }

    /// A failure of a receiver of your own that will not.
    pub fn permanent(e: impl Into<Box<dyn StdError + Send + Sync>>) -> Error {
        Error::Other { retryable: false, source: e.into() }
    }
}

impl Retryable for Error {
    fn is_retryable(&self) -> bool {
        match self {
            #[cfg(feature = "imap")]
            Error::Imap(e) => e.is_retryable(),
            #[cfg(feature = "pop3")]
            Error::Pop3(e) => e.is_retryable(),
            Error::Token(e) => e.is_retryable(),
            Error::Other { retryable, .. } => *retryable,
            _ => false,
        }
    }

    fn retry_after(&self) -> Option<Duration> {
        match self {
            Error::Token(e) => e.retry_after(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "imap")]
            Error::Imap(e) => write!(f, "{e}"),
            #[cfg(feature = "pop3")]
            Error::Pop3(e) => write!(f, "{e}"),
            Error::Token(e) => write!(f, "{e}"),
            Error::NotDeleted(e) => write!(f, "messages were received but may not be deleted: {e}"),
            Error::InvalidLimit => f.write_str("the limit must be at least 1"),
            Error::InvalidUids => f.write_str("no message UIDs given, or one of them is 0"),
            Error::UidsChanged => f.write_str("the mailbox was renumbered; receive the messages again"),
            Error::Unsupported(what) => write!(f, "{what} is not supported"),
            Error::Other { source, .. } => write!(f, "{source}"),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            #[cfg(feature = "imap")]
            Error::Imap(e) => e.source(),
            #[cfg(feature = "pop3")]
            Error::Pop3(e) => e.source(),
            Error::Token(e) => e.source(),
            Error::NotDeleted(e) => Some(&**e),
            Error::Other { source, .. } => source.source(),
            _ => None,
        }
    }
}

#[cfg(feature = "imap")]
impl From<mailo_imap::client::Error> for Error {
    fn from(e: mailo_imap::client::Error) -> Error {
        Error::Imap(e)
    }
}

#[cfg(feature = "pop3")]
impl From<mailo_pop3::client::Error> for Error {
    fn from(e: mailo_pop3::client::Error) -> Error {
        Error::Pop3(e)
    }
}

impl From<TokenError> for Error {
    fn from(e: TokenError) -> Error {
        Error::Token(e)
    }
}
