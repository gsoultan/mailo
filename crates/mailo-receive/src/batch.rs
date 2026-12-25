//! Received messages, in buffers that are used again.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use mailo_mime::{Extracted, Identity, ParseError};

/// Buffers kept from one use of a [`Batch`] to the next, so that one large
/// batch does not hold on to its memory for ever.
const KEEP_BYTES: usize = 16 * 1024 * 1024;

/// Why a message in a [`Batch`] has no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unread {
    /// Larger than the receiver accepts.
    TooLarge,
    /// The batch is full: the other messages use up the bytes it may hold.
    /// Ask for this one on its own.
    NoRoom,
    /// The server would not hand it over.
    Refused,
    /// It is not a well-formed message. [`Received::raw`] has the bytes.
    Malformed(ParseError),
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unread::TooLarge => f.write_str("the message is larger than the limit"),
            Unread::NoRoom => f.write_str("the batch is full"),
            Unread::Refused => f.write_str("the server did not return the message"),
            Unread::Malformed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Unread {}

/// One message.
#[derive(Debug)]
#[non_exhaustive]
pub struct Received {
    /// The IMAP UID, which [`ImapReceiver`](crate::ImapReceiver) takes to
    /// mark, move or delete the message. 0 where there is none (POP3).
    pub uid: u32,
    /// Size in bytes, as the server states it.
    pub size: u64,
    /// When it arrived in the mailbox (Unix time), if the server says.
    pub arrived: Option<i64>,
    /// IMAP flags with spaces between them, such as `\Seen \Flagged`.
    pub flags: String,
    /// The mailbox it was in, where there is one (IMAP).
    pub mailbox: Option<Arc<str>>,
    raw: Vec<u8>,
    content: Extracted,
    pub(crate) unread: Option<Unread>,
    /// Not fetched yet.
    pub(crate) pending: bool,
}

impl Received {
    fn new() -> Received {
        Received {
            uid: 0,
            size: 0,
            arrived: None,
            flags: String::new(),
            mailbox: None,
            raw: Vec::new(),
            content: Extracted::new(),
            unread: None,
            pending: false,
        }
    }

    /// The addresses, subject, text and attachments, or why there are none.
    pub fn content(&self) -> Result<&Extracted, Unread> {
        match self.unread {
            Some(why) => Err(why),
            None => Ok(&self.content),
        }
    }

    /// The message as it was sent, for `mailo-bounce` or a DKIM check.
    /// Empty if it was not fetched.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Whether `flag` is set, such as `\Answered`.
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.split_ascii_whitespace().any(|f| f.eq_ignore_ascii_case(flag))
    }

    /// Whether it is marked as read.
    pub fn is_seen(&self) -> bool {
        self.has_flag("\\Seen")
    }

    /// What tells this message from others, to skip those already handled;
    /// see [`Extracted::identity`].
    pub fn identity(&self) -> Option<Identity<'_>> {
        let at = self.mailbox.as_deref().map(|m| (m, self.uid)).filter(|_| self.uid != 0);
        match self.content() {
            Ok(c) => c.identity(at),
            Err(_) => at.map(|(mailbox, uid)| Identity::Uid { mailbox, uid }),
        }
    }

    /// Store the message.
    pub(crate) fn load(&mut self, raw: &[u8]) {
        self.raw.clear();
        self.raw.extend_from_slice(raw);
        self.pending = false;
        self.unread = self.content.read(raw).err().map(Unread::Malformed);
    }

    /// Bytes of memory held, roughly.
    fn held(&self) -> usize {
        // The extracted text is about as long as the message.
        self.raw.capacity().saturating_mul(2).saturating_add(self.flags.capacity())
    }
}

/// The messages a [`Receiver`](crate::Receiver) returned: a slice of
/// [`Received`].
///
/// Pass the same one to every call. The buffers of the last messages, up to
/// 16 MiB, are used for the next.
#[derive(Debug, Default)]
pub struct Batch {
    mail: Vec<Received>,
    spare: Vec<Received>,
}

impl Batch {
    /// An empty batch.
    pub fn new() -> Batch {
        Batch::default()
    }

    /// Remove the messages.
    pub fn clear(&mut self) {
        let mut kept: usize = self.spare.iter().map(Received::held).sum();
        // Backwards, so that the first message gets the same buffers again.
        while let Some(m) = self.mail.pop() {
            kept = kept.saturating_add(m.held());
            if kept > KEEP_BYTES {
                break;
            }
            self.spare.push(m);
        }
        self.mail.clear();
    }

    /// Add a message, for a [`Receiver`](crate::Receiver) of your own.
    /// `f` sets what else is known about it, such as its UID.
    pub fn add(&mut self, raw: &[u8], f: impl FnOnce(&mut Received)) {
        self.put(|m| {
            m.size = raw.len() as u64;
            m.load(raw);
            f(m);
        });
    }

    pub(crate) fn put(&mut self, f: impl FnOnce(&mut Received)) {
        let mut m = self.spare.pop().unwrap_or_else(Received::new);
        m.uid = 0;
        m.size = 0;
        m.arrived = None;
        m.flags.clear();
        m.mailbox = None;
        m.raw.clear();
        m.unread = None;
        m.pending = false;
        f(&mut m);
        self.mail.push(m);
    }

    /// Keep only the messages `f` returns true for.
    pub fn retain(&mut self, f: impl FnMut(&Received) -> bool) {
        self.mail.retain(f);
    }

    /// The UIDs, for [`ImapReceiver::mark_seen`](crate::ImapReceiver::mark_seen)
    /// and the like.
    pub fn uids(&self) -> impl Iterator<Item = u32> + '_ {
        self.mail.iter().map(|m| m.uid).filter(|&u| u != 0)
    }

    #[cfg(feature = "imap")]
    pub(crate) fn mail(&mut self) -> &mut Vec<Received> {
        &mut self.mail
    }
}

impl Deref for Batch {
    type Target = [Received];
    fn deref(&self) -> &[Received] {
        &self.mail
    }
}

impl<'a> IntoIterator for &'a Batch {
    type Item = &'a Received;
    type IntoIter = std::slice::Iter<'a, Received>;
    fn into_iter(self) -> Self::IntoIter {
        self.mail.iter()
    }
}
