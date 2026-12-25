//! A receiver without a server.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use kinetio::future::{Either, select};
use kinetio::sync::{CancellationToken, Notify};
use mailo_receive::{Batch, Error, Received, Receiver, Search};

type MakeError = Rc<dyn Fn() -> Error>;

struct Mail {
    uid: u32,
    arrived: i64,
    seen: bool,
    raw: Vec<u8>,
}

#[derive(Default)]
struct State {
    /// Oldest first.
    mail: Vec<Mail>,
    last_uid: u32,
    /// The last UID idle returned.
    idled: u32,
    fail: Option<MakeError>,
}

/// Returns the messages put in it, as a mailbox does: the double for code
/// that takes a [`Receiver`].
///
/// Clones share the messages: give one to the code under test and add mail
/// through another.
///
/// ```
/// use mailo_receive::{Batch, Receiver};
/// # kinetio::block_on(async {
/// let inbox = mailo_test::Inbox::new();
/// inbox.deliver("From: ann@example.com\r\nSubject: Hi\r\n\r\nHello");
///
/// let mut mail = Batch::new();
/// inbox.clone().receive(10, &mut mail).await.unwrap();
/// assert_eq!(mail[0].content().unwrap().subject(), "Hi");
/// # });
/// ```
#[derive(Clone, Default)]
pub struct Inbox(Rc<(RefCell<State>, Notify)>);

impl fmt::Debug for Inbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inbox").field("messages", &self.0.0.borrow().mail.len()).finish_non_exhaustive()
    }
}

impl Inbox {
    /// An empty mailbox.
    pub fn new() -> Inbox {
        Inbox::default()
    }

    /// Put an unread message in it and wake [`Receiver::idle`]. Returns the
    /// UID.
    pub fn deliver(&self, message: impl Into<Vec<u8>>) -> u32 {
        self.deliver_at(message, mailo_time::now())
    }

    /// [`deliver`](Self::deliver) with an arrival date (Unix time).
    pub fn deliver_at(&self, message: impl Into<Vec<u8>>, arrived: i64) -> u32 {
        let mut s = self.0.0.borrow_mut();
        s.last_uid += 1;
        let uid = s.last_uid;
        s.mail.push(Mail { uid, arrived, seen: false, raw: message.into() });
        self.0.1.notify_waiters();
        uid
    }

    /// Mark a message as read.
    pub fn mark_seen(&self, uid: u32) {
        self.0.0.borrow_mut().mail.iter_mut().filter(|m| m.uid == uid).for_each(|m| m.seen = true);
    }

    /// Make every call fail with the error `f` returns.
    pub fn fail_with(&self, f: impl Fn() -> Error + 'static) {
        self.0.0.borrow_mut().fail = Some(Rc::new(f));
        self.0.1.notify_waiters();
    }

    /// Stop failing.
    pub fn recover(&self) {
        self.0.0.borrow_mut().fail = None;
    }

    fn check(&self) -> Result<(), Error> {
        let fail = self.0.0.borrow().fail.clone();
        fail.map_or(Ok(()), |f| Err(f()))
    }
}

fn add(m: &Mail, mail: &mut Batch) {
    mail.add(&m.raw, |r| {
        r.uid = m.uid;
        r.arrived = Some(m.arrived);
        r.mailbox = Some("INBOX".into());
        if m.seen {
            r.flags.push_str("\\Seen");
        }
    });
}

fn matches(m: &Received, what: &Search<'_>) -> bool {
    // As in IMAP, dates are compared without the time.
    let day = |t: i64| t.div_euclid(86_400);
    let arrived = day(m.arrived.unwrap_or(0));
    let holds = |s: &str, want: Option<&str>| want.is_none_or(|w| s.to_lowercase().contains(&w.to_lowercase()));
    let Ok(c) = m.content() else { return *what == Search::default() };
    holds(c.from(), what.from)
        && holds(c.subject(), what.subject)
        && holds(c.message_id(), what.message_id)
        && (what.to.is_none() || c.to().any(|(name, addr)| holds(&format!("{name} <{addr}>"), what.to)))
        && what.since.is_none_or(|t| arrived >= day(t))
        && what.before.is_none_or(|t| arrived < day(t))
        && !(what.unseen && m.is_seen())
}

impl Receiver for Inbox {
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        self.search(&Search::default(), limit, mail).await
    }

    async fn search(&mut self, what: &Search<'_>, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        if limit == 0 {
            return Err(Error::InvalidLimit);
        }
        self.check()?;
        self.0.0.borrow().mail.iter().rev().for_each(|m| add(m, mail));
        let mut left = limit;
        mail.retain(|m| {
            let keep = left > 0 && matches(m, what);
            left -= usize::from(keep);
            keep
        });
        Ok(())
    }

    async fn idle(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        loop {
            if stop.is_cancelled() {
                return Ok(());
            }
            self.check()?;
            {
                let mut s = self.0.0.borrow_mut();
                s.mail.iter().filter(|m| m.uid > s.idled && !m.seen).for_each(|m| add(m, mail));
                s.idled = s.last_uid;
            }
            if !mail.is_empty() {
                return Ok(());
            }
            if let Either::Left(()) = select(stop.cancelled(), self.0.1.notified()).await {
                return Ok(());
            }
        }
    }

    async fn ping(&mut self) -> Result<(), Error> {
        self.check()
    }
}
