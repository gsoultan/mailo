//! A sender that remembers.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::rc::Rc;

use mailo_send::{Error, Outgoing, OwnedMessage, Receipt, Sender, normalize_address};

type Hook = Rc<dyn Fn(&OwnedMessage)>;
type MakeError = Rc<dyn Fn() -> Error>;

#[derive(Default)]
struct State {
    sent: Vec<OwnedMessage>,
    fail: Option<MakeError>,
    next: VecDeque<Option<Error>>,
    fail_ping: Option<MakeError>,
    on_send: Option<Hook>,
}

/// Records the messages sent through it instead of delivering them.
///
/// Clones share the record: give one to the code under test and keep
/// another to look at.
#[derive(Clone, Default)]
pub struct Recorder(Rc<RefCell<State>>);

impl fmt::Debug for Recorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recorder({})", self.summary())
    }
}

impl Recorder {
    /// Accepts everything until told otherwise.
    pub fn new() -> Recorder {
        Recorder::default()
    }

    /// Every message so far, oldest first.
    pub fn sent(&self) -> Vec<OwnedMessage> {
        self.0.borrow().sent.clone()
    }

    /// How many messages were sent.
    pub fn count(&self) -> usize {
        self.0.borrow().sent.len()
    }

    /// The newest message.
    pub fn last(&self) -> Option<OwnedMessage> {
        self.0.borrow().sent.last().cloned()
    }

    /// The messages that went to `address`: in To, Cc or Bcc, or in the
    /// envelope if the message has its own. Letter case and display names
    /// do not matter.
    pub fn to(&self, address: &str) -> Vec<OwnedMessage> {
        let want = normalize_address(address);
        let named = |l: &[String]| l.iter().any(|a| normalize_address(a) == want);
        self.0
            .borrow()
            .sent
            .iter()
            .filter(|m| {
                if m.envelope_to.is_empty() {
                    named(&m.to) || named(&m.cc) || named(&m.bcc)
                } else {
                    named(&m.envelope_to)
                }
            })
            .cloned()
            .collect()
    }

    /// Make every send fail with the error `f` returns.
    ///
    /// ```
    /// use mailo_send::Error;
    /// let sender = mailo_test::Recorder::new();
    /// sender.fail_with(|| Error::permanent("mailbox full"));
    /// ```
    pub fn fail_with(&self, f: impl Fn() -> Error + 'static) {
        self.0.borrow_mut().fail = Some(Rc::new(f));
    }

    /// Queue results for the next sends, one each: an error to fail with,
    /// or `None` to go on as usual. Later sends are not affected.
    pub fn fail_next(&self, results: impl IntoIterator<Item = Option<Error>>) {
        self.0.borrow_mut().next.extend(results);
    }

    /// Make every ping fail with the error `f` returns.
    pub fn fail_ping(&self, f: impl Fn() -> Error + 'static) {
        self.0.borrow_mut().fail_ping = Some(Rc::new(f));
    }

    /// Call `f` after each recorded message.
    pub fn on_send(&self, f: impl Fn(&OwnedMessage) + 'static) {
        self.0.borrow_mut().on_send = Some(Rc::new(f));
    }

    /// Forget the messages and stop failing. The [`on_send`](Self::on_send)
    /// callback stays.
    pub fn reset(&self) {
        let mut s = self.0.borrow_mut();
        let on_send = s.on_send.take();
        *s = State { on_send, ..State::default() };
    }

    /// The recorded messages, one per line, for assertion messages.
    pub fn summary(&self) -> String {
        let s = self.0.borrow();
        if s.sent.is_empty() {
            return "no messages were sent".to_owned();
        }
        let mut out = "messages sent:".to_owned();
        for (i, m) in s.sent.iter().enumerate() {
            let _ = write!(out, "\n  [{i}] to={:?} cc={:?} bcc={:?} subject={:?}", m.to, m.cc, m.bcc, m.subject);
        }
        out
    }
}

impl Sender for Recorder {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        // The callbacks run with the state released, so they may use the
        // recorder.
        let next = self.0.borrow_mut().next.pop_front().flatten();
        if let Some(e) = next {
            return Err(e);
        }
        let fail = self.0.borrow().fail.clone();
        if let Some(f) = fail {
            return Err(f());
        }
        let m = OwnedMessage::from(m);
        self.0.borrow_mut().sent.push(m.clone());
        let hook = self.0.borrow().on_send.clone();
        if let Some(f) = hook {
            f(&m);
        }
        Ok(Receipt::default())
    }

    async fn ping(&mut self) -> Result<(), Error> {
        let fail = self.0.borrow().fail_ping.clone();
        fail.map_or(Ok(()), |f| Err(f()))
    }
}
