//! An SMTP server that keeps what it receives.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::io;
use std::rc::Rc;

use kinetio::sync::CancellationToken;
use mailo_smtp::server::{Config, Handler, Info, Login, Peer, Response, Server, Session, proto::MailArgs};

use crate::net::{HOST, Listening, listen};

/// How a [`FakeSmtp`] treats recipients.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// Accept them.
    #[default]
    None,
    /// Refuse them for good (550).
    Permanent,
    /// Refuse them for now (451).
    Transient,
    /// Never answer, to run into time limits.
    Silent,
}

/// One message a [`FakeSmtp`] accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delivery {
    /// `MAIL FROM`; empty for bounces.
    pub from: String,
    /// The accepted `RCPT TO` addresses, in order.
    pub to: Vec<String>,
    /// The message as it arrived, dot-stuffing removed.
    pub message: Vec<u8>,
}

#[derive(Default)]
struct State {
    fault: Cell<Fault>,
    refused: RefCell<Vec<(String, Response)>>,
    login: Option<(String, String)>,
    rcpt_attempts: Cell<usize>,
    deliveries: RefCell<Vec<Delivery>>,
}

struct Accept(Rc<State>);

impl Handler for Accept {
    type Session = Conversation;
    fn open(&self, _: &Peer) -> Result<Conversation, Response> {
        Ok(Conversation { state: Rc::clone(&self.0), now: Delivery::default() })
    }
}

struct Conversation {
    state: Rc<State>,
    now: Delivery,
}

impl Session for Conversation {
    async fn auth(&mut self, _: &Info<'_>, login: &Login<'_>) -> Result<(), Response> {
        match &self.state.login {
            Some((u, p)) if u == login.user && p == login.pass => Ok(()),
            _ => Err(Response::BAD_CREDENTIALS),
        }
    }

    async fn mail(&mut self, _: &Info<'_>, from: &str, _: &MailArgs) -> Result<(), Response> {
        self.now = Delivery { from: from.to_owned(), ..Delivery::default() };
        Ok(())
    }

    async fn rcpt(&mut self, _: &Info<'_>, to: &str) -> Result<(), Response> {
        self.state.rcpt_attempts.set(self.state.rcpt_attempts.get() + 1);
        match self.state.fault.get() {
            Fault::None => {}
            Fault::Permanent => return Err(Response::NO_MAILBOX),
            Fault::Transient => return Err(Response::TEMPORARY),
            Fault::Silent => std::future::pending().await,
        }
        if let Some((_, r)) = self.state.refused.borrow().iter().find(|(a, _)| a.eq_ignore_ascii_case(to)) {
            return Err(r.clone());
        }
        self.now.to.push(to.to_owned());
        Ok(())
    }

    async fn data(&mut self, _: &Info<'_>, message: &[u8]) -> Result<Option<Response>, Response> {
        let mut d = std::mem::take(&mut self.now);
        d.message = message.to_vec();
        self.state.deliveries.borrow_mut().push(d);
        Ok(None)
    }
}

/// An SMTP server on loopback, without TLS. It accepts all mail until
/// given a [`Fault`].
pub struct FakeSmtp {
    state: Rc<State>,
    net: Listening,
}

impl fmt::Debug for FakeSmtp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeSmtp").field("port", &self.port()).field("fault", &self.state.fault).finish_non_exhaustive()
    }
}

impl FakeSmtp {
    /// Start one that asks for no login.
    pub fn start() -> io::Result<FakeSmtp> {
        FakeSmtp::with(State::default())
    }

    /// Start one that takes mail only after this login.
    pub fn with_login(user: &str, pass: &str) -> io::Result<FakeSmtp> {
        FakeSmtp::with(State { login: Some((user.to_owned(), pass.to_owned())), ..State::default() })
    }

    fn with(state: State) -> io::Result<FakeSmtp> {
        let state = Rc::new(state);
        let mut cfg = Config::new("fake.test");
        cfg.allow_insecure_auth = state.login.is_some();
        cfg.require_auth = state.login.is_some();
        let server = Server::new(cfg, Accept(Rc::clone(&state)))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let net = listen(move |s, _| {
            let server = Rc::clone(&server);
            async move {
                server.handle(s.into_inner(), None, &CancellationToken::new()).await;
                Ok(())
            }
        })?;
        Ok(FakeSmtp { state, net })
    }

    /// The host to connect to.
    pub fn host(&self) -> &'static str {
        HOST
    }

    /// The port to connect to.
    pub fn port(&self) -> u16 {
        self.net.addr.port()
    }

    /// Change how recipients are treated from now on.
    pub fn set_fault(&self, fault: Fault) {
        self.state.fault.set(fault);
    }

    /// Refuse `address` for good (550) while accepting others.
    pub fn refuse(&self, address: &str) {
        self.refuse_with(address, Response::NO_MAILBOX);
    }

    /// Refuse `address` with this reply, while accepting others.
    pub fn refuse_with(&self, address: &str, reply: Response) {
        self.state.refused.borrow_mut().push((address.to_owned(), reply));
    }

    /// Connections opened so far.
    pub fn connections(&self) -> usize {
        self.net.connections.get()
    }

    /// `RCPT TO` commands seen so far, refused ones included.
    pub fn rcpt_attempts(&self) -> usize {
        self.state.rcpt_attempts.get()
    }

    /// The accepted messages, oldest first.
    pub fn deliveries(&self) -> Vec<Delivery> {
        self.state.deliveries.borrow().clone()
    }
}
