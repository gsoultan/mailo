//! SMTP server (submission and receiving), on kinetio.
//!
//! * [`proto`]: the protocol without I/O (command parsing, replies, the
//!   DATA decoder). Testable and fuzzable on its own.
//! * [`Server`]: the listener. Accepts connections, caps how many are
//!   open, and stops gracefully on a [`CancellationToken`].
//! * [`Handler`] and [`Session`]: what the application supplies. A session
//!   sees the login, the envelope and the finished message, and answers
//!   each with `Ok` or a [`Response`] that refuses it.
//!
//! Offered: PIPELINING (replies to a batch of commands go out in one
//! write), CHUNKING (BDAT: a whole transaction in one write and one
//! reply, no dot-stuffing), 8BITMIME, SMTPUTF8, ENHANCEDSTATUSCODES, SIZE, STARTTLS and
//! implicit TLS (RFC 8314), AUTH PLAIN and LOGIN. AUTH is refused on a
//! connection without TLS unless the configuration allows it.
//!
//! Every wait has a time limit, every input has a size limit, and a
//! client that keeps sending bad commands is disconnected. Once a
//! connection is warm, a message costs no allocation in the server: the
//! line, reply and message buffers are reused, and a buffer that grew for
//! a large message shrinks back afterwards.
//!
//! kinetio runs one runtime per core and its tasks stay on their core, so
//! a `Server` is not `Send`: start one per core, each on its own listener
//! (`TcpListener::bind_reuseport`), so the kernel spreads connections.

pub mod proto;

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use kinetio::future::{Either, select};
use kinetio::io::{AsyncRead, AsyncWrite, BufStream, PollStream, RingStream};
use kinetio::net::TcpListener;
use kinetio::sync::{CancellationToken, Notify};
use kinetio::time::{sleep, timeout};
use kinetio_http_tls::{Connection, ServerConfig};

use crate::client::{Raw, Transport};
use crate::proto::Enhanced;
use crate::tls::TlsStream;
use proto::{Command, DataDecoder, MailArgs, Offer, enh};

/// A reply that refuses (or, for [`Session::data`], answers) a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Reply code: 4xx asks the client to retry later, 5xx refuses for good.
    pub code: u16,
    /// Enhanced status code (RFC 3463).
    pub enhanced: Enhanced,
    /// Reply text; `\n` separates lines.
    pub text: Cow<'static, str>,
}

impl Response {
    /// A reply with fixed text (no allocation).
    pub const fn new(code: u16, enhanced: Enhanced, text: &'static str) -> Response {
        Response { code, enhanced, text: Cow::Borrowed(text) }
    }

    /// A reply with text built at run time.
    pub fn with_text(code: u16, enhanced: Enhanced, text: impl Into<Cow<'static, str>>) -> Response {
        Response { code, enhanced, text: text.into() }
    }

    /// 451 4.3.0: a local problem; the client should retry.
    pub const TEMPORARY: Response = Response::new(451, enh(4, 3, 0), "Temporary failure, try again later");
    /// 535 5.7.8: wrong credentials.
    pub const BAD_CREDENTIALS: Response = Response::new(535, enh(5, 7, 8), "Authentication failed");
    /// 550 5.1.1: no such mailbox.
    pub const NO_MAILBOX: Response = Response::new(550, enh(5, 1, 1), "Mailbox unavailable");
    /// 550 5.7.1: refused by policy.
    pub const POLICY: Response = Response::new(550, enh(5, 7, 1), "Refused by policy");

    /// Whether this is a 4xx reply.
    pub fn is_transient(&self) -> bool {
        (400..500).contains(&self.code)
    }
}

impl fmt::Display for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.code, self.enhanced, self.text)
    }
}

impl std::error::Error for Response {}

/// The SASL mechanism a client logged in with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mechanism {
    /// `PLAIN` (RFC 4616).
    Plain,
    /// `LOGIN`.
    Login,
}

/// Credentials from AUTH. Borrowed from a buffer that is wiped as soon as
/// [`Session::auth`] returns: copy what must be kept.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Login<'a> {
    /// The mechanism used.
    pub mechanism: Mechanism,
    /// Authorisation identity (PLAIN only; usually empty).
    pub authzid: &'a str,
    /// User name.
    pub user: &'a str,
    /// Password.
    pub pass: &'a str,
}

impl fmt::Debug for Login<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("mechanism", &self.mechanism)
            .field("authzid", &self.authzid)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// What is known about a connection when it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// The client's address, if the transport has one.
    pub addr: Option<SocketAddr>,
    /// Whether the connection started with TLS (implicit TLS).
    pub tls: bool,
}

/// Envelope and state a session sees with each step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info<'a> {
    /// The client's address.
    pub peer: Option<SocketAddr>,
    /// The name the client gave in HELO or EHLO.
    pub helo: &'a str,
    /// Whether the connection is encrypted now.
    pub tls: bool,
    /// Whether AUTH succeeded.
    pub authenticated: bool,
}

/// Makes a [`Session`] for each connection.
pub trait Handler {
    /// The per-connection state.
    type Session: Session;

    /// A client connected. Return `Err` to refuse it with that reply (for
    /// example 554 5.7.1 for a blocked address); the connection is closed.
    fn open(&self, peer: &Peer) -> Result<Self::Session, Response>;
}

/// One SMTP conversation. The server calls these in protocol order and
/// never two at once. Methods are `async` and may wait (on a database, for
/// example); the session's time limits do not run while they do, so put a
/// limit on that work yourself.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Session {
    /// A client logged in. The default refuses every login.
    async fn auth(&mut self, info: &Info<'_>, login: &Login<'_>) -> Result<(), Response> {
        let _ = (info, login);
        Err(Response::BAD_CREDENTIALS)
    }

    /// `MAIL FROM`. `from` is empty for the null sender.
    async fn mail(&mut self, info: &Info<'_>, from: &str, args: &MailArgs) -> Result<(), Response>;

    /// `RCPT TO`, once per recipient. Refusing one keeps the others.
    async fn rcpt(&mut self, info: &Info<'_>, to: &str) -> Result<(), Response>;

    /// The complete message (dot-stuffing removed, line endings as sent),
    /// for the sender and the recipients accepted. `Ok` sends 250, with
    /// `Some` text if given (a queue id, say).
    async fn data(&mut self, info: &Info<'_>, message: &[u8]) -> Result<Option<Response>, Response>;

    /// The transaction was abandoned (RSET, a new MAIL, STARTTLS, or the
    /// connection ended). Forget the envelope.
    fn reset(&mut self) {}
}

/// Time limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Waiting for a command (RFC 5321 §4.5.3.2.7 asks for 5 minutes).
    pub command: Duration,
    /// Receiving a whole message after 354.
    pub data: Duration,
    /// Sending a reply.
    pub write: Duration,
    /// The TLS handshake.
    pub handshake: Duration,
    /// How long [`Server::serve`] waits for open sessions after a stop.
    pub shutdown: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            command: Duration::from_secs(300),
            data: Duration::from_secs(600),
            write: Duration::from_secs(60),
            handshake: Duration::from_secs(30),
            shutdown: Duration::from_secs(30),
        }
    }
}

/// Server settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The name in the greeting and the EHLO reply.
    pub hostname: String,
    /// Largest message accepted, in bytes (advertised as SIZE).
    pub max_message_bytes: usize,
    /// Most recipients in one message.
    pub max_recipients: usize,
    /// Most connections open at once on this server. Over the cap, a new
    /// connection gets 421 and is closed, so nobody waits in silence.
    pub max_connections: usize,
    /// Bad commands tolerated before the connection is closed.
    pub max_errors: u32,
    /// Failed logins tolerated before the connection is closed.
    pub max_auth_failures: u32,
    /// TLS certificate and key. Enables STARTTLS (or implicit TLS).
    pub tls: Option<ServerConfig>,
    /// TLS from the first byte (port 465) instead of STARTTLS.
    pub implicit_tls: bool,
    /// Offer AUTH on connections without TLS. Off by default: it puts
    /// credentials on the wire in the clear.
    pub allow_insecure_auth: bool,
    /// Refuse MAIL until AUTH succeeds (submission). On by default.
    pub require_auth: bool,
    /// Time limits.
    pub timeouts: Timeouts,
    /// Use io_uring send/receive queues when the runtime has them.
    pub prefer_ring: bool,
}

impl Config {
    /// Defaults for a submission server named `hostname`: 25 MiB messages,
    /// 100 recipients, 1024 connections, AUTH required.
    pub fn new(hostname: impl Into<String>) -> Config {
        Config {
            hostname: hostname.into(),
            max_message_bytes: 25 * 1024 * 1024,
            max_recipients: 100,
            max_connections: 1024,
            max_errors: 10,
            max_auth_failures: 3,
            tls: None,
            implicit_tls: false,
            allow_insecure_auth: false,
            require_auth: true,
            timeouts: Timeouts::default(),
            prefer_ring: true,
        }
    }
}

/// Counters, for metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Connections accepted (and handed a session).
    pub accepted: u64,
    /// Connections refused because the server was full.
    pub refused: u64,
    /// Connections open now.
    pub active: usize,
    /// Messages accepted with 250.
    pub messages: u64,
}

/// The read buffer of a connection. 16 KiB holds a full pipelined batch
/// and a TLS record's worth of message data.
const READ_BUFFER: usize = 16 * 1024;
/// Message buffers larger than this are shrunk back after the message.
const KEEP_MESSAGE_BUFFER: usize = 1024 * 1024;
/// ... to this.
const SHRUNK_MESSAGE_BUFFER: usize = 64 * 1024;

/// An SMTP server on one core.
pub struct Server<H> {
    cfg: Config,
    handler: H,
    active: Cell<usize>,
    accepted: Cell<u64>,
    refused: Cell<u64>,
    messages: Cell<u64>,
    idle: Notify,
}

impl<H> fmt::Debug for Server<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server").field("config", &self.cfg).field("stats", &self.stats()).finish_non_exhaustive()
    }
}

/// Why the server could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `implicit_tls` without a certificate.
    ImplicitTlsWithoutCertificate,
    /// A limit is zero.
    ZeroLimit(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::ImplicitTlsWithoutCertificate => f.write_str("implicit TLS needs a TLS certificate"),
            ConfigError::ZeroLimit(what) => write!(f, "{what} must be more than zero"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Guard that keeps the active count right however a session ends
/// (including when its task is dropped).
struct Active<'a, H>(&'a Server<H>);

impl<H> Drop for Active<'_, H> {
    fn drop(&mut self) {
        let s = self.0;
        s.active.set(s.active.get().saturating_sub(1));
        if s.active.get() == 0 {
            s.idle.notify_waiters();
        }
    }
}

impl<H> Server<H> {
    /// The settings.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        Stats {
            accepted: self.accepted.get(),
            refused: self.refused.get(),
            active: self.active.get(),
            messages: self.messages.get(),
        }
    }
}

impl<H: Handler + 'static> Server<H> {
    /// A server with `cfg`, handing connections to `handler`.
    pub fn new(cfg: Config, handler: H) -> Result<Rc<Server<H>>, ConfigError> {
        if cfg.implicit_tls && cfg.tls.is_none() {
            return Err(ConfigError::ImplicitTlsWithoutCertificate);
        }
        for (v, what) in [
            (cfg.max_message_bytes, "max_message_bytes"),
            (cfg.max_recipients, "max_recipients"),
            (cfg.max_connections, "max_connections"),
        ] {
            if v == 0 {
                return Err(ConfigError::ZeroLimit(what));
            }
        }
        Ok(Rc::new(Server {
            cfg,
            handler,
            active: Cell::new(0),
            accepted: Cell::new(0),
            refused: Cell::new(0),
            messages: Cell::new(0),
            idle: Notify::new(),
        }))
    }

    /// Accept connections on `listener` until `stop` is cancelled, then
    /// tell idle sessions to go (421), let sessions mid-message finish,
    /// and return once all have closed or the shutdown limit passes.
    pub async fn serve(self: Rc<Self>, listener: TcpListener, stop: CancellationToken) -> io::Result<()> {
        loop {
            let accepted = match select(listener.accept(), stop.cancelled()).await {
                Either::Left(r) => r,
                Either::Right(()) => break,
            };
            let (tcp, addr) = match accepted {
                Ok(c) => c,
                // Out of descriptors or a connection reset before accept:
                // pause briefly rather than spin, and keep serving.
                Err(_) => {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            if self.active.get() >= self.cfg.max_connections {
                self.refused.set(self.refused.get().saturating_add(1));
                // Best effort, and never waits: the socket buffer takes it.
                let _ = tcp.shutdown(std::net::Shutdown::Read);
                let mut raw = PollStream::new(tcp);
                let _ = timeout(
                    Duration::from_millis(100),
                    raw.write_all(b"421 4.3.2 Too many connections, try again later\r\n"),
                )
                .await;
                continue;
            }
            let _ = tcp.set_nodelay(true);
            let raw = if self.cfg.prefer_ring {
                match RingStream::try_new(tcp) {
                    Ok(r) => Raw::Ring(r),
                    Err((_, tcp)) => Raw::Poll(PollStream::new(tcp)),
                }
            } else {
                Raw::Poll(PollStream::new(tcp))
            };
            let srv = Rc::clone(&self);
            let stop = stop.child_token();
            // Count it now, so the cap holds before the task first runs.
            self.active.set(self.active.get() + 1);
            kinetio::spawn(async move {
                let guard = Active(&srv);
                srv.run(raw, Some(addr), &stop).await;
                drop(guard);
            });
        }
        // Stopped: wait for open sessions, within the limit.
        let wait = async {
            while self.active.get() > 0 {
                self.idle.notified().await;
            }
        };
        let _ = timeout(self.cfg.timeouts.shutdown, wait).await;
        Ok(())
    }

    /// Serve one connection already accepted, over any stream (a TCP
    /// stream, a Unix socket, or an in-memory pipe in tests). Returns when
    /// the conversation ends. Does not count against `max_connections`.
    pub async fn handle<S: AsyncRead + AsyncWrite>(
        &self,
        stream: S,
        addr: Option<SocketAddr>,
        stop: &CancellationToken,
    ) {
        self.active.set(self.active.get() + 1);
        let guard = Active(self);
        self.run(stream, addr, stop).await;
        drop(guard);
    }

    async fn run<S: AsyncRead + AsyncWrite>(&self, stream: S, addr: Option<SocketAddr>, stop: &CancellationToken) {
        let cfg = &self.cfg;
        let transport = match (&cfg.tls, cfg.implicit_tls) {
            (Some(tc), true) => {
                let Ok(conn) = Connection::server(tc) else { return };
                match timeout(cfg.timeouts.handshake, TlsStream::handshake(stream, conn)).await {
                    Ok(Ok(tls)) => Transport::Tls(Box::new(tls)),
                    _ => return,
                }
            }
            _ => Transport::Plain(stream),
        };
        let tls = matches!(transport, Transport::Tls(_));
        let mut c = Conn {
            io: BufStream::with_capacity(READ_BUFFER, transport),
            out: Vec::with_capacity(512),
            line: Vec::with_capacity(512),
            aux: Vec::new(),
            msg: Vec::new(),
            secret: Vec::new(),
            helo: String::new(),
            tls,
            authed: false,
            mail: false,
            rcpts: 0,
            chunked: false,
            over: false,
            errors: 0,
            auth_failures: 0,
        };
        let peer = Peer { addr, tls };
        let mut session = match self.handler.open(&peer) {
            Ok(s) => s,
            Err(r) => {
                c.reply(&r);
                let _ = c.flush(cfg.timeouts.write).await;
                let _ = c.io.shutdown().await;
                return;
            }
        };
        self.accepted.set(self.accepted.get().saturating_add(1));
        c.out.extend_from_slice(b"220 ");
        c.out.extend(cfg.hostname.bytes().filter(|&b| b > 0x20 && b != 0x7f));
        c.out.extend_from_slice(b" ESMTP ready\r\n");
        if c.flush(cfg.timeouts.write).await.is_ok() {
            self.converse(&mut c, &mut session, addr, stop).await;
        }
        session.reset();
        let _ = timeout(Duration::from_secs(1), c.io.shutdown()).await;
    }

    async fn converse<S: AsyncRead + AsyncWrite, T: Session>(
        &self,
        c: &mut Conn<S>,
        session: &mut T,
        addr: Option<SocketAddr>,
        stop: &CancellationToken,
    ) {
        let cfg = &self.cfg;
        loop {
            // Send the replies to a pipelined batch together: flush only
            // when no further command is already waiting.
            if c.io.buffer().is_empty() && !c.out.is_empty() && c.flush(cfg.timeouts.write).await.is_err() {
                return;
            }
            if stop.is_cancelled() {
                c.reply_raw(421, enh(4, 3, 2), "Server shutting down");
                let _ = c.flush(cfg.timeouts.write).await;
                return;
            }
            c.line.clear();
            let read = c.io.read_line(&mut c.line, proto::MAX_COMMAND_LINE);
            let n = match select(timeout(cfg.timeouts.command, read), stop.cancelled()).await {
                Either::Left(Ok(Ok(n))) => n,
                Either::Left(Ok(Err(e))) => {
                    if e.kind() == io::ErrorKind::InvalidData {
                        c.reply_raw(500, enh(5, 5, 2), "Line too long");
                        c.reply_raw(421, enh(4, 7, 0), "Closing connection");
                        let _ = c.flush(cfg.timeouts.write).await;
                    }
                    return;
                }
                Either::Left(Err(_)) => {
                    c.reply_raw(421, enh(4, 4, 2), "Idle too long, closing connection");
                    let _ = c.flush(cfg.timeouts.write).await;
                    return;
                }
                Either::Right(()) => continue, // replies 421 at the top
            };
            if n == 0 {
                return;
            }
            // `cmd` borrows the line; move the buffer out (no allocation)
            // so the session state can be borrowed mutably meanwhile.
            let line = std::mem::take(&mut c.line);
            let flow = match proto::parse_command(&line) {
                Ok(cmd) => self.step(c, session, addr, cmd).await,
                Err(e) => {
                    let (code, en, text) = e.reply();
                    c.reply_raw(code, en, text);
                    if c.count_error(cfg) { Flow::Continue } else { Flow::Close }
                }
            };
            c.line = line;
            if let Flow::Close = flow {
                let _ = c.flush(cfg.timeouts.write).await;
                return;
            }
        }
    }

    async fn step<S: AsyncRead + AsyncWrite, T: Session>(
        &self,
        c: &mut Conn<S>,
        session: &mut T,
        addr: Option<SocketAddr>,
        cmd: Command<'_>,
    ) -> Flow {
        let cfg = &self.cfg;
        match cmd {
            Command::Ehlo(name) | Command::Helo(name) => {
                let extended = matches!(cmd, Command::Ehlo(_));
                c.helo.clear();
                c.helo.push_str(name);
                c.end_transaction(session);
                if extended {
                    let offer = Offer {
                        size: cfg.max_message_bytes as u64,
                        starttls: cfg.tls.is_some() && !c.tls,
                        auth: !c.authed && (c.tls || cfg.allow_insecure_auth),
                    };
                    proto::ehlo_reply(&mut c.out, &cfg.hostname, offer);
                } else {
                    c.out.extend_from_slice(b"250 ");
                    c.out.extend(cfg.hostname.bytes().filter(|&b| b > 0x20 && b != 0x7f));
                    c.out.extend_from_slice(b"\r\n");
                }
            }
            Command::Noop => c.reply_raw(250, enh(2, 0, 0), "OK"),
            Command::Rset => {
                c.end_transaction(session);
                c.reply_raw(250, enh(2, 0, 0), "OK");
            }
            Command::Quit => {
                c.reply_raw(221, enh(2, 0, 0), "Bye");
                return Flow::Close;
            }
            Command::Vrfy => c.reply_raw(252, enh(2, 5, 0), "Cannot verify the user, but will accept the message"),
            Command::Expn => c.reply_raw(502, enh(5, 5, 1), "EXPN is not supported"),
            Command::Help => c.reply_raw(214, enh(2, 0, 0), "See RFC 5321"),
            Command::StartTls => return self.starttls(c, session).await,
            Command::Auth { mechanism, initial } => return self.auth(c, session, addr, mechanism, initial).await,
            Command::Mail { from, params } => {
                if c.helo.is_empty() {
                    c.reply_raw(503, enh(5, 5, 1), "Send EHLO or HELO first");
                } else if c.mail {
                    c.reply_raw(503, enh(5, 5, 1), "A transaction is already open; send RSET first");
                } else if cfg.require_auth && !c.authed {
                    c.reply_raw(530, enh(5, 7, 0), "Authentication required");
                } else if params.size.is_some_and(|n| n > cfg.max_message_bytes as u64) {
                    c.reply_raw(552, enh(5, 3, 4), "Message size exceeds the fixed limit");
                } else {
                    let info = c.info(addr);
                    match session.mail(&info, from, &params).await {
                        Ok(()) => {
                            c.mail = true;
                            c.rcpts = 0;
                            c.reply_raw(250, enh(2, 1, 0), "Sender OK");
                        }
                        Err(r) => c.reply(&r),
                    }
                }
            }
            Command::Rcpt { to } => {
                if !c.mail {
                    c.reply_raw(503, enh(5, 5, 1), "Send MAIL FROM first");
                } else if c.rcpts >= cfg.max_recipients {
                    c.reply_raw(452, enh(4, 5, 3), "Too many recipients");
                } else {
                    let info = c.info(addr);
                    match session.rcpt(&info, to).await {
                        Ok(()) => {
                            c.rcpts += 1;
                            c.reply_raw(250, enh(2, 1, 5), "Recipient OK");
                        }
                        Err(r) => c.reply(&r),
                    }
                }
            }
            Command::Data => return self.data(c, session, addr).await,
            Command::Bdat { size, last } => return self.bdat(c, session, addr, size, last).await,
        }
        Flow::Continue
    }

    async fn starttls<S: AsyncRead + AsyncWrite, T: Session>(&self, c: &mut Conn<S>, session: &mut T) -> Flow {
        let cfg = &self.cfg;
        let Some(tc) = cfg.tls.as_ref().filter(|_| !c.tls) else {
            c.reply_raw(503, enh(5, 5, 1), "TLS is not available");
            return Flow::Continue;
        };
        // RFC 3207 §5: STARTTLS must be the last command of a batch.
        // Anything after it arrived in the clear and could be injected
        // (CVE-2011-0411): refuse and close.
        if !c.io.buffer().is_empty() {
            c.reply_raw(554, enh(5, 5, 1), "Commands after STARTTLS are not allowed");
            return Flow::Close;
        }
        let Ok(conn) = Connection::server(tc) else {
            c.reply_raw(454, enh(4, 7, 0), "TLS not available due to a temporary reason");
            return Flow::Continue;
        };
        c.reply_raw(220, enh(2, 0, 0), "Ready to start TLS");
        if c.flush(cfg.timeouts.write).await.is_err() {
            return Flow::Close;
        }
        let io = std::mem::replace(&mut c.io, BufStream::with_capacity(0, Transport::Closed));
        let Transport::Plain(raw) = io.into_inner() else {
            return Flow::Close;
        };
        match timeout(cfg.timeouts.handshake, TlsStream::handshake(raw, conn)).await {
            Ok(Ok(tls)) => {
                c.io = BufStream::with_capacity(READ_BUFFER, Transport::Tls(Box::new(tls)));
                // Forget everything learnt before TLS (RFC 3207 §4.2).
                c.tls = true;
                c.helo.clear();
                c.authed = false;
                c.end_transaction(session);
                Flow::Continue
            }
            // The stream is gone: nothing more can be said.
            _ => Flow::Close,
        }
    }

    async fn auth<S: AsyncRead + AsyncWrite, T: Session>(
        &self,
        c: &mut Conn<S>,
        session: &mut T,
        addr: Option<SocketAddr>,
        mechanism: &str,
        initial: Option<&str>,
    ) -> Flow {
        let cfg = &self.cfg;
        if c.helo.is_empty() {
            c.reply_raw(503, enh(5, 5, 1), "Send EHLO first");
            return Flow::Continue;
        }
        if c.authed {
            c.reply_raw(503, enh(5, 5, 1), "Already authenticated");
            return Flow::Continue;
        }
        if c.mail {
            c.reply_raw(503, enh(5, 5, 1), "AUTH is not allowed during a transaction");
            return Flow::Continue;
        }
        if !c.tls && !cfg.allow_insecure_auth {
            c.reply_raw(538, enh(5, 7, 11), "Encryption required for requested authentication mechanism");
            return Flow::Continue;
        }
        let mech = if mechanism.eq_ignore_ascii_case("PLAIN") {
            Mechanism::Plain
        } else if mechanism.eq_ignore_ascii_case("LOGIN") {
            Mechanism::Login
        } else {
            c.reply_raw(504, enh(5, 5, 4), "Unrecognised authentication mechanism");
            return Flow::Continue;
        };
        // Gather the decoded secrets in `c.secret`: PLAIN gets one blob
        // (authzid\0user\0pass); LOGIN gets user\0pass.
        c.secret.clear();
        let got = match mech {
            Mechanism::Plain => match initial {
                Some(i) => decode_into(i.as_bytes(), &mut c.secret),
                None => c.challenge(b"334 \r\n", cfg).await,
            },
            Mechanism::Login => {
                // LOGIN may carry the user name as an initial response.
                let user = match initial {
                    Some(i) => decode_into(i.as_bytes(), &mut c.secret),
                    None => c.challenge(b"334 VXNlcm5hbWU6\r\n", cfg).await,
                };
                match user {
                    Ok(()) => {
                        c.secret.push(0);
                        c.challenge(b"334 UGFzc3dvcmQ6\r\n", cfg).await
                    }
                    e => e,
                }
            }
        };
        if let Err(e) = got {
            proto_wipe(&mut c.secret);
            return match e {
                Challenge::Cancelled => {
                    c.reply_raw(501, enh(5, 0, 0), "Authentication cancelled");
                    Flow::Continue
                }
                Challenge::Malformed => {
                    c.reply_raw(501, enh(5, 5, 2), "Cannot decode the response");
                    if c.count_error(cfg) { Flow::Continue } else { Flow::Close }
                }
                Challenge::Gone => Flow::Close,
            };
        }
        let result = match split_login(mech, &c.secret) {
            Some(login) => {
                let info = Info { peer: addr, helo: &c.helo, tls: c.tls, authenticated: false };
                session.auth(&info, &login).await
            }
            None => Err(Response::new(501, enh(5, 5, 2), "Malformed credentials")),
        };
        proto_wipe(&mut c.secret);
        match result {
            Ok(()) => {
                c.authed = true;
                c.reply_raw(235, enh(2, 7, 0), "Authentication successful");
                Flow::Continue
            }
            Err(r) => {
                c.reply(&r);
                c.auth_failures += 1;
                if c.auth_failures >= cfg.max_auth_failures {
                    c.reply_raw(421, enh(4, 7, 0), "Too many failed logins, closing connection");
                    return Flow::Close;
                }
                Flow::Continue
            }
        }
    }

    async fn data<S: AsyncRead + AsyncWrite, T: Session>(
        &self,
        c: &mut Conn<S>,
        session: &mut T,
        addr: Option<SocketAddr>,
    ) -> Flow {
        let cfg = &self.cfg;
        if !c.mail {
            c.reply_raw(503, enh(5, 5, 1), "Send MAIL FROM first");
            return Flow::Continue;
        }
        if c.rcpts == 0 {
            c.reply_raw(554, enh(5, 5, 1), "No valid recipients");
            return Flow::Continue;
        }
        if c.chunked {
            c.reply_raw(503, enh(5, 5, 1), "DATA is not allowed after BDAT");
            return Flow::Continue;
        }
        c.reply_raw(354, enh(2, 0, 0), "Start mail input; end with <CRLF>.<CRLF>");
        if c.flush(cfg.timeouts.write).await.is_err() {
            return Flow::Close;
        }
        c.msg.clear();
        let mut dec = DataDecoder::new(cfg.max_message_bytes);
        let (io, msg) = (&mut c.io, &mut c.msg);
        let read = async {
            loop {
                let chunk = std::future::poll_fn(|cx| io.poll_fill_buf(cx).map(|r| r.map(|b| b.len()))).await?;
                if chunk == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let fed = dec.feed(io.buffer(), msg);
                io.consume(fed.used);
                if fed.done {
                    return Ok(());
                }
            }
        };
        match timeout(cfg.timeouts.data, read).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Flow::Close,
            Err(_) => {
                c.reply_raw(421, enh(4, 4, 2), "Timed out receiving the message");
                return Flow::Close;
            }
        }
        let over = dec.is_over();
        self.deliver(c, session, addr, over).await
    }

    /// `BDAT size [LAST]`: read the chunk (always, even when refusing it,
    /// so the session stays in step, RFC 3030 §2), and deliver on LAST.
    async fn bdat<S: AsyncRead + AsyncWrite, T: Session>(
        &self,
        c: &mut Conn<S>,
        session: &mut T,
        addr: Option<SocketAddr>,
        size: u64,
        last: bool,
    ) -> Flow {
        let cfg = &self.cfg;
        let refuse = if !c.mail {
            Some((503, enh(5, 5, 1), "Send MAIL FROM first"))
        } else if c.rcpts == 0 {
            Some((554, enh(5, 5, 1), "No valid recipients"))
        } else {
            None
        };
        if refuse.is_none() && !c.chunked {
            c.msg.clear();
            c.chunked = true;
            c.over = false;
        }
        let room = cfg.max_message_bytes.saturating_sub(c.msg.len()) as u64;
        if refuse.is_none() && size > room {
            c.over = true;
        }
        let keep = refuse.is_none() && !c.over;
        let (io, msg) = (&mut c.io, &mut c.msg);
        let mut left = size;
        let read = async {
            while left > 0 {
                let got = std::future::poll_fn(|cx| io.poll_fill_buf(cx).map(|r| r.map(|b| b.len()))).await?;
                if got == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let n = usize::try_from(left).unwrap_or(usize::MAX).min(got);
                if keep {
                    msg.extend_from_slice(io.buffer().get(..n).unwrap_or_default());
                }
                io.consume(n);
                left -= n as u64;
            }
            Ok::<(), io::Error>(())
        };
        match timeout(cfg.timeouts.data, read).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Flow::Close,
            Err(_) => {
                c.reply_raw(421, enh(4, 4, 2), "Timed out receiving the message");
                return Flow::Close;
            }
        }
        if let Some((code, e, text)) = refuse {
            c.reply_raw(code, e, text);
            return Flow::Continue;
        }
        if !last {
            c.reply_raw(250, enh(2, 0, 0), "Chunk received");
            return Flow::Continue;
        }
        let over = c.over;
        self.deliver(c, session, addr, over).await
    }

    /// Hand a complete message to the session and answer the client.
    async fn deliver<S: AsyncRead + AsyncWrite, T: Session>(
        &self,
        c: &mut Conn<S>,
        session: &mut T,
        addr: Option<SocketAddr>,
        over: bool,
    ) -> Flow {
        if over {
            c.reply_raw(552, enh(5, 3, 4), "Message size exceeds the fixed limit");
        } else {
            let info = c.info(addr);
            match session.data(&info, &c.msg).await {
                Ok(None) => {
                    self.messages.set(self.messages.get().saturating_add(1));
                    c.reply_raw(250, enh(2, 0, 0), "Message accepted");
                }
                Ok(Some(r)) => {
                    self.messages.set(self.messages.get().saturating_add(1));
                    c.reply_raw(250, enh(2, 0, 0), &r.text);
                }
                Err(r) => c.reply(&r),
            }
        }
        // Keep memory low between messages: a huge message's buffer is not
        // held for the rest of the session.
        if c.msg.capacity() > KEEP_MESSAGE_BUFFER {
            c.msg = Vec::with_capacity(SHRUNK_MESSAGE_BUFFER);
        }
        c.msg.clear();
        c.end_transaction(session);
        Flow::Continue
    }
}

enum Flow {
    Continue,
    Close,
}

enum Challenge {
    Cancelled,
    Malformed,
    Gone,
}

fn decode_into(b64: &[u8], out: &mut Vec<u8>) -> Result<(), Challenge> {
    // `=` is an empty initial response (RFC 4954 §4).
    if b64 == b"=" {
        return Ok(());
    }
    mailo_codec::base64_decode(b64, out).map_err(|_| Challenge::Malformed)
}

fn proto_wipe(buf: &mut Vec<u8>) {
    crate::proto::wipe(buf);
}

/// Split decoded credentials into a [`Login`]; `None` if not UTF-8 or not
/// shaped as the mechanism requires.
fn split_login(mech: Mechanism, secret: &[u8]) -> Option<Login<'_>> {
    let s = core::str::from_utf8(secret).ok()?;
    match mech {
        Mechanism::Plain => {
            let mut parts = s.splitn(3, '\0');
            let (authzid, user, pass) = (parts.next()?, parts.next()?, parts.next()?);
            if user.is_empty() || pass.contains('\0') {
                return None;
            }
            Some(Login { mechanism: mech, authzid, user, pass })
        }
        Mechanism::Login => {
            let (user, pass) = s.split_once('\0')?;
            if user.is_empty() || pass.contains('\0') {
                return None;
            }
            Some(Login { mechanism: mech, authzid: "", user, pass })
        }
    }
}

/// One connection's buffers and protocol state.
struct Conn<S> {
    io: BufStream<Transport<S>>,
    out: Vec<u8>,
    line: Vec<u8>,
    /// AUTH answers, read while `line` holds the AUTH command.
    aux: Vec<u8>,
    msg: Vec<u8>,
    secret: Vec<u8>,
    helo: String,
    tls: bool,
    authed: bool,
    mail: bool,
    rcpts: usize,
    /// BDAT chunks of this transaction are in `msg`.
    chunked: bool,
    /// The BDAT message passed the size limit.
    over: bool,
    errors: u32,
    auth_failures: u32,
}

impl<S: AsyncRead + AsyncWrite> Conn<S> {
    fn info(&self, peer: Option<SocketAddr>) -> Info<'_> {
        Info { peer, helo: &self.helo, tls: self.tls, authenticated: self.authed }
    }

    fn reply_raw(&mut self, code: u16, e: Enhanced, text: &str) {
        proto::reply(&mut self.out, code, Some(e), text);
    }

    fn reply(&mut self, r: &Response) {
        proto::reply(&mut self.out, r.code, Some(r.enhanced), &r.text);
    }

    /// Count a bad command; false once there have been too many, after
    /// queueing the closing reply.
    fn count_error(&mut self, cfg: &Config) -> bool {
        self.errors += 1;
        if self.errors >= cfg.max_errors {
            self.reply_raw(421, enh(4, 7, 0), "Too many errors, closing connection");
            return false;
        }
        true
    }

    fn end_transaction<T: Session>(&mut self, session: &mut T) {
        if self.mail {
            session.reset();
        }
        self.mail = false;
        self.rcpts = 0;
        self.chunked = false;
        self.over = false;
    }

    async fn flush(&mut self, limit: Duration) -> io::Result<()> {
        let (io, out) = (&mut self.io, &mut self.out);
        let r = timeout(limit, async {
            io.write_all(out).await?;
            io.flush().await
        })
        .await;
        out.clear();
        match r {
            Ok(r) => r,
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    /// Send an AUTH challenge and append the decoded answer to `secret`.
    async fn challenge(&mut self, prompt: &[u8], cfg: &Config) -> Result<(), Challenge> {
        self.out.extend_from_slice(prompt);
        if self.flush(cfg.timeouts.write).await.is_err() {
            return Err(Challenge::Gone);
        }
        self.aux.clear();
        let n = match timeout(cfg.timeouts.command, self.io.read_line(&mut self.aux, proto::MAX_COMMAND_LINE)).await {
            Ok(Ok(n)) => n,
            _ => return Err(Challenge::Gone),
        };
        if n == 0 {
            return Err(Challenge::Gone);
        }
        let l = self.aux.strip_suffix(b"\n").unwrap_or(&self.aux);
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        let r = if l == b"*" { Err(Challenge::Cancelled) } else { decode_into(l, &mut self.secret) };
        proto_wipe(&mut self.aux);
        r
    }
}
