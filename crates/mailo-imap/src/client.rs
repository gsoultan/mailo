//! One IMAP connection, driven on kinetio.

use std::fmt;
use std::io;
use std::task::{Context, Poll};
use std::time::Duration;

use kinetio::future::{Either, select};
use kinetio::io::{AsyncRead, AsyncWrite, BufStream, PollStream, RingStream};
use kinetio::net::TcpStream;
use kinetio::sync::CancellationToken;
use kinetio::time::timeout;
use kinetio_http_tls::{ClientConfig, Connection};
use mailo_smtp::tls::TlsStream;

use crate::proto::{self, Response, Status, StatusText, Untagged};

/// How the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Security {
    /// TLS from the first byte (port 993). The default.
    #[default]
    Implicit,
    /// Plain connection upgraded with STARTTLS, which must be offered
    /// (port 143). The upgrade is never skipped.
    StartTls,
    /// No TLS. Only for tests and local servers.
    None,
}

/// How to log in.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credentials {
    /// User name and password: `AUTHENTICATE PLAIN` when offered, `LOGIN`
    /// otherwise.
    Password {
        /// User name.
        user: String,
        /// Password.
        pass: String,
    },
    /// OAuth 2 bearer token: `AUTHENTICATE XOAUTH2` (Google, Microsoft).
    XOAuth2 {
        /// Mailbox name.
        user: String,
        /// Access token.
        token: String,
    },
    /// OAuth 2 bearer token: `AUTHENTICATE OAUTHBEARER` (RFC 7628).
    OAuthBearer {
        /// Mailbox name.
        user: String,
        /// Access token.
        token: String,
    },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, user) = match self {
            Credentials::Password { user, .. } => ("Password", user),
            Credentials::XOAuth2 { user, .. } => ("XOAuth2", user),
            Credentials::OAuthBearer { user, .. } => ("OAuthBearer", user),
        };
        f.debug_struct(kind).field("user", user).finish_non_exhaustive()
    }
}

/// Time limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// TCP connect, TLS handshake and the greeting.
    pub connect: Duration,
    /// Each response (a long FETCH may take longer in total; this bounds
    /// the silence between responses).
    pub command: Duration,
    /// How long one IDLE runs before it is renewed. RFC 2177 asks for
    /// less than 30 minutes.
    pub idle_refresh: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(30),
            command: Duration::from_secs(60),
            idle_refresh: Duration::from_secs(29 * 60),
        }
    }
}

/// Everything needed to open a connection.
#[derive(Debug, Clone)]
pub struct Config {
    /// Server host name (also the name checked against its certificate).
    pub host: String,
    /// Server port.
    pub port: u16,
    /// TLS mode.
    pub security: Security,
    /// Login. `None` only for servers that greet with PREAUTH.
    pub credentials: Option<Credentials>,
    /// Permit logging in without TLS. Off by default.
    pub allow_plaintext_auth: bool,
    /// Trusted roots and TLS settings. Defaults to the system roots.
    pub tls: Option<ClientConfig>,
    /// Time limits.
    pub timeouts: Timeouts,
    /// Largest response accepted (a whole FETCH response, literals
    /// included), so a server cannot make the client hold unbounded memory.
    pub max_response: usize,
    /// Use io_uring send/receive queues when the runtime has them.
    pub prefer_ring: bool,
}

impl Config {
    /// Settings for `host:port` with implicit TLS and no login.
    pub fn new(host: impl Into<String>, port: u16) -> Config {
        Config {
            host: host.into(),
            port,
            security: Security::Implicit,
            credentials: None,
            allow_plaintext_auth: false,
            tls: None,
            timeouts: Timeouts::default(),
            max_response: 64 * 1024 * 1024,
            prefer_ring: true,
        }
    }
}

/// Why an operation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Network failure.
    Io(io::Error),
    /// A time limit passed.
    Timeout(&'static str),
    /// TLS setup failed.
    Tls(String),
    /// The server's response could not be parsed.
    Parse(proto::ParseError),
    /// The server answered NO or BAD.
    Rejected {
        /// What was being done.
        step: &'static str,
        /// NO or BAD.
        status: Status,
        /// The response code's name, if any (`AUTHENTICATIONFAILED`,
        /// `TRYCREATE`, `OVERQUOTA`, ...).
        code: Option<String>,
        /// The server's text.
        text: String,
    },
    /// The server closed the session (BYE).
    Bye(String),
    /// The server lacks something required (STARTTLS, a login method).
    Unsupported(&'static str),
    /// An argument cannot be sent (a mailbox name with CR or LF, say).
    Encode(proto::EncodeError),
    /// A response was larger than `max_response`.
    TooLarge,
    /// The server broke the protocol.
    Protocol(&'static str),
    /// An earlier failure (or a dropped future) left the session in an
    /// unknown state; open a new connection.
    Broken,
}

impl Error {
    /// Whether retrying later, on a new connection, may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(self, Error::Io(_) | Error::Timeout(_) | Error::Bye(_) | Error::Broken)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "IMAP connection failed: {e}"),
            Error::Timeout(step) => write!(f, "IMAP timed out during {step}"),
            Error::Tls(e) => write!(f, "TLS failed: {e}"),
            Error::Parse(e) => write!(f, "{e}"),
            Error::Rejected { step, status, text, .. } => write!(f, "IMAP {step} refused ({status:?}): {text}"),
            Error::Bye(t) => write!(f, "IMAP server closed the session: {t}"),
            Error::Unsupported(what) => write!(f, "IMAP server does not support {what}"),
            Error::Encode(e) => write!(f, "{e}"),
            Error::TooLarge => f.write_str("IMAP response larger than max_response"),
            Error::Protocol(what) => write!(f, "IMAP protocol violation: {what}"),
            Error::Broken => f.write_str("IMAP session is broken; open a new connection"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Parse(e) => Some(e),
            Error::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// What the server offers (its CAPABILITY list).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// `STARTTLS`.
    pub starttls: bool,
    /// `LOGINDISABLED`: LOGIN is refused (usually until TLS).
    pub login_disabled: bool,
    /// `AUTH=PLAIN`.
    pub auth_plain: bool,
    /// `AUTH=XOAUTH2`.
    pub auth_xoauth2: bool,
    /// `AUTH=OAUTHBEARER`.
    pub auth_oauthbearer: bool,
    /// `SASL-IR` (RFC 4959): initial response on the AUTHENTICATE line.
    pub sasl_ir: bool,
    /// `IDLE` (RFC 2177).
    pub idle: bool,
    /// `MOVE` (RFC 6851).
    pub move_: bool,
    /// `UIDPLUS` (RFC 4315): UID EXPUNGE, APPENDUID, COPYUID.
    pub uidplus: bool,
    /// `LITERAL+` (RFC 7888): literals without waiting.
    pub literal_plus: bool,
    /// `LITERAL-`: literals up to 4096 bytes without waiting.
    pub literal_minus: bool,
    /// `CONDSTORE` (RFC 7162).
    pub condstore: bool,
}

impl Capabilities {
    fn parse(words: &str) -> Capabilities {
        let mut c = Capabilities::default();
        for w in words.split_ascii_whitespace() {
            let w = w.as_bytes();
            let is = |s: &[u8]| w.eq_ignore_ascii_case(s);
            match () {
                _ if is(b"STARTTLS") => c.starttls = true,
                _ if is(b"LOGINDISABLED") => c.login_disabled = true,
                _ if is(b"AUTH=PLAIN") => c.auth_plain = true,
                _ if is(b"AUTH=XOAUTH2") => c.auth_xoauth2 = true,
                _ if is(b"AUTH=OAUTHBEARER") => c.auth_oauthbearer = true,
                _ if is(b"SASL-IR") => c.sasl_ir = true,
                _ if is(b"IDLE") => c.idle = true,
                _ if is(b"MOVE") => c.move_ = true,
                _ if is(b"UIDPLUS") => c.uidplus = true,
                _ if is(b"LITERAL+") => c.literal_plus = true,
                _ if is(b"LITERAL-") => c.literal_minus = true,
                _ if is(b"CONDSTORE") => c.condstore = true,
                _ => {}
            }
        }
        c
    }
}

/// The selected mailbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mailbox {
    /// Messages in it.
    pub exists: u32,
    /// `UIDVALIDITY`: if it changes, stored UIDs are void.
    pub uid_validity: u32,
    /// `UIDNEXT`: the UID the next message will get (0 if not sent).
    pub uid_next: u32,
    /// Opened with EXAMINE, or the server made it read-only.
    pub read_only: bool,
}

/// Which messages a FETCH or STORE names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set<'a> {
    /// These UIDs.
    Uids(&'a [u32]),
    /// Every UID from this one up (`n:*`).
    UidsFrom(u32),
    /// Sequence numbers `first..=last` (for "the newest N").
    Seq(u32, u32),
}

/// What FETCH asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Items {
    /// UID, FLAGS, RFC822.SIZE, INTERNALDATE and the whole message
    /// (`BODY.PEEK[]`, which does not set `\Seen`).
    Full,
    /// The same with the header only (`BODY.PEEK[HEADER]`).
    Header,
    /// UID, FLAGS and RFC822.SIZE.
    Flags,
}

/// How STORE changes flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagOp {
    /// `+FLAGS`.
    Add,
    /// `-FLAGS`.
    Remove,
    /// `FLAGS`.
    Replace,
}

/// Why [`Client::idle`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdleEvent {
    /// The mailbox changed (a message arrived, was expunged or its flags
    /// changed). [`Client::mailbox`] has the new count.
    Changed,
    /// The refresh time passed with no change; call again.
    Timeout,
    /// The token was cancelled.
    Cancelled,
}

/// The raw socket, with or without io_uring queues.
enum Raw {
    Poll(PollStream<TcpStream>),
    Ring(RingStream<TcpStream>),
}

impl AsyncRead for Raw {
    fn poll_read(&mut self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        match self {
            Raw::Poll(s) => AsyncRead::poll_read(s, cx, dst),
            Raw::Ring(s) => AsyncRead::poll_read(s, cx, dst),
        }
    }
}

impl AsyncWrite for Raw {
    fn poll_write(&mut self, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Raw::Poll(s) => AsyncWrite::poll_write(s, cx, src),
            Raw::Ring(s) => AsyncWrite::poll_write(s, cx, src),
        }
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Raw::Poll(s) => AsyncWrite::poll_flush(s, cx),
            Raw::Ring(s) => AsyncWrite::poll_flush(s, cx),
        }
    }
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Raw::Poll(s) => AsyncWrite::poll_shutdown(s, cx),
            Raw::Ring(s) => AsyncWrite::poll_shutdown(s, cx),
        }
    }
}

enum Transport {
    Plain(Raw),
    Tls(Box<TlsStream<Raw>>),
    Closed,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "IMAP connection closed")
}

impl AsyncRead for Transport {
    fn poll_read(&mut self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        match self {
            Transport::Plain(s) => s.poll_read(cx, dst),
            Transport::Tls(s) => s.poll_read(cx, dst),
            Transport::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(&mut self, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Transport::Plain(s) => s.poll_write(cx, src),
            Transport::Tls(s) => s.poll_write(cx, src),
            Transport::Closed => Poll::Ready(Err(closed())),
        }
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Transport::Plain(s) => s.poll_flush(cx),
            Transport::Tls(s) => s.poll_flush(cx),
            Transport::Closed => Poll::Ready(Err(closed())),
        }
    }
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Transport::Plain(s) => s.poll_shutdown(cx),
            Transport::Tls(s) => s.poll_shutdown(cx),
            Transport::Closed => Poll::Ready(Ok(())),
        }
    }
}

/// Longest single response line (literals excluded).
const MAX_LINE: usize = 64 * 1024;
/// Response buffers above this are shrunk back after the command.
const KEEP_BUFFER: usize = 1024 * 1024;
/// Most literal points in one command.
const MAX_SPLITS: usize = 16;

/// An open, logged-in IMAP session.
pub struct Client {
    io: BufStream<Transport>,
    st: State,
    /// The command being built.
    cmd: Vec<u8>,
    /// Offsets in `cmd` where a synchronising literal starts: send up to
    /// there, then wait for `+`.
    splits: Vec<usize>,
    /// The response being read (line and literals).
    resp: Vec<u8>,
    /// SASL scratch.
    scratch: Vec<u8>,
    /// The tag of the command being built.
    tag: [u8; 9],
    seq: u32,
    timeouts: Timeouts,
    max_response: usize,
    tls: bool,
    /// A command is in flight, or failed mid-way.
    broken: bool,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("tls", &self.tls)
            .field("capabilities", &self.st.caps)
            .field("mailbox", &self.st.mbox)
            .finish_non_exhaustive()
    }
}

fn tls_config(cfg: &Config) -> Result<ClientConfig, Error> {
    let base = match &cfg.tls {
        Some(c) => c.clone(),
        None => ClientConfig::system().map_err(|e| Error::Tls(e.to_string()))?,
    };
    base.alpn(&[b"imap"]).map_err(|e| Error::Tls(e.to_string()))
}

async fn limit<T>(d: Duration, step: &'static str, f: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    timeout(d, f).await.map_err(|_| Error::Timeout(step))?
}

fn rejected(step: &'static str, s: &StatusText<'_>) -> Error {
    Error::Rejected { step, status: s.status, code: s.code.map(|c| c.name.to_owned()), text: s.text.to_owned() }
}

/// What the client knows about the session, updated from responses.
#[derive(Debug, Default)]
struct State {
    caps: Capabilities,
    /// `caps` came from the server (not the empty default).
    caps_seen: bool,
    mbox: Mailbox,
    /// The mailbox changed since the last check (EXISTS, EXPUNGE or a
    /// FETCH of flags arrived unasked).
    changed: bool,
}

fn finish(st: &mut State, step: &'static str, s: &StatusText<'_>) -> Result<(), Error> {
    if let Some(c) = s.code.filter(|c| c.name.eq_ignore_ascii_case("CAPABILITY")) {
        {
            st.caps = Capabilities::parse(core::str::from_utf8(c.args).unwrap_or(""));
            st.caps_seen = true;
        }
    }
    match s.status {
        Status::Ok => Ok(()),
        _ => Err(rejected(step, s)),
    }
}

/// Track mailbox state from an untagged response, then hand it on.
fn untagged(st: &mut State, u: &Untagged<'_>, f: OnUntagged<'_>) -> Result<(), Error> {
    match u {
        Untagged::Exists(n) => {
            if *n != st.mbox.exists {
                st.changed = true;
            }
            st.mbox.exists = *n;
        }
        Untagged::Expunge(_) => {
            st.mbox.exists = st.mbox.exists.saturating_sub(1);
            st.changed = true;
        }
        Untagged::Capability(words) => {
            st.caps = Capabilities::parse(words);
            st.caps_seen = true;
        }
        Untagged::Status(s) if s.status == Status::Bye => return Err(Error::Bye(s.text.to_owned())),
        Untagged::Status(s) => {
            if let Some(c) = s.code {
                let n = || c.number(0).and_then(|n| u32::try_from(n).ok()).unwrap_or(0);
                match () {
                    _ if c.name.eq_ignore_ascii_case("UIDVALIDITY") => st.mbox.uid_validity = n(),
                    _ if c.name.eq_ignore_ascii_case("UIDNEXT") => st.mbox.uid_next = n(),
                    _ if c.name.eq_ignore_ascii_case("READ-ONLY") => st.mbox.read_only = true,
                    _ if c.name.eq_ignore_ascii_case("CAPABILITY") => {
                        st.caps = Capabilities::parse(core::str::from_utf8(c.args).unwrap_or(""));
                        st.caps_seen = true;
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    f(u)
}

/// Where a response came from, for [`Client::run`]'s callback.
type OnUntagged<'f> = &'f mut dyn FnMut(&Untagged<'_>) -> Result<(), Error>;

impl Client {
    /// Connect, read the greeting, upgrade to TLS and log in, as `cfg`
    /// says.
    pub async fn connect(cfg: &Config) -> Result<Client, Error> {
        limit(cfg.timeouts.connect, "connect", Client::open(cfg)).await
    }

    async fn open(cfg: &Config) -> Result<Client, Error> {
        let tcp = TcpStream::connect_host(&cfg.host, cfg.port).await?;
        let _ = tcp.set_nodelay(true);
        let raw = if cfg.prefer_ring {
            match RingStream::try_new(tcp) {
                Ok(r) => Raw::Ring(r),
                Err((_, tcp)) => Raw::Poll(PollStream::new(tcp)),
            }
        } else {
            Raw::Poll(PollStream::new(tcp))
        };
        let tls_cfg = match cfg.security {
            Security::None => None,
            _ => Some(tls_config(cfg)?),
        };
        let mut tls = false;
        let transport = match (cfg.security, &tls_cfg) {
            (Security::Implicit, Some(tc)) => {
                let conn = Connection::client(tc, &cfg.host).map_err(|e| Error::Tls(e.to_string()))?;
                tls = true;
                Transport::Tls(Box::new(TlsStream::handshake(raw, conn).await?))
            }
            _ => Transport::Plain(raw),
        };
        let mut c = Client {
            io: BufStream::with_capacity(16 * 1024, transport),
            st: State::default(),
            cmd: Vec::with_capacity(256),
            splits: Vec::with_capacity(MAX_SPLITS),
            resp: Vec::with_capacity(4096),
            scratch: Vec::new(),
            tag: *b"A00000000",
            seq: 0,
            timeouts: cfg.timeouts,
            max_response: cfg.max_response,
            tls,
            broken: false,
        };
        let preauth = c.greeting().await?;
        if !c.caps_known() {
            c.capability().await?;
        }
        if cfg.security == Security::StartTls {
            if preauth {
                // STARTTLS is not allowed after PREAUTH (RFC 3501 §7.1.4);
                // a server that skips login cannot then be secured.
                return Err(Error::Unsupported("STARTTLS (the server sent PREAUTH)"));
            }
            if !c.st.caps.starttls {
                return Err(Error::Unsupported("STARTTLS"));
            }
            if let Some(tc) = &tls_cfg {
                c.starttls(tc, &cfg.host).await?;
            }
        }
        if !preauth {
            let Some(cred) = &cfg.credentials else {
                return Err(Error::Unsupported("anonymous sessions (set credentials)"));
            };
            if !c.tls && !cfg.allow_plaintext_auth {
                return Err(Error::Unsupported("login without TLS (set allow_plaintext_auth to permit it)"));
            }
            c.login(cred).await?;
        }
        Ok(c)
    }

    fn caps_known(&self) -> bool {
        self.st.caps_seen
    }

    /// Read the greeting; true for PREAUTH.
    async fn greeting(&mut self) -> Result<bool, Error> {
        self.read_response(self.timeouts.connect).await?;
        let r = proto::parse(&self.resp).map_err(Error::Parse)?;
        let Response::Untagged(Untagged::Status(s)) = r else {
            return Err(Error::Protocol("the greeting is not a status response"));
        };
        if let Some(c) = s.code.filter(|c| c.name.eq_ignore_ascii_case("CAPABILITY")) {
            {
                self.st.caps = Capabilities::parse(core::str::from_utf8(c.args).unwrap_or(""));
                self.st.caps_seen = true;
            }
        }
        match s.status {
            Status::Ok => Ok(false),
            Status::PreAuth => Ok(true),
            Status::Bye => Err(Error::Bye(s.text.to_owned())),
            _ => Err(Error::Protocol("the greeting is not OK, PREAUTH or BYE")),
        }
    }

    /// What the server offers.
    pub fn capabilities(&self) -> &Capabilities {
        &self.st.caps
    }

    /// The selected mailbox, kept current by the server's updates.
    pub fn mailbox(&self) -> &Mailbox {
        &self.st.mbox
    }

    /// Whether the session is encrypted.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Whether a failure (or a dropped future) left the session unusable.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    // ---- command plumbing ----

    /// Start a command: the next tag and a space.
    fn begin(&mut self) {
        self.seq = self.seq.wrapping_add(1) % 100_000_000;
        let mut n = self.seq;
        for d in self.tag.iter_mut().skip(1).rev() {
            *d = b'0' + (n % 10) as u8;
            n /= 10;
        }
        self.cmd.clear();
        self.splits.clear();
        self.cmd.extend_from_slice(&self.tag);
        self.cmd.push(b' ');
    }

    /// Append a string argument: atom, quoted, or literal when needed.
    fn string(&mut self, s: &[u8]) {
        if !proto::push_string(&mut self.cmd, s, false) {
            self.literal(s);
        }
    }

    /// Append a literal (`{n}` CRLF bytes), non-synchronising when the
    /// server allows it.
    fn literal(&mut self, data: &[u8]) {
        let plus = self.st.caps.literal_plus || (self.st.caps.literal_minus && data.len() <= 4096);
        self.cmd.push(b'{');
        proto::push_num(&mut self.cmd, data.len() as u64);
        if plus {
            self.cmd.extend_from_slice(b"+}\r\n");
        } else {
            self.cmd.extend_from_slice(b"}\r\n");
            if self.splits.len() < MAX_SPLITS {
                self.splits.push(self.cmd.len());
            }
        }
        self.cmd.extend_from_slice(data);
    }

    /// Append a mailbox name, in modified UTF-7.
    fn mailbox_arg(&mut self, name: &str) -> Result<(), Error> {
        if name.bytes().any(|c| matches!(c, 0 | b'\r' | b'\n')) {
            return Err(Error::Encode(proto::EncodeError("mailbox names may not contain CR, LF or NUL")));
        }
        self.scratch.clear();
        proto::encode_mailbox(name, &mut self.scratch);
        // Modified UTF-7 is printable ASCII, so this never needs a literal.
        if proto::push_string(&mut self.cmd, &self.scratch, false) {
            Ok(())
        } else {
            Err(Error::Encode(proto::EncodeError("mailbox name cannot be encoded")))
        }
    }

    /// Send the command built in `cmd` and read responses up to its tagged
    /// one, passing every untagged response to `f`. A NO or BAD becomes
    /// [`Error::Rejected`]; the session stays usable after one.
    async fn run(&mut self, step: &'static str, f: OnUntagged<'_>) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        self.cmd.extend_from_slice(b"\r\n");
        // Until the tagged response arrives the session is in flux: if this
        // future is dropped, the next call sees `broken` and refuses.
        self.broken = true;
        let r = self.exchange(step, f).await;
        let usable = matches!(r, Ok(()) | Err(Error::Rejected { .. }));
        self.broken = !usable;
        if self.resp.capacity() > KEEP_BUFFER {
            self.resp = Vec::with_capacity(4096);
        }
        r
    }

    async fn exchange(&mut self, step: &'static str, f: OnUntagged<'_>) -> Result<(), Error> {
        // Send up to each synchronising literal, wait for `+`, go on.
        let mut from = 0usize;
        for i in 0..self.splits.len() {
            let to = self.splits.get(i).copied().unwrap_or(from);
            self.write(from, to).await?;
            from = to;
            loop {
                self.read_response(self.timeouts.command).await?;
                match proto::parse(&self.resp).map_err(Error::Parse)? {
                    Response::Continue(_) => break,
                    Response::Tagged { status, .. } => return finish(&mut self.st, step, &status),
                    Response::Untagged(u) => untagged(&mut self.st, &u, f)?,
                }
            }
        }
        self.write(from, self.cmd.len()).await?;
        loop {
            self.read_response(self.timeouts.command).await?;
            match proto::parse(&self.resp).map_err(Error::Parse)? {
                Response::Tagged { tag, status } => {
                    if tag.as_bytes() != self.tag {
                        return Err(Error::Protocol("response for another command's tag"));
                    }
                    return finish(&mut self.st, step, &status);
                }
                Response::Untagged(u) => untagged(&mut self.st, &u, f)?,
                Response::Continue(_) => return Err(Error::Protocol("unexpected continuation request")),
            }
        }
    }

    async fn write(&mut self, from: usize, to: usize) -> Result<(), Error> {
        let (io, cmd) = (&mut self.io, &self.cmd);
        let part = cmd.get(from..to).unwrap_or_default();
        limit(self.timeouts.command, "sending a command", async {
            io.write_all(part).await?;
            io.flush().await?;
            Ok(())
        })
        .await
    }

    /// Read one whole response (line, and any literals with the lines
    /// that follow them) into `resp`.
    async fn read_response(&mut self, d: Duration) -> Result<(), Error> {
        self.resp.clear();
        let (io, resp, max) = (&mut self.io, &mut self.resp, self.max_response);
        limit(d, "reading a response", async {
            loop {
                let start = resp.len();
                let n = io.read_line(resp, MAX_LINE).await?;
                if n == 0 {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "server closed the connection",
                    )));
                }
                if resp.len() > max {
                    return Err(Error::TooLarge);
                }
                let line = resp.get(start..).unwrap_or_default();
                let Some(len) = proto::literal_len(line).map_err(Error::Parse)? else {
                    return Ok(());
                };
                let len = usize::try_from(len).map_err(|_| Error::TooLarge)?;
                if len > max.saturating_sub(resp.len()) {
                    return Err(Error::TooLarge);
                }
                // Copy the literal straight from the read buffer.
                let mut left = len;
                while left > 0 {
                    let got = std::future::poll_fn(|cx| io.poll_fill_buf(cx).map(|r| r.map(|b| b.len()))).await?;
                    if got == 0 {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "connection closed in a literal",
                        )));
                    }
                    let n = left.min(got);
                    resp.extend_from_slice(io.buffer().get(..n).unwrap_or_default());
                    io.consume(n);
                    left -= n;
                }
            }
        })
        .await
    }

    // ---- session setup ----

    /// `CAPABILITY`.
    pub async fn capability(&mut self) -> Result<&Capabilities, Error> {
        self.begin();
        self.cmd.extend_from_slice(b"CAPABILITY");
        self.run("CAPABILITY", &mut |_| Ok(())).await?;
        Ok(&self.st.caps)
    }

    async fn starttls(&mut self, tc: &ClientConfig, host: &str) -> Result<(), Error> {
        self.begin();
        self.cmd.extend_from_slice(b"STARTTLS");
        self.run("STARTTLS", &mut |_| Ok(())).await?;
        // Anything buffered arrived before TLS and could be injected.
        if !self.io.buffer().is_empty() {
            self.broken = true;
            return Err(Error::Protocol("data after the STARTTLS response"));
        }
        let conn = Connection::client(tc, host).map_err(|e| Error::Tls(e.to_string()))?;
        let io = std::mem::replace(&mut self.io, BufStream::with_capacity(0, Transport::Closed));
        self.broken = true;
        let Transport::Plain(raw) = io.into_inner() else {
            return Err(Error::Protocol("STARTTLS on a TLS connection"));
        };
        let tls = limit(self.timeouts.connect, "TLS handshake", async {
            TlsStream::handshake(raw, conn).await.map_err(|e| Error::Tls(e.to_string()))
        })
        .await?;
        self.io = BufStream::with_capacity(16 * 1024, Transport::Tls(Box::new(tls)));
        self.tls = true;
        self.broken = false;
        // Capabilities learnt before TLS are void (RFC 3501 §6.2.1).
        self.st.caps = Capabilities::default();
        self.st.caps_seen = false;
        self.capability().await?;
        Ok(())
    }

    async fn login(&mut self, cred: &Credentials) -> Result<(), Error> {
        // These would end a field of the SASL message early.
        let clean = match cred {
            Credentials::Password { user, pass } => !user.contains('\0') && !pass.contains('\0'),
            Credentials::XOAuth2 { user, token } | Credentials::OAuthBearer { user, token } => {
                !user.chars().chain(token.chars()).any(char::is_control)
            }
        };
        if !clean {
            return Err(Error::Unsupported("control characters in credentials"));
        }
        // Whatever the server says with its OK replaces what it said before.
        self.st.caps_seen = false;
        let r = match cred {
            Credentials::Password { user, pass } if self.st.caps.auth_plain || self.st.caps.login_disabled => {
                if !self.st.caps.auth_plain {
                    return Err(Error::Unsupported("a login method (LOGINDISABLED and no AUTH=PLAIN)"));
                }
                self.scratch.clear();
                self.scratch.push(0);
                self.scratch.extend_from_slice(user.as_bytes());
                self.scratch.push(0);
                self.scratch.extend_from_slice(pass.as_bytes());
                self.authenticate(b"PLAIN").await
            }
            Credentials::Password { user, pass } => {
                self.begin();
                self.cmd.extend_from_slice(b"LOGIN ");
                self.string(user.as_bytes());
                self.cmd.push(b' ');
                self.string(pass.as_bytes());
                let r = self.run("LOGIN", &mut |_| Ok(())).await;
                mailo_smtp::proto::wipe(&mut self.cmd);
                r
            }
            Credentials::XOAuth2 { user, token } => {
                if !self.st.caps.auth_xoauth2 {
                    return Err(Error::Unsupported("AUTH=XOAUTH2"));
                }
                self.scratch.clear();
                self.scratch.extend_from_slice(b"user=");
                self.scratch.extend_from_slice(user.as_bytes());
                self.scratch.extend_from_slice(b"\x01auth=Bearer ");
                self.scratch.extend_from_slice(token.as_bytes());
                self.scratch.extend_from_slice(b"\x01\x01");
                self.authenticate(b"XOAUTH2").await
            }
            Credentials::OAuthBearer { user, token } => {
                if !self.st.caps.auth_oauthbearer {
                    return Err(Error::Unsupported("AUTH=OAUTHBEARER"));
                }
                self.scratch.clear();
                self.scratch.extend_from_slice(b"n,a=");
                // RFC 7628 §3.1: `,` and `=` in the name are escaped.
                for c in user.bytes() {
                    match c {
                        b',' => self.scratch.extend_from_slice(b"=2C"),
                        b'=' => self.scratch.extend_from_slice(b"=3D"),
                        _ => self.scratch.push(c),
                    }
                }
                self.scratch.extend_from_slice(b",\x01auth=Bearer ");
                self.scratch.extend_from_slice(token.as_bytes());
                self.scratch.extend_from_slice(b"\x01\x01");
                self.authenticate(b"OAUTHBEARER").await
            }
        };
        mailo_smtp::proto::wipe(&mut self.scratch);
        r?;
        // Capabilities often change after login; ask unless the OK said.
        if !self.st.caps_seen {
            self.capability().await?;
        }
        Ok(())
    }

    /// `AUTHENTICATE mech` with the initial response in `scratch`. A
    /// challenge after it is an error report (XOAUTH2, OAUTHBEARER): it is
    /// answered with an empty line (or `\x01`) to get the failure.
    async fn authenticate(&mut self, mech: &[u8]) -> Result<(), Error> {
        self.begin();
        self.cmd.extend_from_slice(b"AUTHENTICATE ");
        self.cmd.extend_from_slice(mech);
        if self.st.caps.sasl_ir {
            self.cmd.push(b' ');
            if self.scratch.is_empty() {
                self.cmd.push(b'=');
            } else {
                mailo_codec::base64_encode(&self.scratch, &mut self.cmd);
            }
        } else {
            self.cmd.extend_from_slice(b"\r\n");
            // The response goes after the server's empty challenge.
            self.splits.push(self.cmd.len());
            // `sasl` appends the final CRLF.
            mailo_codec::base64_encode(&self.scratch, &mut self.cmd);
        }
        let r = self.sasl("AUTHENTICATE").await;
        mailo_smtp::proto::wipe(&mut self.cmd);
        r
    }

    /// Like `run`, but a continuation after everything is sent is a SASL
    /// error challenge: answer it with an empty response.
    async fn sasl(&mut self, step: &'static str) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        self.cmd.extend_from_slice(b"\r\n");
        self.broken = true;
        let r = async {
            let mut from = 0usize;
            let splits = self.splits.len();
            for i in 0..=splits {
                let to = if i < splits { self.splits.get(i).copied().unwrap_or(from) } else { self.cmd.len() };
                self.write(from, to).await?;
                from = to;
                loop {
                    self.read_response(self.timeouts.command).await?;
                    match proto::parse(&self.resp).map_err(Error::Parse)? {
                        Response::Continue(_) if i < splits => break,
                        Response::Continue(_) => {
                            // An error challenge: cancel with an empty
                            // response and read the failure.
                            let io = &mut self.io;
                            limit(self.timeouts.command, "sending a command", async {
                                io.write_all(b"\r\n").await?;
                                io.flush().await?;
                                Ok(())
                            })
                            .await?;
                        }
                        Response::Tagged { status, .. } => return finish(&mut self.st, step, &status),
                        Response::Untagged(u) => untagged(&mut self.st, &u, &mut |_| Ok(()))?,
                    }
                }
            }
            Err(Error::Protocol("no tagged response"))
        }
        .await;
        self.broken = !matches!(r, Ok(()) | Err(Error::Rejected { .. }));
        r
    }

    // ---- mailbox commands ----

    /// `SELECT` a mailbox for reading and writing.
    pub async fn select(&mut self, name: &str) -> Result<Mailbox, Error> {
        self.open_mailbox(b"SELECT ", name).await
    }

    /// `EXAMINE` a mailbox read-only.
    pub async fn examine(&mut self, name: &str) -> Result<Mailbox, Error> {
        self.open_mailbox(b"EXAMINE ", name).await
    }

    async fn open_mailbox(&mut self, verb: &[u8], name: &str) -> Result<Mailbox, Error> {
        self.begin();
        self.cmd.extend_from_slice(verb);
        self.mailbox_arg(name)?;
        self.st.mbox = Mailbox { read_only: verb == b"EXAMINE ", ..Mailbox::default() };
        self.run("SELECT", &mut |_| Ok(())).await?;
        self.st.changed = false;
        Ok(self.st.mbox)
    }

    /// `UID SEARCH`: the matching UIDs are appended to `out`, in the order
    /// the server sent them (usually ascending).
    pub async fn search(&mut self, criteria: &proto::Search<'_>, out: &mut Vec<u32>) -> Result<(), Error> {
        self.begin();
        self.cmd.extend_from_slice(b"UID SEARCH ");
        let mut lits: [Option<(usize, usize)>; 4] = [None; 4];
        let mut n = 0usize;
        // Strings that need a literal are written as placeholders first,
        // since `literal` needs `&mut self`.
        let mut cmd = std::mem::take(&mut self.cmd);
        let r = proto::push_search(&mut cmd, criteria, |out, s| {
            if !proto::push_string(out, s, false) {
                if let Some(slot) = lits.get_mut(n) {
                    *slot = Some((out.len(), s.len()));
                }
                n += 1;
                out.extend_from_slice(s);
            }
        });
        self.cmd = cmd;
        r.map_err(Error::Encode)?;
        if n > 0 {
            self.rewrite_literals(&lits);
        }
        self.run("SEARCH", &mut |u| {
            if let Untagged::Search(s) = u {
                out.extend(proto::numbers(s));
            }
            Ok(())
        })
        .await
    }

    /// Turn the placeholder strings at `lits` (offset, length) in `cmd`
    /// into literals.
    fn rewrite_literals(&mut self, lits: &[Option<(usize, usize)>]) {
        let old = std::mem::take(&mut self.cmd);
        self.splits.clear();
        let mut at = 0usize;
        for &(off, len) in lits.iter().flatten() {
            self.cmd.extend_from_slice(old.get(at..off).unwrap_or_default());
            let data = old.get(off..off + len).unwrap_or_default();
            self.literal(data);
            at = off + len;
        }
        self.cmd.extend_from_slice(old.get(at..).unwrap_or_default());
    }

    /// `FETCH` (or `UID FETCH`): `f` gets each message's data, borrowed
    /// from the response buffer (copy what you keep). Returns how many
    /// FETCH responses arrived.
    pub async fn fetch(
        &mut self,
        set: Set<'_>,
        items: Items,
        mut f: impl FnMut(&proto::Fetch<'_>),
    ) -> Result<usize, Error> {
        if matches!(set, Set::Uids(u) if u.is_empty()) {
            return Ok(0);
        }
        self.begin();
        self.push_set_cmd(b"FETCH ", set);
        self.cmd.extend_from_slice(match items {
            Items::Full => b" (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[])",
            Items::Header => b" (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER])",
            Items::Flags => b" (UID FLAGS RFC822.SIZE)",
        });
        let mut count = 0usize;
        self.run("FETCH", &mut |u| {
            if let Untagged::Fetch(x) = u {
                count += 1;
                f(x);
            }
            Ok(())
        })
        .await?;
        Ok(count)
    }

    fn push_set_cmd(&mut self, verb: &[u8], set: Set<'_>) {
        match set {
            Set::Uids(u) => {
                self.cmd.extend_from_slice(b"UID ");
                self.cmd.extend_from_slice(verb);
                proto::push_set(&mut self.cmd, u);
            }
            Set::UidsFrom(u) => {
                self.cmd.extend_from_slice(b"UID ");
                self.cmd.extend_from_slice(verb);
                proto::push_num(&mut self.cmd, u64::from(u.max(1)));
                self.cmd.extend_from_slice(b":*");
            }
            Set::Seq(a, b) => {
                self.cmd.extend_from_slice(verb);
                proto::push_num(&mut self.cmd, u64::from(a.max(1)));
                self.cmd.push(b':');
                proto::push_num(&mut self.cmd, u64::from(b.max(1)));
            }
        }
    }

    /// `UID STORE`: change flags (`\Seen`, `\Flagged`, `\Deleted`, keywords).
    pub async fn store(&mut self, uids: &[u32], op: FlagOp, flags: &[&str]) -> Result<(), Error> {
        if uids.is_empty() {
            return Ok(());
        }
        if flags
            .iter()
            .any(|f| f.is_empty() || f.bytes().any(|c| c <= b' ' || matches!(c, b'(' | b')' | b'{' | b'"' | 0x7f..)))
        {
            return Err(Error::Encode(proto::EncodeError("a flag is empty or has characters flags may not hold")));
        }
        self.begin();
        self.push_set_cmd(b"STORE ", Set::Uids(uids));
        self.cmd.extend_from_slice(match op {
            FlagOp::Add => b" +FLAGS.SILENT (",
            FlagOp::Remove => b" -FLAGS.SILENT (",
            FlagOp::Replace => b" FLAGS.SILENT (",
        });
        for (i, fl) in flags.iter().enumerate() {
            if i > 0 {
                self.cmd.push(b' ');
            }
            self.cmd.extend_from_slice(fl.as_bytes());
        }
        self.cmd.push(b')');
        self.run("STORE", &mut |_| Ok(())).await
    }

    /// `UID COPY` to `dest`. Returns the destination UIDVALIDITY when the
    /// server reports COPYUID.
    pub async fn copy(&mut self, uids: &[u32], dest: &str) -> Result<(), Error> {
        if uids.is_empty() {
            return Ok(());
        }
        self.begin();
        self.push_set_cmd(b"COPY ", Set::Uids(uids));
        self.cmd.push(b' ');
        self.mailbox_arg(dest)?;
        self.run("COPY", &mut |_| Ok(())).await
    }

    /// Move messages to `dest`: `UID MOVE` when offered, otherwise COPY,
    /// `\Deleted` and an expunge of just those UIDs (UIDPLUS) or of the
    /// mailbox.
    pub async fn move_to(&mut self, uids: &[u32], dest: &str) -> Result<(), Error> {
        if uids.is_empty() {
            return Ok(());
        }
        if self.st.caps.move_ {
            self.begin();
            self.push_set_cmd(b"MOVE ", Set::Uids(uids));
            self.cmd.push(b' ');
            self.mailbox_arg(dest)?;
            return self.run("MOVE", &mut |_| Ok(())).await;
        }
        self.copy(uids, dest).await?;
        self.store(uids, FlagOp::Add, &["\\Deleted"]).await?;
        self.expunge(Some(uids)).await
    }

    /// Remove `\Deleted` messages: only `uids` (`UID EXPUNGE`, needs
    /// UIDPLUS; without it every `\Deleted` message goes), or all.
    pub async fn expunge(&mut self, uids: Option<&[u32]>) -> Result<(), Error> {
        self.begin();
        match uids {
            Some(u) if self.st.caps.uidplus => {
                if u.is_empty() {
                    return Ok(());
                }
                self.cmd.extend_from_slice(b"UID EXPUNGE ");
                proto::push_set(&mut self.cmd, u);
            }
            _ => self.cmd.extend_from_slice(b"EXPUNGE"),
        }
        self.run("EXPUNGE", &mut |_| Ok(())).await
    }

    /// `LIST "" pattern` (`*` for all): `f` gets each name (decoded from
    /// modified UTF-7), its delimiter and its attribute flags.
    pub async fn list(&mut self, pattern: &str, mut f: impl FnMut(&str, Option<u8>, &[u8])) -> Result<(), Error> {
        self.begin();
        self.cmd.extend_from_slice(b"LIST \"\" ");
        self.mailbox_arg(pattern)?;
        let mut name = String::new();
        let mut raw = Vec::new();
        self.run("LIST", &mut |u| {
            if let Untagged::List { flags, delimiter, name: n } = u {
                raw.clear();
                n.write_to(&mut raw);
                name.clear();
                proto::decode_mailbox(&raw, &mut name);
                f(&name, *delimiter, flags);
            }
            Ok(())
        })
        .await
    }

    /// `APPEND` a message to `mailbox`, with `flags` (such as `\Seen`).
    /// Returns `(uidvalidity, uid)` when the server reports APPENDUID.
    pub async fn append(&mut self, mailbox: &str, flags: &[&str], message: &[u8]) -> Result<Option<(u32, u32)>, Error> {
        if flags
            .iter()
            .any(|f| f.is_empty() || f.bytes().any(|c| c <= b' ' || matches!(c, b'(' | b')' | b'{' | b'"' | 0x7f..)))
        {
            return Err(Error::Encode(proto::EncodeError("a flag is empty or has characters flags may not hold")));
        }
        self.begin();
        self.cmd.extend_from_slice(b"APPEND ");
        self.mailbox_arg(mailbox)?;
        if !flags.is_empty() {
            self.cmd.extend_from_slice(b" (");
            for (i, fl) in flags.iter().enumerate() {
                if i > 0 {
                    self.cmd.push(b' ');
                }
                self.cmd.extend_from_slice(fl.as_bytes());
            }
            self.cmd.push(b')');
        }
        self.cmd.push(b' ');
        self.literal(message);
        let mut uid = None;
        // APPENDUID arrives in the tagged OK; read it from the buffer after.
        let r = self.run("APPEND", &mut |_| Ok(())).await;
        if r.is_ok() {
            if let Ok(Response::Tagged { status, .. }) = proto::parse(&self.resp) {
                if let Some(c) = status.code.filter(|c| c.name.eq_ignore_ascii_case("APPENDUID")) {
                    let v = c.number(0).and_then(|n| u32::try_from(n).ok());
                    let u = c.number(1).and_then(|n| u32::try_from(n).ok());
                    uid = v.zip(u);
                }
            }
        }
        // The message may be large: do not keep a copy of it around.
        if self.cmd.capacity() > KEEP_BUFFER {
            self.cmd = Vec::with_capacity(256);
        }
        r.map(|()| uid)
    }

    /// `NOOP`: keeps the session alive and collects updates.
    pub async fn noop(&mut self) -> Result<(), Error> {
        self.begin();
        self.cmd.extend_from_slice(b"NOOP");
        self.run("NOOP", &mut |_| Ok(())).await
    }

    /// Whether the mailbox changed (new messages, expunges, flag changes)
    /// since this was last called. Resets the flag.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.st.changed)
    }

    /// Wait for the mailbox to change, with `IDLE` (or `NOOP` polling every
    /// `poll` when the server lacks IDLE). Returns after a change, after
    /// the refresh time, or when `stop` is cancelled; either way the
    /// session is ready for the next command.
    pub async fn idle(&mut self, stop: &CancellationToken, poll: Duration) -> Result<IdleEvent, Error> {
        if self.take_changed() {
            return Ok(IdleEvent::Changed);
        }
        if !self.st.caps.idle {
            let r = select(stop.cancelled(), kinetio::time::sleep(poll)).await;
            if let Either::Left(()) = r {
                return Ok(IdleEvent::Cancelled);
            }
            self.noop().await?;
            return Ok(if self.take_changed() { IdleEvent::Changed } else { IdleEvent::Timeout });
        }
        if self.broken {
            return Err(Error::Broken);
        }
        self.begin();
        self.cmd.extend_from_slice(b"IDLE\r\n");
        self.broken = true;
        self.write(0, self.cmd.len()).await?;
        // Wait for the `+`.
        loop {
            self.read_response(self.timeouts.command).await?;
            match proto::parse(&self.resp).map_err(Error::Parse)? {
                Response::Continue(_) => break,
                Response::Tagged { status, .. } => {
                    let r = finish(&mut self.st, "IDLE", &status);
                    self.broken = !matches!(r, Ok(()) | Err(Error::Rejected { .. }));
                    return r.map(|()| IdleEvent::Timeout);
                }
                Response::Untagged(u) => untagged(&mut self.st, &u, &mut |_| Ok(()))?,
            }
        }
        let refresh = self.timeouts.idle_refresh;
        let deadline = kinetio::time::sleep(refresh);
        let mut deadline = std::pin::pin!(deadline);
        let event = loop {
            // Wait for data without consuming any, so that a stop or the
            // deadline never cuts a response in half; then read the whole
            // response.
            let io = &mut self.io;
            let ready = std::future::poll_fn(|cx| io.poll_fill_buf(cx).map(|r| r.map(|b| b.len())));
            match select(stop.cancelled(), select(deadline.as_mut(), ready)).await {
                Either::Left(()) => break IdleEvent::Cancelled,
                Either::Right(Either::Left(())) => break IdleEvent::Timeout,
                Either::Right(Either::Right(Err(e))) => return Err(Error::Io(e)),
                Either::Right(Either::Right(Ok(0))) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "server closed the connection",
                    )));
                }
                Either::Right(Either::Right(Ok(_))) => {}
            }
            self.read_response(self.timeouts.command).await?;
            match proto::parse(&self.resp).map_err(Error::Parse)? {
                Response::Untagged(u) => {
                    let flagged = matches!(u, Untagged::Fetch(_));
                    untagged(&mut self.st, &u, &mut |_| Ok(()))?;
                    if self.st.changed || flagged {
                        self.st.changed = false;
                        break IdleEvent::Changed;
                    }
                }
                Response::Tagged { status, .. } => {
                    // The server ended IDLE on its own.
                    let r = finish(&mut self.st, "IDLE", &status);
                    self.broken = !matches!(r, Ok(()) | Err(Error::Rejected { .. }));
                    return r.map(|()| IdleEvent::Timeout);
                }
                Response::Continue(_) => {}
            }
        };
        // End IDLE and read to its tagged response.
        self.cmd.clear();
        self.cmd.extend_from_slice(b"DONE\r\n");
        self.write(0, self.cmd.len()).await?;
        loop {
            self.read_response(self.timeouts.command).await?;
            match proto::parse(&self.resp).map_err(Error::Parse)? {
                Response::Tagged { status, .. } => {
                    finish(&mut self.st, "IDLE", &status)?;
                    break;
                }
                Response::Untagged(u) => untagged(&mut self.st, &u, &mut |_| Ok(()))?,
                Response::Continue(_) => {}
            }
        }
        self.broken = false;
        // A change that arrived while IDLE was being ended still counts.
        if event == IdleEvent::Timeout && self.take_changed() {
            return Ok(IdleEvent::Changed);
        }
        Ok(event)
    }

    /// `LOGOUT` and close. Errors are ignored.
    pub async fn logout(mut self) {
        if !self.broken {
            self.begin();
            self.cmd.extend_from_slice(b"LOGOUT");
            let _ = timeout(Duration::from_secs(5), self.run("LOGOUT", &mut |_| Ok(()))).await;
        }
        let _ = timeout(Duration::from_secs(1), self.io.shutdown()).await;
    }
}
