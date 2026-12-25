//! One POP3 connection, driven on kinetio.

use std::fmt;
use std::io;
use std::task::{Context, Poll};
use std::time::Duration;

use kinetio::io::{AsyncRead, AsyncWrite, BufStream, PollStream, RingStream};
use kinetio::net::TcpStream;
use kinetio::time::timeout;
use kinetio_http_tls::{ClientConfig, Connection};
use mailo_smtp::proto::wipe;
use mailo_smtp::tls::TlsStream;

use crate::proto::{self, Capabilities, Decoder};

/// How the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Security {
    /// TLS from the first byte (port 995). The default.
    #[default]
    Implicit,
    /// Plain connection upgraded with STLS (port 110). The upgrade is
    /// never skipped: if it fails, so does the connection.
    StartTls,
    /// No TLS. Only for tests and local servers.
    None,
}

/// How to log in.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credentials {
    /// User name and password: `AUTH PLAIN` when offered, `USER`/`PASS`
    /// otherwise.
    Password {
        /// User name.
        user: String,
        /// Password.
        pass: String,
    },
    /// OAuth 2 bearer token: `AUTH XOAUTH2` (Google, Microsoft).
    XOAuth2 {
        /// Mailbox name.
        user: String,
        /// Access token.
        token: String,
    },
    /// OAuth 2 bearer token: `AUTH OAUTHBEARER` (RFC 7628).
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
    /// TCP connect, TLS handshake, greeting and login, together.
    pub connect: Duration,
    /// Silence allowed while waiting for a reply or the next part of a
    /// message (a large message may take longer in total).
    pub command: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts { connect: Duration::from_secs(30), command: Duration::from_secs(60) }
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
    /// Login.
    pub credentials: Credentials,
    /// Permit logging in without TLS. Off by default.
    pub allow_plaintext_auth: bool,
    /// Trusted roots and TLS settings. Defaults to the system roots.
    pub tls: Option<ClientConfig>,
    /// Time limits.
    pub timeouts: Timeouts,
    /// Largest message kept. A larger one is read through (so the session
    /// stays usable) and reported as [`Message::TooLarge`].
    pub max_message: usize,
    /// Use io_uring send/receive queues when the runtime has them.
    pub prefer_ring: bool,
}

impl Config {
    /// Settings for `host:port` with implicit TLS.
    pub fn new(host: impl Into<String>, port: u16, credentials: Credentials) -> Config {
        Config {
            host: host.into(),
            port,
            security: Security::Implicit,
            credentials,
            allow_plaintext_auth: false,
            tls: None,
            timeouts: Timeouts::default(),
            max_message: 256 * 1024 * 1024,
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
    /// A reply could not be parsed.
    Parse(proto::ParseError),
    /// The server answered `-ERR`.
    Rejected {
        /// What was being done.
        step: &'static str,
        /// The extended response code (`AUTH`, `IN-USE`, `SYS/TEMP`,
        /// `SYS/PERM`, `LOGIN-DELAY`), if any.
        code: Option<String>,
        /// The server's text.
        text: String,
    },
    /// The server lacks something required (STLS, a login method).
    Unsupported(&'static str),
    /// An argument cannot be sent (it holds CR or LF).
    Encode(proto::EncodeError),
    /// A listing or reply was larger than allowed.
    TooLarge,
    /// The server broke the protocol.
    Protocol(&'static str),
    /// An earlier failure (or a dropped future) left the session in an
    /// unknown state; open a new connection.
    Broken,
}

impl Error {
    /// Whether retrying later, on a new connection, may succeed. A
    /// rejection is transient when the server says so (`IN-USE`,
    /// `SYS/TEMP`, `LOGIN-DELAY`).
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Io(_) | Error::Timeout(_) | Error::Broken => true,
            Error::Rejected { code: Some(c), .. } => {
                ["IN-USE", "SYS/TEMP", "LOGIN-DELAY"].iter().any(|t| c.eq_ignore_ascii_case(t))
            }
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "POP3 connection failed: {e}"),
            Error::Timeout(step) => write!(f, "POP3 timed out during {step}"),
            Error::Tls(e) => write!(f, "TLS failed: {e}"),
            Error::Parse(e) => write!(f, "{e}"),
            Error::Rejected { step, code: Some(c), text } => write!(f, "POP3 {step} refused [{c}]: {text}"),
            Error::Rejected { step, code: None, text } => write!(f, "POP3 {step} refused: {text}"),
            Error::Unsupported(what) => write!(f, "POP3 server does not support {what}"),
            Error::Encode(e) => write!(f, "{e}"),
            Error::TooLarge => f.write_str("POP3 reply too large"),
            Error::Protocol(what) => write!(f, "POP3 protocol violation: {what}"),
            Error::Broken => f.write_str("POP3 session is broken; open a new connection"),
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

/// One message from [`Client::retr`], [`Client::retr_many`] or
/// [`Client::top`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    /// The message, dot-stuffing removed, lines ending in CRLF. Borrowed
    /// from a buffer the client reuses.
    Body(&'a [u8]),
    /// The server refused it (`-ERR`, usually "no such message").
    Refused(&'a str),
    /// Larger than [`Config::max_message`]; it was read and dropped.
    TooLarge,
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
    io::Error::new(io::ErrorKind::NotConnected, "POP3 connection closed")
}

fn eof() -> Error {
    Error::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the connection"))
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

/// Body buffers above this are shrunk back after the command.
const KEEP_BUFFER: usize = 1024 * 1024;
/// Largest listing (CAPA, LIST, UIDL) accepted.
const MAX_LISTING: usize = 64 * 1024 * 1024;
/// RETR/DELE commands sent in one write when pipelining.
const WINDOW: usize = 128;
/// RFC 5034 §4: a longer AUTH line sends its response after a `+`.
const MAX_AUTH_LINE: usize = 255;

/// An open, logged-in POP3 session.
pub struct Client {
    io: BufStream<Transport>,
    caps: Capabilities,
    caps_seen: bool,
    /// Commands being sent.
    cmd: Vec<u8>,
    /// The last status line.
    line: Vec<u8>,
    /// The last multi-line body.
    body: Vec<u8>,
    /// SASL scratch.
    scratch: Vec<u8>,
    timeouts: Timeouts,
    max_message: usize,
    tls: bool,
    /// A command is in flight, or failed mid-way.
    broken: bool,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("tls", &self.tls)
            .field("capabilities", &self.caps)
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

fn tls_config(cfg: &Config) -> Result<ClientConfig, Error> {
    let base = match &cfg.tls {
        Some(c) => c.clone(),
        None => ClientConfig::system().map_err(|e| Error::Tls(e.to_string()))?,
    };
    base.alpn(&[b"pop3"]).map_err(|e| Error::Tls(e.to_string()))
}

async fn limit<T>(d: Duration, step: &'static str, f: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    timeout(d, f).await.map_err(|_| Error::Timeout(step))?
}

impl Client {
    /// Connect, read the greeting, upgrade to TLS and log in, as `cfg`
    /// says, all within [`Timeouts::connect`].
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
            caps: Capabilities::default(),
            caps_seen: false,
            cmd: Vec::with_capacity(256),
            line: Vec::with_capacity(512),
            body: Vec::with_capacity(16 * 1024),
            scratch: Vec::new(),
            timeouts: cfg.timeouts,
            max_message: cfg.max_message,
            tls,
            broken: false,
        };
        c.broken = true;
        c.read_status("greeting").await?;
        c.broken = false;
        c.capa().await?;
        if cfg.security == Security::StartTls {
            if c.caps_seen && !c.caps.stls {
                return Err(Error::Unsupported("STLS"));
            }
            if let Some(tc) = &tls_cfg {
                c.stls(tc, &cfg.host).await?;
            }
        }
        if !c.tls && !cfg.allow_plaintext_auth {
            return Err(Error::Unsupported("login without TLS (set allow_plaintext_auth to permit it)"));
        }
        c.login(&cfg.credentials).await?;
        // Capabilities may change after login (RFC 2449 §5).
        if c.caps_seen {
            c.capa().await?;
        }
        Ok(c)
    }

    /// What the server offers (empty if it does not answer CAPA).
    pub fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    /// Whether the session is encrypted.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Whether a failure (or a dropped future) left the session unusable.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    // ---- plumbing ----

    async fn send(&mut self) -> Result<(), Error> {
        let (io, cmd) = (&mut self.io, &self.cmd);
        limit(self.timeouts.command, "sending a command", async {
            io.write_all(cmd).await?;
            io.flush().await?;
            Ok(())
        })
        .await
    }

    /// Read one status line into `line`. `-ERR` becomes
    /// [`Error::Rejected`].
    async fn read_status(&mut self, step: &'static str) -> Result<(), Error> {
        self.read_line().await?;
        let s = proto::status(&self.line).map_err(Error::Parse)?;
        if s.ok {
            Ok(())
        } else {
            Err(Error::Rejected { step, code: s.code.map(str::to_owned), text: s.text.to_owned() })
        }
    }

    async fn read_line(&mut self) -> Result<(), Error> {
        self.line.clear();
        let (io, line) = (&mut self.io, &mut self.line);
        let n =
            limit(self.timeouts.command, "reading a reply", async { Ok(io.read_line(line, proto::MAX_LINE).await?) })
                .await?;
        if n == 0 {
            return Err(eof());
        }
        Ok(())
    }

    /// The text of the last status line.
    fn text(&self) -> &str {
        proto::status(&self.line).map(|s| s.text).unwrap_or("")
    }

    /// Read a multi-line body into `body`, keeping at most `max` bytes;
    /// true when it was longer (and cut).
    async fn read_body(&mut self, max: usize) -> Result<bool, Error> {
        self.body.clear();
        let mut d = Decoder::new(max);
        let (io, body, wait) = (&mut self.io, &mut self.body, self.timeouts.command);
        loop {
            let got = limit(wait, "reading a message", async {
                Ok(std::future::poll_fn(|cx| io.poll_fill_buf(cx).map(|r| r.map(|b| b.len()))).await?)
            })
            .await?;
            if got == 0 {
                return Err(eof());
            }
            let fed = d.feed(io.buffer(), body);
            io.consume(fed.used);
            if fed.done {
                return Ok(d.is_over());
            }
        }
    }

    fn shrink(&mut self) {
        if self.body.capacity() > KEEP_BUFFER {
            self.body = Vec::with_capacity(16 * 1024);
        }
    }

    /// Run `f` as one exchange: if it fails with anything but a
    /// rejection, or its future is dropped, the session is marked broken.
    fn begin(&mut self) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        self.broken = true;
        self.cmd.clear();
        Ok(())
    }

    fn end<T>(&mut self, r: Result<T, Error>) -> Result<T, Error> {
        self.broken = !matches!(r, Ok(_) | Err(Error::Rejected { .. }) | Err(Error::TooLarge));
        self.shrink();
        r
    }

    /// One command with a status reply.
    async fn simple(&mut self, step: &'static str) -> Result<(), Error> {
        let r = async {
            self.send().await?;
            self.read_status(step).await
        }
        .await;
        self.end(r)
    }

    // ---- session setup ----

    /// `CAPA`. A server that refuses it is taken to offer nothing.
    async fn capa(&mut self) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"CAPA\r\n");
        let r = async {
            self.send().await?;
            match self.read_status("CAPA").await {
                Ok(()) => {}
                Err(Error::Rejected { .. }) => return Ok(false),
                Err(e) => return Err(e),
            }
            if self.read_body(MAX_LISTING).await? {
                return Err(Error::TooLarge);
            }
            Ok(true)
        }
        .await;
        let r = self.end(r);
        let seen = r?;
        self.caps = Capabilities::default();
        self.caps_seen = seen;
        if seen {
            for l in self.body.split(|&b| b == b'\n') {
                self.caps.line(l.strip_suffix(b"\r").unwrap_or(l));
            }
        }
        Ok(())
    }

    async fn stls(&mut self, tc: &ClientConfig, host: &str) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"STLS\r\n");
        let r = self.simple("STLS").await;
        r?;
        // Anything buffered arrived before TLS and could be injected.
        if !self.io.buffer().is_empty() {
            self.broken = true;
            return Err(Error::Protocol("data after the STLS reply"));
        }
        let conn = Connection::client(tc, host).map_err(|e| Error::Tls(e.to_string()))?;
        let io = std::mem::replace(&mut self.io, BufStream::with_capacity(0, Transport::Closed));
        self.broken = true;
        let Transport::Plain(raw) = io.into_inner() else {
            return Err(Error::Protocol("STLS on a TLS connection"));
        };
        let tls = limit(self.timeouts.connect, "TLS handshake", async {
            TlsStream::handshake(raw, conn).await.map_err(|e| Error::Tls(e.to_string()))
        })
        .await?;
        self.io = BufStream::with_capacity(16 * 1024, Transport::Tls(Box::new(tls)));
        self.tls = true;
        self.broken = false;
        // What was offered before TLS is void (RFC 2595 §4).
        self.capa().await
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
        let known = self.caps_seen;
        self.scratch.clear();
        let r = match cred {
            Credentials::Password { user, pass } if self.caps.sasl_plain => {
                self.scratch.push(0);
                self.scratch.extend_from_slice(user.as_bytes());
                self.scratch.push(0);
                self.scratch.extend_from_slice(pass.as_bytes());
                self.auth(b"PLAIN").await
            }
            Credentials::Password { user, pass } => {
                if known && !self.caps.user {
                    return Err(Error::Unsupported("a login method (no USER and no SASL PLAIN)"));
                }
                self.user_pass(user, pass).await
            }
            Credentials::XOAuth2 { user, token } => {
                if known && !self.caps.sasl_xoauth2 {
                    return Err(Error::Unsupported("SASL XOAUTH2"));
                }
                self.scratch.extend_from_slice(b"user=");
                self.scratch.extend_from_slice(user.as_bytes());
                self.scratch.extend_from_slice(b"\x01auth=Bearer ");
                self.scratch.extend_from_slice(token.as_bytes());
                self.scratch.extend_from_slice(b"\x01\x01");
                self.auth(b"XOAUTH2").await
            }
            Credentials::OAuthBearer { user, token } => {
                if known && !self.caps.sasl_oauthbearer {
                    return Err(Error::Unsupported("SASL OAUTHBEARER"));
                }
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
                self.auth(b"OAUTHBEARER").await
            }
        };
        wipe(&mut self.scratch);
        wipe(&mut self.cmd);
        r
    }

    async fn user_pass(&mut self, user: &str, pass: &str) -> Result<(), Error> {
        self.begin()?;
        let r = proto::command(&mut self.cmd, b"USER", Some(user.as_bytes())).map_err(Error::Encode);
        if let Err(e) = r {
            self.broken = false;
            return Err(e);
        }
        self.simple("USER").await?;
        self.begin()?;
        let r = proto::command(&mut self.cmd, b"PASS", Some(pass.as_bytes())).map_err(Error::Encode);
        if let Err(e) = r {
            self.broken = false;
            return Err(e);
        }
        self.simple("PASS").await
    }

    /// `AUTH mech` with the response in `scratch`: on the AUTH line when
    /// it fits (RFC 5034 §4), otherwise after the server's `+`. A further
    /// challenge is an error report; it is cancelled with `*` to get the
    /// failure.
    async fn auth(&mut self, mech: &[u8]) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"AUTH ");
        self.cmd.extend_from_slice(mech);
        let head = self.cmd.len();
        self.cmd.push(b' ');
        mailo_codec::base64_encode(&self.scratch, &mut self.cmd);
        self.cmd.extend_from_slice(b"\r\n");
        let split = if self.cmd.len() > MAX_AUTH_LINE {
            // `AUTH mech` CRLF, then the response on its own line.
            self.cmd.truncate(head);
            self.cmd.extend_from_slice(b"\r\n");
            let at = self.cmd.len();
            mailo_codec::base64_encode(&self.scratch, &mut self.cmd);
            self.cmd.extend_from_slice(b"\r\n");
            Some(at)
        } else {
            None
        };
        let r = async {
            let all = self.cmd.len();
            let first = split.unwrap_or(all);
            self.write_range(0, first).await?;
            if let Some(at) = split {
                self.read_line().await?;
                let s = proto::status(&self.line).map_err(Error::Parse)?;
                if !s.continuation {
                    return Err(rejected("AUTH", &self.line));
                }
                self.write_range(at, all).await?;
            }
            loop {
                self.read_line().await?;
                let s = proto::status(&self.line).map_err(Error::Parse)?;
                if !s.continuation {
                    return if s.ok { Ok(()) } else { Err(rejected("AUTH", &self.line)) };
                }
                // An error challenge: cancel (RFC 5034 §4) and read on.
                let io = &mut self.io;
                limit(self.timeouts.command, "sending a command", async {
                    io.write_all(b"*\r\n").await?;
                    io.flush().await?;
                    Ok(())
                })
                .await?;
            }
        }
        .await;
        self.end(r)
    }

    async fn write_range(&mut self, from: usize, to: usize) -> Result<(), Error> {
        let (io, cmd) = (&mut self.io, &self.cmd);
        let part = cmd.get(from..to).unwrap_or_default();
        limit(self.timeouts.command, "sending a command", async {
            io.write_all(part).await?;
            io.flush().await?;
            Ok(())
        })
        .await
    }

    // ---- transaction commands ----

    /// `STAT`: the number of messages and their total size in bytes.
    pub async fn stat(&mut self) -> Result<(u32, u64), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"STAT\r\n");
        self.simple("STAT").await?;
        let (n, size) = proto::two_words(self.text()).ok_or(Error::Protocol("malformed STAT reply"))?;
        Ok((n, size.parse().map_err(|_| Error::Protocol("malformed STAT reply"))?))
    }

    /// `LIST`: every message's number and size.
    pub async fn list(&mut self, mut f: impl FnMut(u32, u64)) -> Result<(), Error> {
        self.listing(b"LIST\r\n", "LIST").await?;
        for l in lines(&self.body) {
            if let Some((n, size)) = proto::two_words(l).and_then(|(n, s)| Some((n, s.parse().ok()?))) {
                f(n, size);
            }
        }
        Ok(())
    }

    /// `UIDL`: every message's number and unique id (stable across
    /// sessions, unlike the number).
    pub async fn uidl(&mut self, mut f: impl FnMut(u32, &str)) -> Result<(), Error> {
        self.listing(b"UIDL\r\n", "UIDL").await?;
        for l in lines(&self.body) {
            if let Some((n, uid)) = proto::two_words(l) {
                f(n, uid);
            }
        }
        Ok(())
    }

    async fn listing(&mut self, cmd: &[u8], step: &'static str) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(cmd);
        let r = async {
            self.send().await?;
            self.read_status(step).await?;
            if self.read_body(MAX_LISTING).await? {
                return Err(Error::TooLarge);
            }
            Ok(())
        }
        .await;
        self.end(r)
    }

    /// `RETR n`: one message, handed to `f`.
    pub async fn retr<T>(&mut self, n: u32, f: impl FnOnce(Message<'_>) -> T) -> Result<T, Error> {
        self.begin()?;
        proto::command_n(&mut self.cmd, b"RETR", n);
        let r = async {
            self.send().await?;
            self.message("RETR").await
        }
        .await;
        let r = self.end(r)?;
        Ok(f(match r {
            Some(true) => Message::TooLarge,
            Some(false) => Message::Body(&self.body),
            None => Message::Refused(self.text()),
        }))
    }

    /// `TOP n lines`: the header and the first `lines` lines of the body.
    pub async fn top<T>(&mut self, n: u32, lines: u32, f: impl FnOnce(Message<'_>) -> T) -> Result<T, Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"TOP ");
        proto::push_num(&mut self.cmd, u64::from(n));
        proto::command_n(&mut self.cmd, b"", lines);
        let r = async {
            self.send().await?;
            self.message("TOP").await
        }
        .await;
        let r = self.end(r)?;
        Ok(f(match r {
            Some(true) => Message::TooLarge,
            Some(false) => Message::Body(&self.body),
            None => Message::Refused(self.text()),
        }))
    }

    /// Read one message reply: `None` for `-ERR`, `Some(over)` otherwise.
    async fn message(&mut self, step: &'static str) -> Result<Option<bool>, Error> {
        match self.read_status(step).await {
            Ok(()) => Ok(Some(self.read_body(self.max_message).await?)),
            Err(Error::Rejected { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `RETR` for each of `ids`, in order, handing each to `f`. With
    /// PIPELINING the commands go out in batches of up to 128 per write,
    /// so a mailbox drains in about one round trip per batch rather than
    /// one per message.
    pub async fn retr_many(&mut self, ids: &[u32], mut f: impl FnMut(u32, Message<'_>)) -> Result<(), Error> {
        let window = if self.caps.pipelining { WINDOW } else { 1 };
        for batch in ids.chunks(window) {
            self.begin()?;
            for &n in batch {
                proto::command_n(&mut self.cmd, b"RETR", n);
            }
            let r = async {
                self.send().await?;
                for &n in batch {
                    let m = self.message("RETR").await?;
                    f(
                        n,
                        match m {
                            Some(true) => Message::TooLarge,
                            Some(false) => Message::Body(&self.body),
                            None => Message::Refused(self.text()),
                        },
                    );
                }
                Ok(())
            }
            .await;
            self.end(r)?;
        }
        Ok(())
    }

    /// `DELE n`: mark a message for deletion when the session ends with
    /// [`Client::quit`].
    pub async fn dele(&mut self, n: u32) -> Result<(), Error> {
        self.begin()?;
        proto::command_n(&mut self.cmd, b"DELE", n);
        self.simple("DELE").await
    }

    /// `DELE` for each of `ids`, pipelined like [`Client::retr_many`].
    /// Returns how many the server accepted.
    pub async fn dele_many(&mut self, ids: &[u32]) -> Result<usize, Error> {
        let window = if self.caps.pipelining { WINDOW } else { 1 };
        let mut done = 0usize;
        for batch in ids.chunks(window) {
            self.begin()?;
            for &n in batch {
                proto::command_n(&mut self.cmd, b"DELE", n);
            }
            let r = async {
                self.send().await?;
                let mut ok = 0usize;
                for _ in batch {
                    match self.read_status("DELE").await {
                        Ok(()) => ok += 1,
                        Err(Error::Rejected { .. }) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(ok)
            }
            .await;
            done += self.end(r)?;
        }
        Ok(done)
    }

    /// `RSET`: unmark every message marked for deletion.
    pub async fn rset(&mut self) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"RSET\r\n");
        self.simple("RSET").await
    }

    /// `NOOP`: check the session is alive.
    pub async fn noop(&mut self) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"NOOP\r\n");
        self.simple("NOOP").await
    }

    /// `QUIT`: end the session. Messages marked with DELE are removed
    /// only when this succeeds.
    pub async fn quit(mut self) -> Result<(), Error> {
        self.begin()?;
        self.cmd.extend_from_slice(b"QUIT\r\n");
        self.simple("QUIT").await?;
        let io = &mut self.io;
        let _ = timeout(self.timeouts.command, io.shutdown()).await;
        Ok(())
    }
}

fn rejected(step: &'static str, line: &[u8]) -> Error {
    match proto::status(line) {
        Ok(s) => Error::Rejected { step, code: s.code.map(str::to_owned), text: s.text.to_owned() },
        Err(e) => Error::Parse(e),
    }
}

/// The lines of a listing, without their line ends.
fn lines(body: &[u8]) -> impl Iterator<Item = &str> {
    body.split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty())
        .filter_map(|l| core::str::from_utf8(l).ok())
}
