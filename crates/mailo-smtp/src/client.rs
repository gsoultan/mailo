//! One SMTP connection, driven on kinetio.

use std::fmt;
use std::io;
use std::task::{Context, Poll};
use std::time::Duration;

use kinetio::io::{AsyncRead, AsyncWrite, BufStream, PollStream, RingStream};
use kinetio::net::TcpStream;
use kinetio::time::timeout;
use kinetio_http_tls::{ClientConfig, Connection};

use crate::proto::{self, Extensions, Line, MailParams, Reply, ReplyError, ReplyReader};
use crate::tls::TlsStream;

/// How the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Security {
    /// TLS from the first byte (port 465, RFC 8314). The default.
    #[default]
    Implicit,
    /// Plain connection upgraded with STARTTLS, which must be offered
    /// (port 587). The upgrade is never skipped.
    StartTls,
    /// STARTTLS when the server offers it, plain otherwise. Only for
    /// relays on a trusted network: a network attacker can strip it.
    Opportunistic,
    /// No TLS. Only for tests and local relays.
    None,
}

/// How to log in.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credentials {
    /// User name and password: AUTH PLAIN, or LOGIN if PLAIN is not offered.
    Password {
        /// User name.
        user: String,
        /// Password.
        pass: String,
    },
    /// OAuth 2 bearer token: AUTH XOAUTH2, or OAUTHBEARER if XOAUTH2 is
    /// not offered.
    OAuth2 {
        /// User (mailbox) name.
        user: String,
        /// Access token.
        token: String,
    },
    /// OAuth 2 bearer token: AUTH OAUTHBEARER (RFC 7628) and nothing else.
    OAuthBearer {
        /// User (mailbox) name.
        user: String,
        /// Access token.
        token: String,
    },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print secrets.
        match self {
            Credentials::Password { user, .. } => {
                f.debug_struct("Password").field("user", user).finish_non_exhaustive()
            }
            Credentials::OAuth2 { user, .. } => f.debug_struct("OAuth2").field("user", user).finish_non_exhaustive(),
            Credentials::OAuthBearer { user, .. } => {
                f.debug_struct("OAuthBearer").field("user", user).finish_non_exhaustive()
            }
        }
    }
}

/// Time limits. Defaults follow RFC 5321 §4.5.3.2, shortened where waiting
/// that long only hides a dead server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// TCP connect, TLS handshake and the greeting.
    pub connect: Duration,
    /// Each command's reply.
    pub command: Duration,
    /// Sending the message and the reply to the final dot.
    pub data: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts { connect: Duration::from_secs(30), command: Duration::from_secs(60), data: Duration::from_secs(600) }
    }
}

/// Everything needed to open a connection. Build once, share by
/// reference (or in an `Rc`) between connections.
#[derive(Debug, Clone)]
pub struct Config {
    /// Server host name (also the TLS name checked against its certificate).
    pub host: String,
    /// Server port.
    pub port: u16,
    /// TLS mode.
    pub security: Security,
    /// Name sent in EHLO. Defaults to `localhost`; set it to this host's
    /// public name for direct delivery.
    pub hello_name: String,
    /// Login, if the server needs one.
    pub credentials: Option<Credentials>,
    /// Permit AUTH on a connection without TLS. Off by default.
    pub allow_plaintext_auth: bool,
    /// Trusted roots and TLS settings. Defaults to the system roots.
    pub tls: Option<ClientConfig>,
    /// Time limits.
    pub timeouts: Timeouts,
    /// Use io_uring send/receive queues (RingStream) when the runtime has a
    /// buffer pool; PollStream otherwise. On by default.
    pub prefer_ring: bool,
    /// Send with BDAT (RFC 3030) when the server offers CHUNKING and
    /// PIPELINING: the envelope and the message go in one write and come
    /// back as one batch of replies, a round trip less than DATA, and the
    /// message is not dot-stuffed. On by default.
    pub chunking: bool,
}

impl Config {
    /// Settings for `host:port` with implicit TLS and no login.
    pub fn new(host: impl Into<String>, port: u16) -> Config {
        Config {
            host: host.into(),
            port,
            security: Security::Implicit,
            hello_name: "localhost".into(),
            credentials: None,
            allow_plaintext_auth: false,
            tls: None,
            timeouts: Timeouts::default(),
            prefer_ring: true,
            chunking: true,
        }
    }
}

/// Why a send or a connection failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Network failure.
    Io(io::Error),
    /// A time limit passed.
    Timeout(&'static str),
    /// TLS setup failed (no roots, bad name, handshake).
    Tls(String),
    /// The server's reply could not be read.
    Reply(ReplyError),
    /// The server refused a step.
    Rejected {
        /// What was being done.
        step: &'static str,
        /// Reply code.
        code: u16,
        /// Enhanced status, if given.
        enhanced: Option<proto::Enhanced>,
        /// Reply text.
        text: String,
    },
    /// The server lacks something required (STARTTLS, an AUTH mechanism,
    /// SMTPUTF8, or the message is over its SIZE limit).
    Unsupported(&'static str),
    /// An envelope address was refused before sending.
    Address(proto::AddressError),
    /// Every recipient was refused.
    NoRecipients(Vec<Rejection>),
    /// The server sent bytes it should not have (for example after the
    /// STARTTLS reply).
    Protocol(&'static str),
    /// A [`CredentialSource`](crate::CredentialSource) had none to give.
    Credentials {
        /// Whether asking again later may work.
        transient: bool,
        /// Why.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Every connection the [`Pool`](crate::Pool) may open is in use, and
    /// none came back within its `wait_timeout`.
    PoolFull,
    /// The pool was [closed](crate::Pool::close).
    PoolClosed,
}

impl Error {
    /// Whether retrying later (or on another connection) may succeed: 4xx
    /// replies, time-outs and network failures.
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Io(_) | Error::Timeout(_) | Error::PoolFull => true,
            Error::Credentials { transient, .. } => *transient,
            Error::Rejected { code, .. } => (400..500).contains(code),
            Error::NoRecipients(r) => r.iter().all(|x| (400..500).contains(&x.code)),
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "SMTP connection failed: {e}"),
            Error::Timeout(step) => write!(f, "SMTP timed out during {step}"),
            Error::Tls(e) => write!(f, "TLS failed: {e}"),
            Error::Reply(e) => write!(f, "{e}"),
            Error::Rejected { step, code, text, .. } => write!(f, "SMTP {step} refused: {code} {text}"),
            Error::Unsupported(what) => write!(f, "SMTP server does not support {what}"),
            Error::Address(e) => write!(f, "{e}"),
            Error::NoRecipients(r) => write!(f, "all {} recipients refused", r.len()),
            Error::Protocol(what) => write!(f, "SMTP protocol violation: {what}"),
            Error::Credentials { source, .. } => write!(f, "no SMTP credentials: {source}"),
            Error::PoolFull => f.write_str("every pooled SMTP connection is in use"),
            Error::PoolClosed => f.write_str("the SMTP pool is closed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Reply(e) => Some(e),
            Error::Address(e) => Some(e),
            Error::Credentials { source, .. } => Some(&**source),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// A refused recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// The address.
    pub recipient: String,
    /// Reply code.
    pub code: u16,
    /// Reply text.
    pub text: String,
}

/// The outcome of a successful send.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sent {
    /// Recipients the server accepted.
    pub accepted: usize,
    /// Recipients refused (the message went to the others). Empty, and
    /// so not allocated, when all were accepted.
    pub rejected: Vec<Rejection>,
}

/// The sender and recipients.
#[derive(Debug, Clone, Copy)]
pub struct Envelope<'a> {
    /// Return path; `""` for the null sender (bounces).
    pub from: &'a str,
    /// Recipients.
    pub to: &'a [&'a str],
}

/// The raw socket, with or without io_uring queues.
pub(crate) enum Raw {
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

/// The connection: plain, or TLS over the raw socket.
pub(crate) enum Transport<S = Raw> {
    Plain(S),
    Tls(Box<TlsStream<S>>),
    /// Only while STARTTLS swaps the stream.
    Closed,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "SMTP connection closed")
}

impl<S: AsyncRead + AsyncWrite> AsyncRead for Transport<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        match self {
            Transport::Plain(s) => s.poll_read(cx, dst),
            Transport::Tls(s) => s.poll_read(cx, dst),
            Transport::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl<S: AsyncRead + AsyncWrite> AsyncWrite for Transport<S> {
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

/// An open, greeted (and, if configured, authenticated) SMTP session.
pub struct Client {
    io: BufStream<Transport>,
    ext: Extensions,
    reader: ReplyReader,
    line: Vec<u8>,
    out: Vec<u8>,
    data: Vec<u8>,
    scratch: Vec<u8>,
    timeouts: Timeouts,
    tls: bool,
    /// Use BDAT when offered.
    chunking: bool,
    /// A command failed mid-way: the session state is unknown.
    broken: bool,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("tls", &self.tls).field("extensions", &self.ext).finish_non_exhaustive()
    }
}

fn tls_config(cfg: &Config) -> Result<ClientConfig, Error> {
    let base = match &cfg.tls {
        Some(c) => c.clone(),
        None => ClientConfig::system().map_err(|e| Error::Tls(e.to_string()))?,
    };
    // SMTP has no ALPN protocol; offering http/1.1 would be wrong.
    base.alpn(&[]).map_err(|e| Error::Tls(e.to_string()))
}

async fn with_timeout<T>(
    limit: Duration,
    step: &'static str,
    f: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    timeout(limit, f).await.map_err(|_| Error::Timeout(step))?
}

impl Client {
    /// Connect, read the greeting, EHLO, upgrade to TLS and log in, as
    /// `cfg` says.
    pub async fn connect(cfg: &Config) -> Result<Client, Error> {
        Client::connect_as(cfg, cfg.credentials.as_ref()).await
    }

    /// [`connect`](Self::connect), logging in with `credentials` instead of
    /// those in `cfg`, or not at all.
    pub async fn connect_as(cfg: &Config, credentials: Option<&Credentials>) -> Result<Client, Error> {
        with_timeout(cfg.timeouts.connect, "connect", Client::open(cfg, credentials)).await
    }

    async fn open(cfg: &Config, credentials: Option<&Credentials>) -> Result<Client, Error> {
        let tcp = TcpStream::connect_host(&cfg.host, cfg.port).await?;
        let _ = tcp.set_nodelay(true);
        let raw = if cfg.prefer_ring {
            // Fails when the runtime has no buffer pool; fall back.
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
        let transport = match (&cfg.security, &tls_cfg) {
            (Security::Implicit, Some(tc)) => {
                let conn = Connection::client(tc, &cfg.host).map_err(|e| Error::Tls(e.to_string()))?;
                tls = true;
                Transport::Tls(Box::new(TlsStream::handshake(raw, conn).await?))
            }
            _ => Transport::Plain(raw),
        };
        let mut c = Client {
            io: BufStream::with_capacity(16 * 1024, transport),
            ext: Extensions::default(),
            reader: ReplyReader::new(),
            line: Vec::with_capacity(512),
            out: Vec::with_capacity(1024),
            data: Vec::new(),
            scratch: Vec::new(),
            timeouts: cfg.timeouts,
            tls,
            chunking: cfg.chunking,
            broken: false,
        };
        c.expect("greeting", 220).await?;
        c.ehlo(&cfg.hello_name).await?;
        let want_starttls = match cfg.security {
            Security::StartTls => {
                if !c.ext.starttls {
                    return Err(Error::Unsupported("STARTTLS"));
                }
                true
            }
            Security::Opportunistic => c.ext.starttls,
            _ => false,
        };
        if want_starttls {
            if let Some(tc) = &tls_cfg {
                c.starttls(tc, &cfg.host).await?;
                c.ehlo(&cfg.hello_name).await?;
            }
        }
        if let Some(cred) = credentials {
            if mailo_sasl::require_tls(c.tls, cfg.allow_plaintext_auth).is_err() {
                return Err(Error::Unsupported("AUTH without TLS (set allow_plaintext_auth to permit it)"));
            }
            c.auth(cred).await?;
        }
        Ok(c)
    }

    /// A closed client; every call on it fails. It allocates only the
    /// smallest buffers a `BufStream` takes (64 bytes each).
    pub(crate) fn closed() -> Client {
        Client {
            io: BufStream::with_capacity(0, Transport::Closed),
            ext: Extensions::default(),
            reader: ReplyReader::new(),
            line: Vec::new(),
            out: Vec::new(),
            data: Vec::new(),
            scratch: Vec::new(),
            timeouts: Timeouts::default(),
            tls: false,
            chunking: false,
            broken: true,
        }
    }

    /// What the server offered in its last EHLO reply.
    pub fn extensions(&self) -> &Extensions {
        &self.ext
    }

    /// The server's last reply. After [`send`](Client::send) succeeds this
    /// is the reply to the message, which often holds the queue ID.
    pub fn last_reply(&self) -> Reply<'_> {
        self.reader.reply()
    }

    /// Whether the session is encrypted.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Whether a failure left the session in an unknown state; such a
    /// client must not be reused.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    async fn ehlo(&mut self, name: &str) -> Result<(), Error> {
        self.out.clear();
        proto::hello(&mut self.out, true, name);
        self.flush_out().await?;
        let r = self.read_reply(self.timeouts.command).await?;
        if r.is_positive() {
            self.ext = Extensions::parse(&r);
            return Ok(());
        }
        // An old server: HELO, with no extensions.
        self.out.clear();
        proto::hello(&mut self.out, false, name);
        self.flush_out().await?;
        self.ext = Extensions::default();
        self.expect("HELO", 250).await
    }

    async fn starttls(&mut self, tc: &ClientConfig, host: &str) -> Result<(), Error> {
        self.command(b"STARTTLS\r\n", "STARTTLS", 220).await?;
        // Anything already buffered was sent before TLS and could be an
        // injected reply (CVE-2011-0411 class): refuse it.
        if !self.io.buffer().is_empty() {
            self.broken = true;
            return Err(Error::Protocol("data after the STARTTLS reply"));
        }
        let conn = Connection::client(tc, host).map_err(|e| Error::Tls(e.to_string()))?;
        let io = std::mem::replace(&mut self.io, BufStream::with_capacity(0, Transport::Closed));
        self.broken = true; // until the handshake succeeds
        let Transport::Plain(raw) = io.into_inner() else {
            return Err(Error::Protocol("STARTTLS on a TLS connection"));
        };
        let tls = with_timeout(self.timeouts.connect, "TLS handshake", async {
            TlsStream::handshake(raw, conn).await.map_err(|e| Error::Tls(e.to_string()))
        })
        .await?;
        self.io = BufStream::with_capacity(16 * 1024, Transport::Tls(Box::new(tls)));
        self.tls = true;
        self.broken = false;
        Ok(())
    }

    async fn auth(&mut self, cred: &Credentials) -> Result<(), Error> {
        let m = self.ext.auth;
        self.out.clear();
        // A separator inside a field would end it early.
        match cred {
            Credentials::Password { user, pass } => mailo_sasl::check_password(user, pass),
            Credentials::OAuth2 { user, token } | Credentials::OAuthBearer { user, token } => {
                mailo_sasl::check_token(user, token)
            }
        }
        .map_err(sasl_error)?;
        match cred {
            Credentials::OAuthBearer { user, token } | Credentials::OAuth2 { user, token }
                if m.oauth_bearer && (!m.xoauth2 || matches!(cred, Credentials::OAuthBearer { .. })) =>
            {
                proto::try_auth_oauth_bearer(&mut self.out, user, token, &mut self.scratch).map_err(sasl_error)?;
                match self.send_secret("AUTH", 235).await {
                    // An error challenge, to be answered with ^A (RFC 7628
                    // §3.2.3) before the final reply.
                    Err(Error::Rejected { code: 334, .. }) => self.command(b"AQ==\r\n", "AUTH", 235).await,
                    r => r,
                }
            }
            Credentials::OAuthBearer { .. } => Err(Error::Unsupported("AUTH OAUTHBEARER")),
            Credentials::OAuth2 { user, token } => {
                if !m.xoauth2 {
                    return Err(Error::Unsupported("AUTH XOAUTH2 or OAUTHBEARER"));
                }
                proto::try_auth_xoauth2(&mut self.out, user, token, &mut self.scratch).map_err(sasl_error)?;
                match self.send_secret("AUTH", 235).await {
                    // An error challenge: an empty line ends the exchange
                    // and fetches the final (failure) reply.
                    Err(Error::Rejected { code: 334, .. }) => self.command(b"\r\n", "AUTH", 235).await,
                    r => r,
                }
            }
            Credentials::Password { user, pass } if m.plain => {
                proto::try_auth_plain(&mut self.out, user, pass, &mut self.scratch).map_err(sasl_error)?;
                self.send_secret("AUTH", 235).await
            }
            Credentials::Password { user, pass } if m.login => {
                self.command(b"AUTH LOGIN\r\n", "AUTH LOGIN", 334).await?;
                self.out.clear();
                proto::base64_line(&mut self.out, user.as_bytes());
                self.send_secret("AUTH LOGIN", 334).await?;
                self.out.clear();
                proto::base64_line(&mut self.out, pass.as_bytes());
                self.send_secret("AUTH", 235).await
            }
            Credentials::Password { .. } => Err(Error::Unsupported("AUTH PLAIN or LOGIN")),
        }
    }

    /// Send `self.out` (holding a secret), wipe it, and check the reply.
    async fn send_secret(&mut self, step: &'static str, want: u16) -> Result<(), Error> {
        let r = self.flush_out().await;
        proto::wipe(&mut self.out);
        proto::wipe(&mut self.scratch);
        r?;
        self.expect(step, want).await
    }

    /// Send one message. `message` is the complete RFC 5322 message (for
    /// example from `mailo_mime::Renderer`); line endings are normalised
    /// and dots stuffed here. Recipients the server refuses are reported
    /// in [`Sent::rejected`]; if all are refused nothing is sent.
    ///
    /// If this future is dropped before it ends, the message may or may
    /// not be delivered, and the client is [broken](Self::is_broken).
    pub async fn send(&mut self, env: &Envelope<'_>, message: &[u8]) -> Result<Sent, Error> {
        if self.broken {
            return Err(Error::Protocol("session is broken; open a new connection"));
        }
        // Until its replies are read the session is out of step, and it
        // stays so if this future is dropped: the next message would take
        // this one's replies for its own.
        self.broken = true;
        let r = self.send_inner(env, message).await;
        self.broken = match &r {
            Ok(_) | Err(Error::Address(_) | Error::Unsupported(_)) => false,
            // A refused envelope leaves the session usable after RSET; any
            // other failure does not.
            Err(Error::Rejected { .. } | Error::NoRecipients(_)) => {
                self.command(b"RSET\r\n", "RSET", 250).await.is_err()
            }
            Err(_) => true,
        };
        r
    }

    async fn send_inner(&mut self, env: &Envelope<'_>, message: &[u8]) -> Result<Sent, Error> {
        // Check everything before the first byte goes out.
        let mut utf8 = !env.from.is_empty() && proto::check_address(env.from).map_err(Error::Address)?;
        if env.to.is_empty() {
            return Err(Error::Address(proto::AddressError::Empty));
        }
        for to in env.to {
            utf8 |= proto::check_address(to).map_err(Error::Address)?;
        }
        if utf8 && !self.ext.smtputf8 {
            return Err(Error::Unsupported("SMTPUTF8 (an address is not ASCII)"));
        }
        let chunked = self.chunking && self.ext.chunking && self.ext.pipelining;
        self.data.clear();
        let eight = if chunked {
            proto::crlf_normalize(message, &mut self.data)
        } else {
            proto::dot_stuff(message, &mut self.data)
        };
        let size = self.data.len() as u64;
        if let Some(limit) = self.ext.size.filter(|&l| l > 0) {
            if size > limit {
                return Err(Error::Unsupported("a message this large (over the server's SIZE limit)"));
            }
        }
        let params = MailParams {
            size: self.ext.size.map(|_| size),
            eight_bit: eight && self.ext.eight_bit_mime,
            smtputf8: utf8,
        };

        let mut sent = Sent::default();
        if chunked {
            // One write: MAIL, every RCPT, BDAT and the message. The
            // server reads the chunk whatever it thinks of the envelope,
            // so a refusal leaves the session in step.
            self.out.clear();
            proto::mail_from(&mut self.out, env.from, params);
            for to in env.to {
                proto::rcpt_to(&mut self.out, to);
            }
            proto::bdat(&mut self.out, size, true);
            let limit = self.timeouts.data;
            let (io, out, data) = (&mut self.io, &self.out, &self.data);
            with_timeout(limit, "BDAT", async {
                io.write_all(out).await?;
                io.write_all(data).await?;
                io.flush().await?;
                Ok(())
            })
            .await?;
            let r = self.read_reply(self.timeouts.command).await?;
            let mail_err = (!r.is_positive()).then(|| rejected("MAIL FROM", &r));
            for to in env.to {
                let r = self.read_reply(self.timeouts.command).await?;
                recipient(&mut sent, to, &r);
            }
            let r = self.read_reply(limit).await?;
            let body_ok = r.is_positive();
            if let Some(e) = mail_err {
                return Err(e);
            }
            if sent.accepted == 0 {
                return Err(Error::NoRecipients(sent.rejected));
            }
            if !body_ok {
                return Err(rejected("message", &r));
            }
            return Ok(sent);
        }
        if self.ext.pipelining {
            // One write: MAIL, every RCPT, DATA. Then the replies, in order.
            self.out.clear();
            proto::mail_from(&mut self.out, env.from, params);
            for to in env.to {
                proto::rcpt_to(&mut self.out, to);
            }
            self.out.extend_from_slice(b"DATA\r\n");
            self.flush_out().await?;
            let r = self.read_reply(self.timeouts.command).await?;
            let mail_err = (!r.is_positive()).then(|| rejected("MAIL FROM", &r));
            for to in env.to {
                let r = self.read_reply(self.timeouts.command).await?;
                recipient(&mut sent, to, &r);
            }
            let r = self.read_reply(self.timeouts.command).await?;
            let data_ok = r.code == 354;
            let data_err = (!data_ok).then(|| rejected("DATA", &r));
            if let Some(e) = mail_err {
                if data_ok {
                    self.abort_data().await?;
                }
                return Err(e);
            }
            if sent.accepted == 0 {
                if data_ok {
                    self.abort_data().await?;
                }
                return Err(Error::NoRecipients(sent.rejected));
            }
            if let Some(e) = data_err {
                return Err(e);
            }
        } else {
            self.out.clear();
            proto::mail_from(&mut self.out, env.from, params);
            self.flush_out().await?;
            let r = self.read_reply(self.timeouts.command).await?;
            if !r.is_positive() {
                return Err(rejected("MAIL FROM", &r));
            }
            for to in env.to {
                self.out.clear();
                proto::rcpt_to(&mut self.out, to);
                self.flush_out().await?;
                let r = self.read_reply(self.timeouts.command).await?;
                recipient(&mut sent, to, &r);
            }
            if sent.accepted == 0 {
                return Err(Error::NoRecipients(sent.rejected));
            }
            self.command(b"DATA\r\n", "DATA", 354).await?;
        }

        let data_limit = self.timeouts.data;
        let (io, data) = (&mut self.io, &self.data);
        with_timeout(data_limit, "DATA", async {
            io.write_all(data).await?;
            io.flush().await?;
            Ok(())
        })
        .await?;
        let r = self.read_reply(data_limit).await?;
        if !r.is_positive() {
            return Err(rejected("message", &r));
        }
        Ok(sent)
    }

    /// A pipelined DATA was accepted but the message must not go: send
    /// an empty body (servers refuse it, having no valid recipients or no
    /// valid sender) and ignore the reply. The caller then sends RSET.
    async fn abort_data(&mut self) -> Result<(), Error> {
        self.out.clear();
        self.out.extend_from_slice(b".\r\n");
        self.flush_out().await?;
        let _ = self.read_reply(self.timeouts.command).await?;
        Ok(())
    }

    /// Ask whether the server would take a message from `from` (may be
    /// `""`) to `to`, without sending one: `MAIL`, `RCPT`, then `RSET`. A
    /// refusal is [`Error::Rejected`].
    ///
    /// Use it on your own servers. Others often accept every recipient at
    /// this point, and many treat the question as abuse.
    pub async fn check_recipient(&mut self, from: &str, to: &str) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Protocol("session is broken; open a new connection"));
        }
        let mut utf8 = !from.is_empty() && proto::check_address(from).map_err(Error::Address)?;
        utf8 |= proto::check_address(to).map_err(Error::Address)?;
        if utf8 && !self.ext.smtputf8 {
            return Err(Error::Unsupported("SMTPUTF8 (an address is not ASCII)"));
        }
        self.broken = true; // stays so if this future is dropped
        let r = async {
            self.out.clear();
            proto::mail_from(&mut self.out, from, MailParams { smtputf8: utf8, ..MailParams::default() });
            self.flush_out().await?;
            self.expect_ok("MAIL FROM").await?;
            self.out.clear();
            proto::rcpt_to(&mut self.out, to);
            self.flush_out().await?;
            self.expect_ok("RCPT TO").await
        }
        .await;
        self.broken = match &r {
            Ok(()) | Err(Error::Rejected { .. }) => self.command(b"RSET\r\n", "RSET", 250).await.is_err(),
            Err(_) => true,
        };
        r
    }

    async fn expect_ok(&mut self, step: &'static str) -> Result<(), Error> {
        let r = self.read_reply(self.timeouts.command).await?;
        if r.is_positive() { Ok(()) } else { Err(rejected(step, &r)) }
    }

    /// `NOOP`: check the connection is alive.
    pub async fn noop(&mut self) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Protocol("session is broken; open a new connection"));
        }
        self.broken = true; // stays so if this future is dropped
        let r = self.command(b"NOOP\r\n", "NOOP", 250).await;
        self.broken = r.is_err();
        r
    }

    /// `QUIT` and close. Errors are ignored, since the mail is already
    /// sent, and a server that does not answer is given 5 seconds at most.
    pub async fn quit(mut self) {
        let limit = self.timeouts.command.min(Duration::from_secs(5));
        let _ = timeout(limit, async {
            let _ = self.command(b"QUIT\r\n", "QUIT", 221).await;
            let _ = self.io.shutdown().await;
        })
        .await;
    }

    async fn command(&mut self, cmd: &[u8], step: &'static str, want: u16) -> Result<(), Error> {
        self.out.clear();
        self.out.extend_from_slice(cmd);
        self.flush_out().await?;
        self.expect(step, want).await
    }

    async fn expect(&mut self, step: &'static str, want: u16) -> Result<(), Error> {
        let limit = if step == "greeting" { self.timeouts.connect } else { self.timeouts.command };
        let r = self.read_reply(limit).await?;
        if r.code == want { Ok(()) } else { Err(rejected(step, &r)) }
    }

    async fn flush_out(&mut self) -> Result<(), Error> {
        let limit = self.timeouts.command;
        let (io, out) = (&mut self.io, &self.out);
        with_timeout(limit, "sending a command", async {
            io.write_all(out).await?;
            io.flush().await?;
            Ok(())
        })
        .await
    }

    async fn read_reply(&mut self, limit: Duration) -> Result<Reply<'_>, Error> {
        self.reader.clear();
        let (io, reader, line) = (&mut self.io, &mut self.reader, &mut self.line);
        with_timeout(limit, "reading a reply", async {
            loop {
                line.clear();
                let n = io.read_line(line, proto::MAX_REPLY_LINE).await?;
                if n == 0 {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "server closed the connection",
                    )));
                }
                if reader.line(line).map_err(Error::Reply)? == Line::Done {
                    return Ok(());
                }
            }
        })
        .await?;
        Ok(self.reader.reply())
    }
}

fn recipient(sent: &mut Sent, to: &str, r: &Reply<'_>) {
    if r.is_positive() {
        sent.accepted += 1;
    } else {
        sent.rejected.push(Rejection { recipient: to.to_owned(), code: r.code, text: r.text.to_owned() });
    }
}

fn rejected(step: &'static str, r: &Reply<'_>) -> Error {
    Error::Rejected { step, code: r.code, enhanced: r.enhanced, text: r.text.to_owned() }
}

/// Credentials that cannot be sent as given.
fn sasl_error(_: mailo_sasl::Error) -> Error {
    Error::Unsupported("control characters in credentials")
}
