//! A small HTTP/1.1 client for mail provider APIs (SendGrid, Mailgun,
//! Postmark, SES) and AWS credential endpoints: one keep-alive connection
//! to one host, over TCP or TLS, with every buffer reused.
//!
//! It is not a general HTTP client. It sends a request whose body is
//! already built, reads the status, the few headers a sender needs
//! (`Content-Length`, `Transfer-Encoding`, `Connection`, `Retry-After`)
//! and a bounded part of the body. A warm client allocates nothing per
//! request.
#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use kinetio::io::{AsyncRead, AsyncWrite, BufStream, PollStream, RingStream};
use kinetio::net::TcpStream;
use kinetio::time::timeout;
use kinetio_http_tls::{ClientConfig, Connection};
use mailo_smtp::tls::TlsStream;

/// Why a request failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Network failure.
    Io(io::Error),
    /// The request took longer than [`Options::timeout`].
    Timeout,
    /// TLS setup or handshake failed.
    Tls(String),
    /// The server's response is not valid HTTP/1.1.
    Protocol(&'static str),
    /// The request cannot be sent: a bad URL, path or header.
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "connection failed: {e}"),
            Error::Timeout => f.write_str("request timed out"),
            Error::Tls(e) => write!(f, "TLS failed: {e}"),
            Error::Protocol(what) => write!(f, "invalid HTTP response: {what}"),
            Error::Invalid(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// Longest status or header line accepted.
const MAX_LINE: usize = 8 * 1024;
/// Most header lines accepted in a response.
const MAX_HEADERS: usize = 128;

/// Where requests go: scheme, host, port and a path prefix, from a base
/// URL such as `https://api.sendgrid.com` or `https://api.mailgun.net/v3`.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
    tls: bool,
    prefix: String,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}{}", if self.tls { "https" } else { "http" }, self.host, self.port, self.prefix)
    }
}

impl Endpoint {
    /// Parse an absolute `http` or `https` URL with no query or fragment.
    pub fn parse(url: &str) -> Result<Endpoint, Error> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(Error::Invalid("base URL must start with http:// or https://"));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                (h, p.parse::<u16>().map_err(|_| Error::Invalid("bad port in base URL"))?)
            }
            _ => (authority, if tls { 443 } else { 80 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() || !host.bytes().all(|c| c.is_ascii_alphanumeric() || b"-.:_".contains(&c)) {
            return Err(Error::Invalid("bad host in base URL"));
        }
        let prefix = path.trim_end_matches('/');
        if !valid_path(prefix.as_bytes()) {
            return Err(Error::Invalid("bad path in base URL"));
        }
        Ok(Endpoint { host: host.to_owned(), port, tls, prefix: prefix.to_owned() })
    }

    /// Host name.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The `Host` header value: the host (bracketed if IPv6) and the port
    /// when it is not the scheme's default.
    pub fn authority(&self) -> String {
        let mut v = Vec::new();
        self.push_authority(&mut v);
        String::from_utf8(v).unwrap_or_default()
    }

    fn push_authority(&self, h: &mut Vec<u8>) {
        let v6 = self.host.contains(':');
        if v6 {
            h.push(b'[');
        }
        h.extend_from_slice(self.host.as_bytes());
        if v6 {
            h.push(b']');
        }
        let default = if self.tls { 443 } else { 80 };
        if self.port != default {
            h.push(b':');
            push_u64(h, u64::from(self.port));
        }
    }

    /// Whether requests use TLS.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// The path prefix, without a trailing `/`.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}

/// Whether `p` may go into a request line as it is: visible ASCII, no
/// space, `?` or `#`.
pub fn valid_path(p: &[u8]) -> bool {
    p.iter().all(|&c| (0x21..0x7f).contains(&c) && c != b'?' && c != b'#')
}

/// Settings for an [`HttpClient`].
#[derive(Debug, Clone)]
pub struct Options {
    /// One whole attempt: connect (if needed), send, read the response.
    pub timeout: Duration,
    /// A kept-alive connection idle longer than this is closed rather
    /// than reused, so it is never caught by the server's own idle close.
    pub idle: Duration,
    /// Bytes of a response body kept (an error body is cut to this).
    pub max_body: usize,
    /// Bytes of a longer body read and dropped to keep the connection;
    /// past this the connection is closed instead.
    pub max_drain: usize,
    /// Trusted roots and TLS settings. Defaults to the system roots.
    pub tls: Option<ClientConfig>,
    /// Connect only to addresses on the public internet. Set it when
    /// someone else chooses the host, who could otherwise make you ask a
    /// server on your own network, or a cloud's credential service.
    pub public_only: bool,
    /// Use io_uring send/receive queues when the runtime has them.
    pub prefer_ring: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            timeout: Duration::from_secs(30),
            idle: Duration::from_secs(30),
            max_body: 64 * 1024,
            max_drain: 1024 * 1024,
            tls: None,
            public_only: false,
            prefer_ring: true,
        }
    }
}

/// A request. The header lines are raw, each ending in CRLF; build them
/// with [`push_header`].
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// `GET`, `POST`, ...
    pub method: &'a str,
    /// Path pieces appended, in order, after the endpoint's prefix.
    pub path: &'a [&'a [u8]],
    /// The query after the `?`, already encoded; empty for none.
    pub query: &'a [u8],
    /// Extra header lines.
    pub headers: &'a [&'a [u8]],
    /// The body (sent with `Content-Length`; empty for none).
    pub body: &'a [u8],
}

/// A response: status, `Retry-After`, and the body as far as it was kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply<'a> {
    /// Status code.
    pub status: u16,
    /// The server's `Retry-After`, if it sent a usable one.
    pub retry_after: Option<Duration>,
    /// The body, up to [`Options::max_body`] bytes.
    pub body: &'a [u8],
    /// The body was longer than what is in `body`.
    pub truncated: bool,
}

/// Append a header line `name: value` CRLF, refusing line breaks and
/// other control characters that could split it.
pub fn push_header(out: &mut Vec<u8>, name: &str, value: &[u8]) -> Result<(), Error> {
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)) {
        return Err(Error::Invalid("bad header name"));
    }
    if value.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f) {
        return Err(Error::Invalid("control character in a header value"));
    }
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
    Ok(())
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
}

impl AsyncRead for Transport {
    fn poll_read(&mut self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        match self {
            Transport::Plain(s) => s.poll_read(cx, dst),
            Transport::Tls(s) => s.poll_read(cx, dst),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(&mut self, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Transport::Plain(s) => s.poll_write(cx, src),
            Transport::Tls(s) => s.poll_write(cx, src),
        }
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Transport::Plain(s) => s.poll_flush(cx),
            Transport::Tls(s) => s.poll_flush(cx),
        }
    }
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Transport::Plain(s) => s.poll_shutdown(cx),
            Transport::Tls(s) => s.poll_shutdown(cx),
        }
    }
}

type Conn = BufStream<Transport>;

/// How the response body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    Close,
}

/// What the head of a response said.
#[derive(Debug, Clone, Copy)]
struct Head {
    status: u16,
    framing: Framing,
    keep_alive: bool,
    retry_after: Option<Duration>,
}

/// Why an attempt failed: `Stale` when a reused connection gave nothing
/// back at all (closed while idle), which is safe to try once more on a
/// new connection.
enum Failure {
    Stale,
    Error(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::Error(e)
    }
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Error(Error::Io(e))
    }
}

/// One keep-alive connection to one endpoint. Belongs to the core that
/// made it; make one per core (or per sender) and keep it.
pub struct HttpClient {
    ep: Endpoint,
    opts: Options,
    tls: Option<ClientConfig>,
    conn: Option<Conn>,
    last_used: Instant,
    head: Vec<u8>,
    location: Vec<u8>,
    line: Vec<u8>,
    body: Vec<u8>,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("endpoint", &self.ep)
            .field("connected", &self.conn.is_some())
            .finish_non_exhaustive()
    }
}

fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the connection")
}

impl HttpClient {
    /// A client for `ep`. Nothing is connected until the first request.
    pub fn new(ep: Endpoint, opts: Options) -> HttpClient {
        HttpClient {
            ep,
            opts,
            tls: None,
            conn: None,
            last_used: Instant::now(),
            head: Vec::with_capacity(512),
            location: Vec::new(),
            line: Vec::with_capacity(256),
            body: Vec::with_capacity(1024),
        }
    }

    /// The endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    /// The `Location` of the last response, if it had one. Redirects are
    /// never followed for you.
    pub fn location(&self) -> &[u8] {
        &self.location
    }

    /// Whether a kept-alive connection is open.
    pub fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    /// Send `req` and read the response, within [`Options::timeout`]. A
    /// kept-alive connection the server closed while idle is replaced
    /// once, without counting as a failure. If the future is dropped
    /// part way, the connection is closed, never reused half-read.
    pub async fn request(&mut self, req: &Request<'_>) -> Result<Reply<'_>, Error> {
        self.build_head(req)?;
        let d = self.opts.timeout;
        let r = timeout(d, self.attempts(req)).await;
        let (status, retry_after, truncated) = match r {
            Ok(r) => r?,
            Err(_) => return Err(Error::Timeout),
        };
        Ok(Reply { status, retry_after, body: &self.body, truncated })
    }

    async fn attempts(&mut self, req: &Request<'_>) -> Result<(u16, Option<Duration>, bool), Error> {
        if self.last_used.elapsed() >= self.opts.idle {
            self.conn = None;
        }
        // Taken out for the exchange: if this future is dropped, the
        // connection goes with it.
        let mut conn = self.conn.take();
        for _ in 0..2 {
            let reused = conn.is_some();
            let mut c = match conn.take() {
                Some(c) => c,
                None => self.connect().await?,
            };
            match self.exchange(&mut c, req, reused).await {
                Ok((head, keep)) => {
                    if keep {
                        self.conn = Some(c);
                        self.last_used = Instant::now();
                    }
                    if self.body.capacity() > self.opts.max_body.max(1024) * 2 {
                        self.body = Vec::with_capacity(1024);
                    }
                    return Ok(head);
                }
                Err(Failure::Stale) => continue,
                Err(Failure::Error(e)) => return Err(e),
            }
        }
        Err(Error::Io(eof()))
    }

    fn build_head(&mut self, req: &Request<'_>) -> Result<(), Error> {
        let h = &mut self.head;
        h.clear();
        h.extend_from_slice(req.method.as_bytes());
        h.push(b' ');
        let start = h.len();
        h.extend_from_slice(self.ep.prefix.as_bytes());
        for p in req.path {
            h.extend_from_slice(p);
        }
        if h.len() == start {
            h.push(b'/');
        }
        if !h.get(start..).is_some_and(valid_path) || req.method.bytes().any(|c| !c.is_ascii_uppercase()) {
            return Err(Error::Invalid("bad request path or method"));
        }
        if !req.query.is_empty() {
            if !req.query.iter().all(|c| c.is_ascii_graphic() && *c != b'#') {
                return Err(Error::Invalid("bad request query"));
            }
            h.push(b'?');
            h.extend_from_slice(req.query);
        }
        h.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        self.ep.push_authority(h);
        h.extend_from_slice(b"\r\nUser-Agent: mailo\r\n");
        if !req.body.is_empty() || req.method == "POST" || req.method == "PUT" {
            h.extend_from_slice(b"Content-Length: ");
            push_u64(h, req.body.len() as u64);
            h.extend_from_slice(b"\r\n");
        }
        for l in req.headers {
            h.extend_from_slice(l);
        }
        h.extend_from_slice(b"\r\n");
        Ok(())
    }

    async fn connect(&mut self) -> Result<Conn, Error> {
        let tcp = if self.opts.public_only {
            public(&self.ep).await?
        } else {
            TcpStream::connect_host(&self.ep.host, self.ep.port).await?
        };
        let _ = tcp.set_nodelay(true);
        let raw = if self.opts.prefer_ring {
            match RingStream::try_new(tcp) {
                Ok(r) => Raw::Ring(r),
                Err((_, tcp)) => Raw::Poll(PollStream::new(tcp)),
            }
        } else {
            Raw::Poll(PollStream::new(tcp))
        };
        let t = if self.ep.tls {
            if self.tls.is_none() {
                let base = match &self.opts.tls {
                    Some(c) => c.clone(),
                    None => ClientConfig::system().map_err(|e| Error::Tls(e.to_string()))?,
                };
                self.tls = Some(base.alpn(&[b"http/1.1"]).map_err(|e| Error::Tls(e.to_string()))?);
            }
            let cfg = self.tls.as_ref().ok_or(Error::Tls("no TLS configuration".into()))?;
            let conn = Connection::client(cfg, &self.ep.host).map_err(|e| Error::Tls(e.to_string()))?;
            let s = TlsStream::handshake(raw, conn).await.map_err(|e| Error::Tls(e.to_string()))?;
            Transport::Tls(Box::new(s))
        } else {
            Transport::Plain(raw)
        };
        Ok(BufStream::with_capacity(16 * 1024, t))
    }

    /// One request and its response on `c`. Returns the head's facts and
    /// whether the connection may be kept.
    async fn exchange(
        &mut self,
        c: &mut Conn,
        req: &Request<'_>,
        reused: bool,
    ) -> Result<((u16, Option<Duration>, bool), bool), Failure> {
        let sent = async {
            c.write_all(&self.head).await?;
            c.write_all(req.body).await?;
            c.flush().await
        }
        .await;
        if let Err(e) = sent {
            return Err(if reused { Failure::Stale } else { Failure::Error(Error::Io(e)) });
        }
        let head = match self.read_head(c).await {
            Ok(h) => h,
            Err(Failure::Stale) if reused => return Err(Failure::Stale),
            Err(Failure::Stale) => return Err(Failure::Error(Error::Io(eof()))),
            Err(e) => return Err(e),
        };
        let framing = if req.method == "HEAD" { Framing::None } else { head.framing };
        let (truncated, complete) = self.read_body(c, framing).await?;
        let keep = head.keep_alive && complete && framing != Framing::Close;
        Ok(((head.status, head.retry_after, truncated), keep))
    }

    async fn read_line(&mut self, c: &mut Conn) -> Result<usize, Failure> {
        self.line.clear();
        Ok(c.read_line(&mut self.line, MAX_LINE).await?)
    }

    async fn read_head(&mut self, c: &mut Conn) -> Result<Head, Failure> {
        loop {
            let n = match self.read_line(c).await {
                Ok(n) => n,
                Err(Failure::Error(Error::Io(e)))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
                    ) && self.line.is_empty() =>
                {
                    return Err(Failure::Stale);
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(Failure::Stale);
            }
            let (status, http11) = status_line(&self.line).ok_or(Error::Protocol("bad HTTP status line"))?;
            let mut head = Head { status, framing: Framing::Close, keep_alive: http11, retry_after: None };
            self.location.clear();
            let mut length = None;
            let mut chunked = false;
            let mut lines = 0usize;
            loop {
                if self.read_line(c).await? == 0 {
                    return Err(Failure::Error(Error::Io(eof())));
                }
                let l = trim_eol(&self.line);
                if l.is_empty() {
                    break;
                }
                lines += 1;
                if lines > MAX_HEADERS {
                    return Err(Error::Protocol("too many response headers").into());
                }
                let Some(colon) = l.iter().position(|&b| b == b':') else {
                    return Err(Error::Protocol("bad response header").into());
                };
                let name = l.get(..colon).unwrap_or_default();
                let value = trim(l.get(colon + 1..).unwrap_or_default());
                if name.eq_ignore_ascii_case(b"content-length") {
                    let n = parse_u64(value).ok_or(Error::Protocol("bad Content-Length"))?;
                    if length.is_some_and(|m| m != n) {
                        return Err(Error::Protocol("conflicting Content-Length").into());
                    }
                    length = Some(n);
                } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                    chunked = value.split(|&b| b == b',').any(|t| trim(t).eq_ignore_ascii_case(b"chunked"));
                } else if name.eq_ignore_ascii_case(b"connection") {
                    for t in value.split(|&b| b == b',') {
                        let t = trim(t);
                        if t.eq_ignore_ascii_case(b"close") {
                            head.keep_alive = false;
                        } else if t.eq_ignore_ascii_case(b"keep-alive") {
                            head.keep_alive = true;
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"location") {
                    self.location.clear();
                    self.location.extend_from_slice(value);
                } else if name.eq_ignore_ascii_case(b"retry-after") {
                    head.retry_after = retry_after(value);
                }
            }
            // 1xx interim responses come before the real one.
            if (100..200).contains(&status) && status != 101 {
                continue;
            }
            head.framing = if status == 204 || status == 304 {
                Framing::None
            } else if chunked {
                Framing::Chunked
            } else if let Some(n) = length {
                Framing::Length(n)
            } else {
                Framing::Close
            };
            return Ok(head);
        }
    }

    /// Read the body into `self.body` (as much as `max_body` allows).
    /// Returns (truncated, complete): complete is false when it was
    /// abandoned past `max_drain`.
    async fn read_body(&mut self, c: &mut Conn, framing: Framing) -> Result<(bool, bool), Failure> {
        self.body.clear();
        let mut seen = 0u64;
        match framing {
            Framing::None => Ok((false, true)),
            Framing::Length(n) => self.take(c, n, &mut seen, false).await,
            Framing::Close => self.take(c, u64::MAX, &mut seen, true).await,
            Framing::Chunked => {
                loop {
                    if self.read_line(c).await? == 0 {
                        return Err(Failure::Error(Error::Io(eof())));
                    }
                    let l = trim_eol(&self.line);
                    let hex = l.split(|&b| b == b';').next().map(trim).unwrap_or_default();
                    let size = parse_hex(hex).ok_or(Error::Protocol("bad chunk size"))?;
                    if size == 0 {
                        break;
                    }
                    let (_, complete) = self.take(c, size, &mut seen, false).await?;
                    if !complete {
                        return Ok((true, false));
                    }
                    if self.read_line(c).await? == 0 || !trim_eol(&self.line).is_empty() {
                        return Err(Error::Protocol("bad chunk end").into());
                    }
                }
                // Trailers, up to the empty line.
                let mut lines = 0usize;
                loop {
                    if self.read_line(c).await? == 0 {
                        return Err(Failure::Error(Error::Io(eof())));
                    }
                    if trim_eol(&self.line).is_empty() {
                        break;
                    }
                    lines += 1;
                    if lines > MAX_HEADERS {
                        return Err(Error::Protocol("too many trailers").into());
                    }
                }
                Ok((seen > self.opts.max_body as u64, true))
            }
        }
    }

    /// Read `n` body bytes (or to the end of the stream with `to_eof`),
    /// keeping up to `max_body` of the running total `seen`.
    async fn take(&mut self, c: &mut Conn, n: u64, seen: &mut u64, to_eof: bool) -> Result<(bool, bool), Failure> {
        let (max_body, max_drain) = (self.opts.max_body as u64, self.opts.max_drain as u64);
        let mut left = n;
        while left > 0 {
            if *seen >= max_drain {
                return Ok((true, false));
            }
            let got = std::future::poll_fn(|cx| c.poll_fill_buf(cx).map(|r| r.map(|b| b.len()))).await?;
            if got == 0 {
                if to_eof {
                    break;
                }
                return Err(Failure::Error(Error::Io(eof())));
            }
            let use_n = (got as u64).min(left);
            let keep = max_body.saturating_sub(*seen).min(use_n);
            if keep > 0 {
                let k = usize::try_from(keep).unwrap_or(0);
                self.body.extend_from_slice(c.buffer().get(..k).unwrap_or_default());
            }
            c.consume(usize::try_from(use_n).unwrap_or(0));
            *seen += use_n;
            left -= use_n;
        }
        Ok((*seen > max_body, true))
    }
}

/// Connect to one of the host's public addresses. The address is checked
/// after the lookup and then used, so a name cannot change in between.
async fn public(ep: &Endpoint) -> Result<TcpStream, Error> {
    let mut last = Error::Invalid("the host has no public address");
    for a in kinetio::net::lookup_host(&ep.host, ep.port).await? {
        if mailo_addr::is_public_ip(a.ip()) {
            match TcpStream::connect(a).await {
                Ok(s) => return Ok(s),
                Err(e) => last = Error::Io(e),
            }
        }
    }
    Err(last)
}

fn trim_eol(l: &[u8]) -> &[u8] {
    let l = l.strip_suffix(b"\n").unwrap_or(l);
    l.strip_suffix(b"\r").unwrap_or(l)
}

fn trim(v: &[u8]) -> &[u8] {
    let s = v.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(v.len());
    let e = v.iter().rposition(|&c| c != b' ' && c != b'\t').map_or(s, |i| i + 1);
    v.get(s..e).unwrap_or_default()
}

/// `HTTP/1.x SSS reason` → (status, is 1.1).
fn status_line(l: &[u8]) -> Option<(u16, bool)> {
    let l = trim_eol(l);
    let rest = l.strip_prefix(b"HTTP/1.")?;
    let (&minor, rest) = rest.split_first()?;
    let rest = rest.strip_prefix(b" ")?;
    let code = rest.get(..3)?;
    if rest.get(3).is_some_and(|&c| c != b' ') {
        return None;
    }
    let status = u16::try_from(parse_u64(code)?).ok()?;
    if !(100..600).contains(&status) {
        return None;
    }
    Some((status, minor == b'1'))
}

/// A decimal number of up to 19 digits.
pub fn parse_u64(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 19 {
        return None;
    }
    v.iter().try_fold(0u64, |a, &c| c.is_ascii_digit().then(|| a * 10 + u64::from(c - b'0')))
}

fn parse_hex(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 15 {
        return None;
    }
    v.iter().try_fold(0u64, |a, &c| Some(a * 16 + u64::from((c as char).to_digit(16)?)))
}

/// Append `v` in decimal.
pub fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    let mut n = v;
    loop {
        i -= 1;
        if let Some(d) = buf.get_mut(i) {
            *d = b'0' + (n % 10) as u8;
        }
        n /= 10;
        if n == 0 || i == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(i..).unwrap_or_default());
}

/// `Retry-After`: delay seconds or an HTTP date.
pub fn retry_after(v: &[u8]) -> Option<Duration> {
    if let Some(s) = parse_u64(v) {
        return (s > 0).then(|| Duration::from_secs(s));
    }
    let at = mailo_time::parse_http_date(v).ok()?;
    let d = at.checked_sub(mailo_time::now())?;
    (d > 0).then(|| Duration::from_secs(d.unsigned_abs()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn endpoints() {
        let e = Endpoint::parse("https://api.mailgun.net/v3/").unwrap();
        assert_eq!((e.host(), e.port, e.is_tls(), e.prefix()), ("api.mailgun.net", 443, true, "/v3"));
        let e = Endpoint::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!((e.host(), e.port, e.prefix()), ("127.0.0.1", 8080, ""));
        let e = Endpoint::parse("http://[::1]:9/x").unwrap();
        assert_eq!((e.host(), e.port), ("::1", 9));
        assert!(Endpoint::parse("ftp://x").is_err());
        assert!(Endpoint::parse("https://a b").is_err());
        assert!(Endpoint::parse("https://a/x?y").is_err());
        assert!(Endpoint::parse("https://a:99999").is_err());
    }

    #[test]
    fn heads() {
        assert_eq!(status_line(b"HTTP/1.1 202 Accepted\r\n"), Some((202, true)));
        assert_eq!(status_line(b"HTTP/1.0 500\r\n"), Some((500, false)));
        assert_eq!(status_line(b"HTTP/1.1 20 x"), None);
        assert_eq!(status_line(b"HTTP/2 200"), None);
        assert_eq!(parse_hex(b"1aF"), Some(0x1af));
        assert_eq!(parse_hex(b"x"), None);
        assert_eq!(retry_after(b"7"), Some(Duration::from_secs(7)));
        assert_eq!(retry_after(b"0"), None);
        assert_eq!(retry_after(b"Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(retry_after(b"soon"), None);
        let mut v = Vec::new();
        push_u64(&mut v, 0);
        push_u64(&mut v, 18_446_744_073_709_551_615);
        assert_eq!(v, b"018446744073709551615");
        let mut h = Vec::new();
        assert!(push_header(&mut h, "X-A", b"1\r\nX-B: 2").is_err());
        assert!(push_header(&mut h, "X A", b"1").is_err());
        push_header(&mut h, "X-A", b"v\t1").unwrap();
        assert_eq!(h, b"X-A: v\t1\r\n");
    }
}
