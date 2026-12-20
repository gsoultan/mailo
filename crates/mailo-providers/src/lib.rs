//! Email API senders for mailo, on kinetio: SendGrid, Mailgun, Postmark
//! and Amazon SES, the port of gsmail's `sendgrid`, `mailgun`, `postmark`
//! and `ses` packages.
//!
//! * [`http`]: a small HTTP/1.1 client with one keep-alive connection per
//!   sender, over TCP or TLS. It allocates nothing per request once warm.
//! * [`sendgrid::Sender`], [`mailgun::Sender`], [`postmark::Sender`]: build
//!   each API's request body straight into a reused buffer (JSON or
//!   multipart form), send it, and retry what is worth retrying.
//! * [`ses::Sender`]: Amazon SES v2, signed with SigV4 by `mailo-aws`,
//!   with credentials from the AWS default chain.
//! * [`Error`]: classifies failures as gsmail's `HTTPError` does: 408,
//!   429 and 5xx (and network failures) are transient, everything else is
//!   permanent, and `Retry-After` is honoured.
//!
//! Messages are [`mailo_mime::Email`] values plus a Bcc list, so the same
//! message renders for SMTP or goes to an API unchanged.
#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::time::Duration;

mod json;
pub mod mailgun;
pub mod postmark;
pub mod sendgrid;
pub mod ses;

pub use mailo_http as http;
pub use mailo_mime::{Attachment, Email};

/// Longest error body kept in [`Error::Http`], as in gsmail.
const MAX_ERROR_BODY: usize = 4096;

/// Why a send failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The API answered with an unexpected status.
    Http {
        /// Which API (`sendgrid`, `mailgun ping`, ...).
        provider: &'static str,
        /// Status code.
        status: u16,
        /// The response body, cut to 4 KiB.
        body: String,
        /// The server's `Retry-After`.
        retry_after: Option<Duration>,
    },
    /// Network failure.
    Io(io::Error),
    /// A request took longer than its time limit.
    Timeout,
    /// TLS setup or handshake failed.
    Tls(String),
    /// The server's response is not valid HTTP/1.1.
    Protocol(&'static str),
    /// The message or a setting cannot be sent (no recipients, a header
    /// with a line break, a bad base URL). Retrying will not help.
    Invalid(&'static str),
}

impl Error {
    /// Whether sending again may succeed: network failures, time-outs,
    /// broken responses, and HTTP 408, 429 and 5xx.
    pub fn is_retryable(&self) -> bool {
        match self {
            Error::Http { status, .. } => matches!(status, 408 | 429) || *status >= 500,
            Error::Io(_) | Error::Timeout | Error::Protocol(_) => true,
            Error::Tls(_) | Error::Invalid(_) => false,
        }
    }

    /// The delay the server asked for, if any.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Error::Http { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    fn http(provider: &'static str, r: &http::Reply<'_>) -> Error {
        let cut = r.body.get(..MAX_ERROR_BODY).unwrap_or(r.body);
        let mut body = String::from_utf8_lossy(cut).trim().to_owned();
        if r.truncated || r.body.len() > MAX_ERROR_BODY {
            body.push_str("...");
        }
        Error::Http { provider, status: r.status, body, retry_after: r.retry_after }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Http { provider, status, body, .. } if body.is_empty() => {
                write!(f, "{provider}: unexpected status {status}")
            }
            Error::Http { provider, status, body, .. } => write!(f, "{provider}: unexpected status {status}: {body}"),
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

impl From<http::Error> for Error {
    fn from(e: http::Error) -> Self {
        match e {
            http::Error::Io(e) => Error::Io(e),
            http::Error::Timeout => Error::Timeout,
            http::Error::Tls(e) => Error::Tls(e),
            http::Error::Protocol(w) => Error::Protocol(w),
            http::Error::Invalid(w) => Error::Invalid(w),
            _ => Error::Protocol("unknown HTTP failure"),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// How often and how fast a failed send is repeated. The defaults match
/// gsmail's: 3 retries, 500 ms doubling up to 5 s.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetryConfig {
    /// Retries after the first attempt (0 for none).
    pub max_retries: u32,
    /// Wait before the first retry.
    pub initial_interval: Duration,
    /// Longest wait between retries.
    pub max_interval: Duration,
    /// Growth of the wait after each retry (at least 1).
    pub multiplier: f64,
    /// Longest `Retry-After` obeyed; a longer one fails the send at once,
    /// so a server cannot stall the caller.
    pub max_retry_after: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_retries: 3,
            initial_interval: Duration::from_millis(500),
            max_interval: Duration::from_secs(5),
            multiplier: 2.0,
            max_retry_after: Duration::from_secs(60),
        }
    }
}

impl RetryConfig {
    fn next(&self, wait: Duration) -> Duration {
        let m = if self.multiplier.is_finite() && self.multiplier >= 1.0 { self.multiplier } else { 2.0 };
        wait.mul_f64(m.min(1e6)).min(self.max_interval)
    }
}

/// What every sender shares: the connection, the request body being
/// built, scratch space and the retry policy.
struct Core {
    http: http::HttpClient,
    retry: RetryConfig,
    body: Vec<u8>,
    scratch: Vec<u8>,
    scratch2: Vec<u8>,
    scratch3: Vec<u8>,
}

impl fmt::Debug for Core {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Core").field("http", &self.http).field("retry", &self.retry).finish_non_exhaustive()
    }
}

impl Core {
    fn new(base_url: &str, opts: http::Options) -> Result<Core, Error> {
        let ep = http::Endpoint::parse(base_url)?;
        Ok(Core {
            http: http::HttpClient::new(ep, opts),
            retry: RetryConfig::default(),
            body: Vec::with_capacity(4096),
            scratch: Vec::with_capacity(256),
            scratch2: Vec::with_capacity(256),
            scratch3: Vec::with_capacity(256),
        })
    }

    /// Send the request (body from `self.body` unless `get`), retrying as
    /// the policy says, until `ok(status)`.
    async fn call(
        &mut self,
        provider: &'static str,
        method: &str,
        path: &[&[u8]],
        headers: &[&[u8]],
        ok: fn(u16) -> bool,
    ) -> Result<(), Error> {
        let r = self.attempts(provider, method, path, headers, ok).await;
        self.shrink();
        r
    }

    async fn attempts(
        &mut self,
        provider: &'static str,
        method: &str,
        path: &[&[u8]],
        headers: &[&[u8]],
        ok: fn(u16) -> bool,
    ) -> Result<(), Error> {
        let mut wait = self.retry.initial_interval;
        let mut attempt = 0u32;
        loop {
            let body: &[u8] = if method == "GET" { &[] } else { &self.body };
            let req = http::Request { method, path, headers, body };
            let err = match self.http.request(&req).await {
                Ok(r) if ok(r.status) => return Ok(()),
                Ok(r) => Error::http(provider, &r),
                Err(e) => e.into(),
            };
            if !err.is_retryable() || attempt >= self.retry.max_retries {
                return Err(err);
            }
            let d = match err.retry_after() {
                Some(d) if d > self.retry.max_retry_after => return Err(err),
                Some(d) => d,
                None => wait,
            };
            kinetio::time::sleep(d).await;
            wait = self.retry.next(wait);
            attempt += 1;
        }
    }

    /// Shrink a body buffer that a large attachment grew.
    fn shrink(&mut self) {
        if self.body.capacity() > 4 * 1024 * 1024 {
            self.body = Vec::with_capacity(4096);
        }
    }
}

/// Header names a sender never passes on: the ones the API builds itself,
/// and trace fields that only a relay may add. As in gsmail, they are
/// dropped rather than refused.
const SKIPPED_HEADERS: [&str; 19] = [
    "from",
    "to",
    "cc",
    "bcc",
    "reply-to",
    "subject",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "received",
    "return-path",
    "dkim-signature",
    "domainkey-signature",
    "authentication-results",
    "arc-seal",
    "arc-message-signature",
    "arc-authentication-results",
    "delivered-to",
    "x-received",
];

/// The custom headers of `e` that go to the API, each checked: names as
/// RFC 5322 allows, values without line breaks. Calls `f(name, value)`,
/// with non-ASCII values RFC 2047 encoded into `scratch`.
fn custom_headers(
    e: &Email<'_>,
    scratch: &mut Vec<u8>,
    mut f: impl FnMut(&str, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    for &(name, value) in e.headers {
        if SKIPPED_HEADERS.iter().any(|s| name.eq_ignore_ascii_case(s)) {
            continue;
        }
        if name.is_empty() || name.len() > 76 || !name.bytes().all(|c| (33..=126).contains(&c) && c != b':') {
            return Err(Error::Invalid("invalid custom header name"));
        }
        if value.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            return Err(Error::Invalid("line break or control character in a custom header"));
        }
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        scratch.clear();
        if mailo_codec::words::is_plain(value) {
            scratch.extend_from_slice(value.as_bytes());
        } else {
            mailo_codec::words::encode_q(value, b" ", scratch);
        }
        f(name, scratch)?;
    }
    Ok(())
}

/// Check the text fields that end up in API requests: no line breaks in
/// the subject, a valid From.
fn check(e: &Email<'_>) -> Result<(), Error> {
    if e.subject.bytes().any(|c| c == b'\r' || c == b'\n') {
        return Err(Error::Invalid("line break in the subject"));
    }
    mailo_addr::parse(e.from).map_err(|_| Error::Invalid("invalid From address"))?;
    if !e.reply_to.is_empty() {
        mailo_addr::parse(e.reply_to).map_err(|_| Error::Invalid("invalid Reply-To address"))?;
    }
    for a in e.attachments {
        if a.filename.is_empty() {
            return Err(Error::Invalid("attachment without a file name"));
        }
    }
    Ok(())
}

/// Valid recipients of `list` (invalid entries are skipped, as in
/// gsmail's renderer).
fn valid<'a>(list: &'a [&'a str]) -> impl Iterator<Item = mailo_addr::Address<'a>> + 'a {
    list.iter().filter_map(|s| mailo_addr::parse(s).ok())
}

fn has_recipients(e: &Email<'_>, bcc: &[&str]) -> Result<(), Error> {
    if valid(e.to).next().is_none() && valid(e.cc).next().is_none() && valid(bcc).next().is_none() {
        return Err(Error::Invalid("no valid recipient"));
    }
    Ok(())
}
