//! Provider webhooks: read the events SES (through SNS), SendGrid, Mailgun
//! and Postmark post back, and check that a request really came from them.
//!
//! Parsing borrows from the request body and allocates nothing: every
//! [`Event`] field is a slice of it, and strings stay JSON-escaped until
//! read with [`Str::is`], [`Str::chunks`] or [`Str::unescape_into`].
//!
//! | provider | events | verifier |
//! | :--- | :--- | :--- |
//! | SES | [`ses::events`] over the SNS [`sns::Envelope`] message | [`sns::Verifier`]: signature v1 (SHA-1) and v2 (SHA-256), cert URL checked, cert fetched over TLS and cached |
//! | SendGrid | [`sendgrid::events`] | [`sendgrid::Verifier`]: ECDSA P-256 over timestamp + body |
//! | Mailgun | [`mailgun::event`] | [`mailgun::Verifier`]: HMAC-SHA256 over timestamp + token, replay window |
//! | Postmark | [`postmark::event`] | [`postmark::Verifier`]: Basic auth, constant time |
//!
//! Verify before parsing, and pass the body exactly as received.
//!
//! Bounce classification matches gsmail: hard when the provider says the
//! failure is permanent, soft otherwise. See each module for its rule.

#![forbid(unsafe_code)]

pub mod json;
pub mod mailgun;
pub mod postmark;
pub mod sendgrid;
pub mod ses;
pub mod sns;

use core::fmt;
use core::time::Duration;

pub use json::{JsonError, Str, Value};
pub use mailo_bounce::Class;

/// How far a signed timestamp may be from the clock before a request is
/// refused as a possible replay.
pub const DEFAULT_TOLERANCE: Duration = Duration::from_secs(300);

/// What happened to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Accepted by the provider for sending.
    Processed,
    /// Accepted by the receiving server.
    Delivered,
    /// Temporarily refused; the provider will retry.
    Deferred,
    /// Delivery failed; see [`Event::class`].
    Bounce,
    /// The provider would not send it (suppressed, invalid, rejected).
    Dropped,
    /// The recipient reported it as spam.
    Complaint,
    /// Opened.
    Open,
    /// A link was clicked; see [`Event::url`].
    Click,
    /// The recipient unsubscribed.
    Unsubscribe,
    /// The recipient subscribed again.
    Resubscribe,
    /// An event this crate does not map; see [`Event::name`].
    Other,
}

/// One event for one recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    /// What happened.
    pub kind: Kind,
    /// The provider's own name for the event (`bounce`, `failed`,
    /// `HardBounce`, `Bounce`...).
    pub name: Str<'a>,
    /// Hard or soft, for bounces and deferrals.
    pub class: Option<Class>,
    /// The recipient's address.
    pub recipient: Str<'a>,
    /// The provider's message id.
    pub message_id: Str<'a>,
    /// When it happened, in Unix seconds; 0 when the event does not say.
    pub timestamp: i64,
    /// Why: diagnostic code, reason or details.
    pub reason: Str<'a>,
    /// Enhanced status code (`5.1.1`), when given.
    pub status: Str<'a>,
    /// SMTP reply code, when given as a number.
    pub code: u16,
    /// Complaint feedback type (`abuse`...).
    pub feedback_type: Str<'a>,
    /// Clicked link.
    pub url: Str<'a>,
    /// Opener's or clicker's user agent.
    pub user_agent: Str<'a>,
    /// Opener's or clicker's IP address.
    pub ip: Str<'a>,
    /// The provider's event object, for fields not listed here (custom
    /// arguments, tags, metadata).
    pub raw: Value<'a>,
}

impl<'a> Event<'a> {
    fn new(kind: Kind, name: Str<'a>, raw: Value<'a>) -> Event<'a> {
        Event {
            kind,
            name,
            class: None,
            recipient: Str::EMPTY,
            message_id: Str::EMPTY,
            timestamp: 0,
            reason: Str::EMPTY,
            status: Str::EMPTY,
            code: 0,
            feedback_type: Str::EMPTY,
            url: Str::EMPTY,
            user_agent: Str::EMPTY,
            ip: Str::EMPTY,
            raw,
        }
    }

    /// Whether this is a hard bounce: stop sending to the recipient.
    pub fn is_hard_bounce(&self) -> bool {
        self.kind == Kind::Bounce && self.class == Some(Class::Hard)
    }
}

/// A webhook body could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not JSON.
    Json(JsonError),
    /// JSON, but not the shape this provider sends.
    Shape(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Json(e) => e.fmt(f),
            Error::Shape(what) => write!(f, "unexpected webhook payload: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<JsonError> for Error {
    fn from(e: JsonError) -> Error {
        Error::Json(e)
    }
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// No key or credentials are configured.
    NoKey,
    /// The configured key could not be read.
    BadKey,
    /// The request carries no signature (or no timestamp).
    Missing,
    /// The timestamp is outside the tolerance window.
    Expired,
    /// The signature does not match.
    Invalid,
    /// The SNS message type is not one SNS sends.
    Type,
    /// The SNS topic is not in the allowed list.
    Topic,
    /// The SNS signing certificate URL is not an AWS SNS endpoint.
    CertUrl,
    /// The SNS signing certificate could not be fetched or read.
    Cert(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::NoKey => f.write_str("no webhook key configured"),
            VerifyError::BadKey => f.write_str("webhook key is malformed"),
            VerifyError::Missing => f.write_str("webhook signature missing"),
            VerifyError::Expired => f.write_str("webhook timestamp outside the tolerance window"),
            VerifyError::Invalid => f.write_str("webhook signature invalid"),
            VerifyError::Type => f.write_str("unsupported SNS message type"),
            VerifyError::Topic => f.write_str("SNS topic not allowed"),
            VerifyError::CertUrl => f.write_str("signing certificate URL is not an AWS SNS endpoint"),
            VerifyError::Cert(why) => write!(f, "signing certificate: {why}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Whether `ts` (Unix seconds) is within `window` of `now`.
fn fresh(ts: i64, now: i64, window: Duration) -> bool {
    let w = i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
    now.checked_sub(ts).is_some_and(|d| d.checked_abs().is_some_and(|d| d <= w))
}

/// Parse an ISO 8601 / RFC 3339 timestamp (`2026-12-14T10:00:00.123Z`,
/// `...+07:00`, or with no zone, read as UTC) to Unix seconds. Fractions
/// are dropped.
pub fn parse_iso8601(s: &[u8]) -> Option<i64> {
    let num = |a: usize, n: usize| -> Option<i64> {
        let mut v = 0i64;
        for c in s.get(a..a + n)? {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + i64::from(c - b'0');
        }
        Some(v)
    };
    let year = num(0, 4)?;
    let month = num(5, 2)?;
    let day = num(8, 2)?;
    if s.get(4) != Some(&b'-') || s.get(7) != Some(&b'-') || !matches!(s.get(10), Some(b'T' | b't' | b' ')) {
        return None;
    }
    let (h, m, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if s.get(13) != Some(&b':') || s.get(16) != Some(&b':') {
        return None;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    if s.get(i) == Some(&b'.') {
        i += 1;
        while s.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let offset = match s.get(i) {
        None | Some(b'Z' | b'z') => 0,
        Some(sign @ (b'+' | b'-')) => {
            let oh = num(i + 1, 2)?;
            let om = if s.get(i + 3) == Some(&b':') { num(i + 4, 2)? } else { num(i + 3, 2)? };
            let o = oh * 3600 + om * 60;
            if *sign == b'-' { -o } else { o }
        }
        _ => return None,
    };
    let days = mailo_time::days_from_civil(year, month as u8, day as u8);
    Some(days * 86_400 + h * 3600 + m * 60 + sec - offset)
}

/// Decode standard base64 into `out`, returning the length. `None` when
/// it is malformed or does not fit.
fn b64_into(src: &[u8], out: &mut [u8]) -> Option<usize> {
    let val = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let src = src.strip_suffix(b"==").or_else(|| src.strip_suffix(b"=")).unwrap_or(src);
    let mut n = 0usize;
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in src {
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(n)? = (acc >> bits) as u8;
            n += 1;
            acc &= (1 << bits) - 1;
        }
    }
    Some(n)
}

/// Decode lowercase or uppercase hex into `out`, which it must fill.
fn hex_into(src: &[u8], out: &mut [u8]) -> Option<()> {
    if src.len() != out.len() * 2 {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(src.chunks_exact(2)) {
        let hi = (*pair.first()? as char).to_digit(16)?;
        let lo = (*pair.get(1)? as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601() {
        assert_eq!(parse_iso8601(b"1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601(b"2016-01-27T14:59:38.237Z"), Some(1_453_906_778));
        assert_eq!(parse_iso8601(b"2014-08-01T13:28:10.2735393-04:00"), Some(1_406_914_090));
        assert_eq!(parse_iso8601(b"2019-11-05T16:33:54.9070259Z"), Some(1_572_971_634));
        assert_eq!(parse_iso8601(b"2019-11-05T16:33:54"), Some(1_572_971_634));
        assert_eq!(parse_iso8601(b"2019-11-05T16:33:54+0700"), Some(1_572_971_634 - 7 * 3600));
        for bad in [&b""[..], b"2019-13-05T16:33:54Z", b"2019-11-05", b"2019-11-05T16:33:54X", b"20x9-11-05T16:33:54Z"]
        {
            assert_eq!(parse_iso8601(bad), None);
        }
    }

    #[test]
    fn decoders() {
        let mut out = [0u8; 8];
        assert_eq!(b64_into(b"aGVsbG8=", &mut out), Some(5));
        assert_eq!(out.get(..5), Some(&b"hello"[..]));
        assert_eq!(b64_into(b"aGVsbG8gd29ybGQ=", &mut out), None);
        assert_eq!(b64_into(b"a*", &mut out), None);
        let mut h = [0u8; 2];
        assert_eq!(hex_into(b"0aFf", &mut h), Some(()));
        assert_eq!(h, [0x0a, 0xff]);
        assert_eq!(hex_into(b"0aF", &mut h), None);
        assert!(fresh(100, 400, DEFAULT_TOLERANCE));
        assert!(!fresh(100, 401, DEFAULT_TOLERANCE));
        assert!(fresh(400, 100, DEFAULT_TOLERANCE));
        assert!(!fresh(i64::MIN, i64::MAX, DEFAULT_TOLERANCE));
    }
}
