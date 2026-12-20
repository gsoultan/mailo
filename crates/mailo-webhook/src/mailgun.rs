//! Mailgun webhooks.
//!
//! Each request carries one event: `{"signature": {...}, "event-data":
//! {...}}`. A `failed` event with `severity: permanent` is a hard
//! [`Kind::Bounce`]; a temporary one is a soft [`Kind::Deferred`], since
//! Mailgun retries it. Without a severity, an SMTP code of 500 or more
//! counts as permanent (gsmail's rule).

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use core::time::Duration;

use crate::json::{Str, Value};
use crate::{Class, DEFAULT_TOLERANCE, Error, Event, Kind, VerifyError, fresh, hex_into};

/// Read a Mailgun webhook body.
pub fn event(body: &[u8]) -> Result<Event<'_>, Error> {
    let v = Value::parse(body)?;
    let data = v.get("event-data").filter(Value::is_object).ok_or(Error::Shape("no event-data object"))?;
    Ok(from_data(data))
}

/// One Mailgun `event-data` object (also what the Events API returns).
pub fn from_data(data: Value<'_>) -> Event<'_> {
    let mut e = Event::new(Kind::Other, Str::EMPTY, data);
    let mut severity = Str::EMPTY;
    let mut reason = Str::EMPTY;
    for (k, val) in data.members() {
        let s = val.str_or_empty();
        match k.raw() {
            b"event" => e.name = s,
            b"recipient" => e.recipient = s,
            b"timestamp" => e.timestamp = val.i64().unwrap_or(0),
            b"severity" => severity = s,
            b"reason" => reason = s,
            b"url" => e.url = s,
            b"ip" => e.ip = s,
            b"message" => {
                e.message_id = val.path(&["headers", "message-id"]).map(|v| v.str_or_empty()).unwrap_or_default();
            }
            b"delivery-status" => {
                for (dk, dv) in val.members() {
                    match dk.raw() {
                        b"code" => e.code = dv.i64().and_then(|c| u16::try_from(c).ok()).unwrap_or(0),
                        b"enhanced-code" => e.status = dv.str_or_empty(),
                        b"message" if e.reason.is_empty() => e.reason = dv.str_or_empty(),
                        b"description" => {
                            let d = dv.str_or_empty();
                            if !d.is_empty() {
                                e.reason = d;
                            }
                        }
                        _ => {}
                    }
                }
            }
            b"client-info" => e.user_agent = val.get("user-agent").map(|v| v.str_or_empty()).unwrap_or_default(),
            _ => {}
        }
    }
    if e.reason.is_empty() {
        e.reason = reason;
    }
    let n = e.name;
    e.kind = if n.is("accepted") {
        Kind::Processed
    } else if n.is("delivered") {
        Kind::Delivered
    } else if n.is("failed") {
        let permanent = if severity.is_empty() { e.code >= 500 } else { severity.is("permanent") };
        if permanent {
            e.class = Some(Class::Hard);
            Kind::Bounce
        } else {
            e.class = Some(Class::Soft);
            Kind::Deferred
        }
    } else if n.is("rejected") {
        Kind::Dropped
    } else if n.is("complained") {
        e.feedback_type = Str::ABUSE;
        Kind::Complaint
    } else if n.is("opened") {
        Kind::Open
    } else if n.is("clicked") {
        Kind::Click
    } else if n.is("unsubscribed") {
        Kind::Unsubscribe
    } else {
        Kind::Other
    };
    e
}

/// Checks Mailgun's HMAC signature.
///
/// A token that verifies can be replayed inside the tolerance window: keep
/// the tokens seen in that window and refuse repeats for full protection.
#[derive(Debug, Clone)]
pub struct Verifier {
    key: Option<hmac::Key>,
    tolerance: Duration,
}

impl Verifier {
    /// With the HTTP webhook signing key from the Mailgun dashboard (not the
    /// API key).
    pub fn new(signing_key: &str) -> Verifier {
        let key = (!signing_key.is_empty()).then(|| hmac::Key::new(hmac::HMAC_SHA256, signing_key.as_bytes()));
        Verifier { key, tolerance: DEFAULT_TOLERANCE }
    }

    /// Change the replay window (default [`DEFAULT_TOLERANCE`]).
    pub fn set_tolerance(&mut self, window: Duration) {
        self.tolerance = if window.is_zero() { DEFAULT_TOLERANCE } else { window };
    }

    /// Check a raw webhook body; `now` in Unix seconds.
    pub fn verify_body(&self, body: &[u8], now: i64) -> Result<(), VerifyError> {
        if self.key.is_none() {
            return Err(VerifyError::NoKey);
        }
        let v = Value::parse(body).map_err(|_| VerifyError::Missing)?;
        let sig = v.get("signature").ok_or(VerifyError::Missing)?;
        let field = |k: &str| sig.get(k).and_then(|v| v.str()).and_then(|s| s.plain()).unwrap_or_default();
        self.verify(field("timestamp"), field("token"), field("signature"), now)
    }

    /// Check the three signature fields (also sent as form fields by the
    /// legacy webhooks).
    pub fn verify(&self, timestamp: &[u8], token: &[u8], signature: &[u8], now: i64) -> Result<(), VerifyError> {
        let key = self.key.as_ref().ok_or(VerifyError::NoKey)?;
        if timestamp.is_empty() || token.is_empty() || signature.is_empty() {
            return Err(VerifyError::Missing);
        }
        if !timestamp.iter().all(u8::is_ascii_digit) {
            return Err(VerifyError::Invalid);
        }
        let ts = Value::parse(timestamp).ok().and_then(|v| v.i64()).ok_or(VerifyError::Invalid)?;
        if !fresh(ts, now, self.tolerance) {
            return Err(VerifyError::Expired);
        }
        let mut got = [0u8; 32];
        hex_into(signature, &mut got).ok_or(VerifyError::Invalid)?;
        // One-shot HMAC over a stack copy: `hmac::Context` boxes its state.
        let mut buf = [0u8; 512];
        let n = timestamp.len() + token.len();
        let ok = match buf.get_mut(..n) {
            Some(msg) => {
                let (a, b) = msg.split_at_mut(timestamp.len());
                a.copy_from_slice(timestamp);
                b.copy_from_slice(token);
                hmac::verify(key, msg, &got).is_ok()
            }
            None => {
                let mut ctx = hmac::Context::with_key(key);
                ctx.update(timestamp);
                ctx.update(token);
                verify_slices_are_equal(ctx.sign().as_ref(), &got).is_ok()
            }
        };
        if ok { Ok(()) } else { Err(VerifyError::Invalid) }
    }
}
