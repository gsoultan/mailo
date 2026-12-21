//! SendGrid Event Webhook.
//!
//! The body is a JSON array of events; [`events`] reads it. A `bounce`
//! event is a hard bounce unless SendGrid typed it `blocked` (a temporary
//! refusal), which is soft.

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ParsedPublicKey};
use core::time::Duration;

use crate::json::{Items, Str, Value};
use crate::{Class, DEFAULT_TOLERANCE, Error, Event, Kind, VerifyError, b64_into, fresh};

/// Header carrying the base64 ECDSA signature.
pub const SIGNATURE_HEADER: &str = "X-Twilio-Email-Event-Webhook-Signature";
/// Header carrying the signed timestamp.
pub const TIMESTAMP_HEADER: &str = "X-Twilio-Email-Event-Webhook-Timestamp";

/// Read a SendGrid webhook body.
pub fn events(body: &[u8]) -> Result<Events<'_>, Error> {
    let v = Value::parse(body)?;
    if !v.is_array() {
        return Err(Error::Shape("SendGrid posts a JSON array"));
    }
    Ok(Events { items: v.items() })
}

/// Iterator over the events of a SendGrid body.
#[derive(Debug, Clone)]
pub struct Events<'a> {
    items: Items<'a>,
}

impl<'a> Iterator for Events<'a> {
    type Item = Event<'a>;

    fn next(&mut self) -> Option<Event<'a>> {
        loop {
            let v = self.items.next()?;
            if let Some(e) = event(v) {
                return Some(e);
            }
        }
    }
}

/// One SendGrid event object; `None` when it is not an object.
pub fn event(v: Value<'_>) -> Option<Event<'_>> {
    if !v.is_object() {
        return None;
    }
    let mut e = Event::new(Kind::Other, Str::EMPTY, v);
    let mut typ = Str::EMPTY;
    let mut response = Str::EMPTY;
    for (k, val) in v.members() {
        let s = val.str_or_empty();
        match k.raw() {
            b"event" => e.name = s,
            b"email" => e.recipient = s,
            b"timestamp" => e.timestamp = val.i64().unwrap_or(0),
            b"sg_message_id" => e.message_id = s,
            b"reason" => e.reason = s,
            b"response" => response = s,
            b"status" => e.status = s,
            b"type" => typ = s,
            b"url" => e.url = s,
            b"useragent" => e.user_agent = s,
            b"ip" => e.ip = s,
            _ => {}
        }
    }
    if e.reason.is_empty() {
        e.reason = response;
    }
    let n = e.name;
    e.kind = if n.is("processed") {
        Kind::Processed
    } else if n.is("delivered") {
        Kind::Delivered
    } else if n.is("deferred") {
        e.class = Some(Class::Soft);
        Kind::Deferred
    } else if n.is("bounce") {
        e.class = Some(if typ.is("blocked") { Class::Soft } else { Class::Hard });
        Kind::Bounce
    } else if n.is("dropped") {
        Kind::Dropped
    } else if n.is("spamreport") {
        e.feedback_type = Str::ABUSE;
        Kind::Complaint
    } else if n.is("open") {
        Kind::Open
    } else if n.is("click") {
        Kind::Click
    } else if n.is("unsubscribe") || n.is("group_unsubscribe") {
        Kind::Unsubscribe
    } else if n.is("group_resubscribe") {
        Kind::Resubscribe
    } else {
        Kind::Other
    };
    Some(e)
}

/// Checks the Event Webhook's ECDSA signature.
#[derive(Clone)]
pub struct Verifier {
    key: ParsedPublicKey,
    tolerance: Duration,
}

impl core::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Verifier").field("tolerance", &self.tolerance).finish_non_exhaustive()
    }
}

impl Verifier {
    /// From the verification key the SendGrid dashboard shows: base64 of a
    /// DER `SubjectPublicKeyInfo` for a P-256 key.
    pub fn new(public_key_base64: &str) -> Result<Verifier, VerifyError> {
        let src = public_key_base64.trim().as_bytes();
        if src.is_empty() {
            return Err(VerifyError::NoKey);
        }
        let mut der = [0u8; 256];
        let n = b64_into(src, &mut der).ok_or(VerifyError::BadKey)?;
        let key = ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, der.get(..n).unwrap_or_default())
            .map_err(|_| VerifyError::BadKey)?;
        Ok(Verifier { key, tolerance: DEFAULT_TOLERANCE })
    }

    /// Change the replay window (default [`DEFAULT_TOLERANCE`]).
    pub fn set_tolerance(&mut self, window: Duration) {
        self.tolerance = if window.is_zero() { DEFAULT_TOLERANCE } else { window };
    }

    /// Check a request: the two header values and the raw body, with `now`
    /// in Unix seconds (see `mailo_time::now`).
    pub fn verify(&self, signature: &[u8], timestamp: &[u8], body: &[u8], now: i64) -> Result<(), VerifyError> {
        let signature = trim(signature);
        let timestamp = trim(timestamp);
        if signature.is_empty() || timestamp.is_empty() {
            return Err(VerifyError::Missing);
        }
        let ts = Value::parse(timestamp).ok().and_then(|v| v.i64()).ok_or(VerifyError::Invalid)?;
        if !timestamp.iter().all(u8::is_ascii_digit) {
            return Err(VerifyError::Invalid);
        }
        if !fresh(ts, now, self.tolerance) {
            return Err(VerifyError::Expired);
        }
        let mut sig = [0u8; 80];
        let n = b64_into(signature, &mut sig).ok_or(VerifyError::Invalid)?;
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(timestamp);
        ctx.update(body);
        let d = ctx.finish();
        self.key.verify_digest_sig(&d, sig.get(..n).unwrap_or_default()).map_err(|_| VerifyError::Invalid)
    }
}

fn trim(s: &[u8]) -> &[u8] {
    s.trim_ascii()
}
