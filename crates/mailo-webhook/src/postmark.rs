//! Postmark webhooks.
//!
//! Each request carries one event, told apart by `RecordType`. A bounce of
//! type `HardBounce` or `BadEmailAddress` is hard; every other bounce type
//! is soft. Postmark does not sign webhooks: protect the endpoint with the
//! Basic credentials in the registered URL and [`Verifier`].

use aws_lc_rs::constant_time::verify_slices_are_equal;

use crate::json::{Str, Value};
use crate::{Class, Error, Event, Kind, VerifyError, parse_iso8601};

/// Read a Postmark webhook body.
pub fn event(body: &[u8]) -> Result<Event<'_>, Error> {
    let v = Value::parse(body)?;
    if !v.is_object() {
        return Err(Error::Shape("Postmark posts a JSON object"));
    }
    Ok(from_object(v))
}

/// One Postmark event object.
pub fn from_object(v: Value<'_>) -> Event<'_> {
    let mut e = Event::new(Kind::Other, Str::EMPTY, v);
    let mut typ = Str::EMPTY;
    let mut email = Str::EMPTY;
    let mut details = Str::EMPTY;
    let mut suppress = None;
    let mut time = Str::EMPTY;
    for (k, val) in v.members() {
        let s = val.str_or_empty();
        match k.raw() {
            b"RecordType" => e.name = s,
            b"Type" => typ = s,
            b"MessageID" => e.message_id = s,
            b"Recipient" => e.recipient = s,
            b"Email" => email = s,
            b"Details" => details = s,
            b"Description" => e.reason = s,
            b"BouncedAt" | b"DeliveredAt" | b"ReceivedAt" | b"ChangedAt" => {
                if time.is_empty() {
                    time = s;
                }
            }
            b"UserAgent" => e.user_agent = s,
            b"OriginalLink" => e.url = s,
            b"SuppressSending" => suppress = val.bool(),
            b"Geo" => e.ip = val.get("IP").map(|v| v.str_or_empty()).unwrap_or_default(),
            _ => {}
        }
    }
    if e.recipient.is_empty() {
        e.recipient = email;
    }
    // Details is the server's reply for bounces and deliveries; prefer it.
    if !details.is_empty() {
        e.reason = details;
    }
    e.timestamp = time.plain().and_then(parse_iso8601).unwrap_or(0);
    let n = e.name;
    e.kind = if n.is("Delivery") {
        Kind::Delivered
    } else if n.is("Bounce") {
        e.status = typ;
        e.class = Some(if typ.is("HardBounce") || typ.is("BadEmailAddress") { Class::Hard } else { Class::Soft });
        Kind::Bounce
    } else if n.is("SpamComplaint") {
        e.feedback_type = Str::ABUSE;
        Kind::Complaint
    } else if n.is("Open") {
        Kind::Open
    } else if n.is("Click") {
        Kind::Click
    } else if n.is("SubscriptionChange") {
        match suppress {
            Some(true) => Kind::Unsubscribe,
            Some(false) => Kind::Resubscribe,
            None => Kind::Other,
        }
    } else {
        Kind::Other
    };
    e
}

/// Checks the Basic credentials Postmark sends, in constant time.
#[derive(Clone)]
pub struct Verifier {
    expected: Vec<u8>,
}

impl core::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Verifier { .. }")
    }
}

impl Verifier {
    /// With the user name and password in the registered webhook URL.
    pub fn new(user: &str, password: &str) -> Verifier {
        if user.is_empty() && password.is_empty() {
            return Verifier { expected: Vec::new() };
        }
        let mut plain = Vec::with_capacity(user.len() + 1 + password.len());
        plain.extend_from_slice(user.as_bytes());
        plain.push(b':');
        plain.extend_from_slice(password.as_bytes());
        let mut expected = Vec::new();
        mailo_codec::base64_encode(&plain, &mut expected);
        wipe(&mut plain);
        Verifier { expected }
    }

    /// Check the `Authorization` header value.
    pub fn verify(&self, authorization: &[u8]) -> Result<(), VerifyError> {
        if self.expected.is_empty() {
            return Err(VerifyError::NoKey);
        }
        let a = authorization.trim_ascii();
        if a.is_empty() {
            return Err(VerifyError::Missing);
        }
        let creds = match a.get(..6) {
            Some(scheme) if scheme.eq_ignore_ascii_case(b"basic ") => a.get(6..).unwrap_or_default().trim_ascii(),
            _ => return Err(VerifyError::Invalid),
        };
        verify_slices_are_equal(creds, &self.expected).map_err(|_| VerifyError::Invalid)
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        wipe(&mut self.expected);
    }
}

/// Overwrite a secret before its memory is freed.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        *x = 0;
    }
    core::hint::black_box(b);
}
