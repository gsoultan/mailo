//! Amazon SES event notifications, as SNS delivers them.
//!
//! Hand [`events`] the SNS envelope's `Message`, unescaped (see
//! [`sns::Envelope::message_into`](crate::sns::Envelope::message_into)).
//! Both forms are read: identity notifications (`notificationType`) and
//! configuration-set event publishing (`eventType`).
//!
//! An event that lists recipients (bounce, complaint, delivery, delivery
//! delay, send, reject) yields one [`Event`] per recipient. Open, click,
//! subscription and rendering failure yield one, for the first
//! destination. A `Permanent` bounce is hard; `Transient` and
//! `Undetermined` are soft.

use crate::json::{Items, Str, Value};
use crate::{Class, Error, Event, Kind, parse_iso8601};

/// Read an SES notification.
pub fn events(message: &[u8]) -> Result<Events<'_>, Error> {
    let v = Value::parse(message)?;
    if !v.is_object() {
        return Err(Error::Shape("SES notification is not an object"));
    }
    let mut name = Str::EMPTY;
    let mut mail = None;
    for (k, val) in v.members() {
        match k.raw() {
            b"notificationType" | b"eventType" if name.is_empty() => name = val.str_or_empty(),
            b"mail" => mail = Some(val),
            _ => {}
        }
    }
    if name.is_empty() {
        return Err(Error::Shape("no notificationType or eventType"));
    }
    let mut base = Event::new(Kind::Other, name, v);
    let mut destination = None;
    if let Some(mail) = mail {
        for (k, val) in mail.members() {
            match k.raw() {
                b"messageId" => base.message_id = val.str_or_empty(),
                b"timestamp" => base.timestamp = ts(val),
                b"destination" => destination = Some(val),
                _ => {}
            }
        }
    }
    // (kind, key of the detail object, key of its recipient list)
    let (kind, key, list): (Kind, &str, Option<&str>) = if name.is("Bounce") {
        (Kind::Bounce, "bounce", Some("bouncedRecipients"))
    } else if name.is("Complaint") {
        (Kind::Complaint, "complaint", Some("complainedRecipients"))
    } else if name.is("Delivery") {
        (Kind::Delivered, "delivery", Some("recipients"))
    } else if name.is("DeliveryDelay") {
        (Kind::Deferred, "deliveryDelay", Some("delayedRecipients"))
    } else if name.is("Send") {
        (Kind::Processed, "send", None)
    } else if name.is("Reject") {
        (Kind::Dropped, "reject", None)
    } else if name.is("Rendering Failure") {
        (Kind::Dropped, "failure", None)
    } else if name.is("Open") {
        (Kind::Open, "open", None)
    } else if name.is("Click") {
        (Kind::Click, "click", None)
    } else if name.is("Subscription") {
        (Kind::Unsubscribe, "subscription", None)
    } else {
        (Kind::Other, "", None)
    };
    base.kind = kind;
    let detail = if key.is_empty() { None } else { v.get(key) };
    let mut recipients = None;
    if let Some(d) = detail {
        for (k, val) in d.members() {
            let s = val.str_or_empty();
            match k.raw() {
                b"timestamp" => {
                    let t = ts(val);
                    if t != 0 {
                        base.timestamp = t;
                    }
                }
                b"bounceType" => {
                    base.class = Some(if s.is("Permanent") { Class::Hard } else { Class::Soft });
                }
                b"complaintFeedbackType" => base.feedback_type = s,
                b"userAgent" => base.user_agent = s,
                b"ipAddress" => base.ip = s,
                b"link" => base.url = s,
                b"smtpResponse" | b"reason" | b"errorMessage" | b"delayType" => base.reason = s,
                _ => {}
            }
            if let Some(l) = list {
                if k.is(l) {
                    recipients = Some(val);
                }
            }
        }
    }
    if kind == Kind::Deferred {
        base.class = Some(Class::Soft);
    }
    if kind == Kind::Complaint && base.feedback_type.is_empty() {
        base.feedback_type = Str::ABUSE;
    }
    let (items, single) = match (list, recipients) {
        (Some(_), Some(r)) => (r.items(), false),
        (Some(_), None) => (empty(), false),
        (None, _) => {
            let many = matches!(kind, Kind::Processed | Kind::Dropped) && !name.is("Rendering Failure");
            (destination.map(|d| d.items()).unwrap_or_else(|| empty()), !many)
        }
    };
    Ok(Events { base, items, single, yielded: false })
}

fn empty() -> Items<'static> {
    Value::EMPTY_ARRAY.items()
}

fn ts(v: Value<'_>) -> i64 {
    v.str().and_then(|s| s.plain()).and_then(parse_iso8601).unwrap_or(0)
}

/// Iterator over the per-recipient events of an SES notification.
#[derive(Debug, Clone)]
pub struct Events<'a> {
    base: Event<'a>,
    items: Items<'a>,
    single: bool,
    yielded: bool,
}

impl<'a> Iterator for Events<'a> {
    type Item = Event<'a>;

    fn next(&mut self) -> Option<Event<'a>> {
        if self.single && self.yielded {
            return None;
        }
        let Some(item) = self.items.next() else {
            if self.yielded {
                return None;
            }
            // No recipient listed: still report the event once.
            self.yielded = true;
            return Some(self.base);
        };
        self.yielded = true;
        let mut e = self.base;
        if let Some(s) = item.str() {
            e.recipient = s;
        } else {
            for (k, val) in item.members() {
                let s = val.str_or_empty();
                match k.raw() {
                    b"emailAddress" => e.recipient = s,
                    b"status" => e.status = s,
                    b"diagnosticCode" => e.reason = s,
                    _ => {}
                }
            }
        }
        Some(e)
    }
}
