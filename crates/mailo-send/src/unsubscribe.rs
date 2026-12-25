//! One-click unsubscribe (RFC 8058), which Gmail and Yahoo require of bulk
//! senders: a `List-Unsubscribe` header with an https URL *and* a
//! `List-Unsubscribe-Post` header. Either one alone does not count.

use std::fmt;

use mailo_url::Url;

use crate::{Error, Outgoing, Receipt, Sender};

/// The fixed value of `List-Unsubscribe-Post`.
pub const LIST_UNSUBSCRIBE_POST: &str = "List-Unsubscribe=One-Click";

const UNSUBSCRIBE: &str = "List-Unsubscribe";
const POST: &str = "List-Unsubscribe-Post";

/// Why unsubscribe headers could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetError {
    /// No target, or an empty one.
    Missing,
    /// A target is not a URL, or has a character that would break the
    /// header (a space, comma, angle bracket or control character).
    Malformed,
    /// A target is neither `https:` nor `mailto:`. Plain `http:` is
    /// refused because the URL identifies the recipient.
    Scheme,
    /// One-click needs an https target; the mailbox provider POSTs to it.
    NoHttps,
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TargetError::Missing => "at least one unsubscribe target is required",
            TargetError::Malformed => "malformed unsubscribe target",
            TargetError::Scheme => "unsubscribe targets must be https or mailto",
            TargetError::NoHttps => "one-click unsubscribe needs an https target",
        })
    }
}

impl std::error::Error for TargetError {}

/// The header value, and whether any target is https.
fn build(targets: &[&str]) -> Result<(String, bool), TargetError> {
    if targets.is_empty() {
        return Err(TargetError::Missing);
    }
    let mut value = String::new();
    let mut https = false;
    for raw in targets {
        let t = raw.trim();
        let t = t.strip_prefix('<').unwrap_or(t);
        let t = t.strip_suffix('>').unwrap_or(t);
        if t.is_empty() {
            return Err(TargetError::Missing);
        }
        // Percent-encode anything else (RFC 2369 §2).
        if !t.bytes().all(|c| c.is_ascii_graphic() && !b"<>,\"".contains(&c)) {
            return Err(TargetError::Malformed);
        }
        let u = Url::parse(t).map_err(|_| TargetError::Malformed)?;
        if u.scheme().eq_ignore_ascii_case("https") {
            if u.host().is_empty() {
                return Err(TargetError::Malformed);
            }
            https = true;
        } else if !u.scheme().eq_ignore_ascii_case("mailto") {
            return Err(TargetError::Scheme);
        }
        if !value.is_empty() {
            value.push_str(", ");
        }
        value.push('<');
        value.push_str(t);
        value.push('>');
    }
    Ok((value, https))
}

/// A `List-Unsubscribe` value for targets that are https URLs or `mailto:`
/// addresses, with or without angle brackets. Bulk mail wants [`OneClick`]
/// instead.
pub fn list_unsubscribe(targets: &[&str]) -> Result<String, TargetError> {
    build(targets).map(|(v, _)| v)
}

/// The RFC 8058 header pair.
///
/// The https endpoint must unsubscribe on a POST without asking for
/// confirmation, and must not unsubscribe on a GET, or link scanners will
/// opt your recipients out. Sign the message with DKIM: RFC 8058 requires
/// both headers to be covered by the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneClick {
    value: String,
}

impl OneClick {
    /// Headers for `targets`, at least one of them https. A `mailto:`
    /// target may follow as a fallback.
    pub fn new(targets: &[&str]) -> Result<OneClick, TargetError> {
        match build(targets)? {
            (value, true) => Ok(OneClick { value }),
            _ => Err(TargetError::NoHttps),
        }
    }

    /// The two fields, for [`Email::headers`](crate::Email::headers).
    pub fn headers(&self) -> [(&str, &str); 2] {
        [(UNSUBSCRIBE, &self.value), (POST, LIST_UNSUBSCRIBE_POST)]
    }
}

/// Whether `headers` has the complete pair: an https `List-Unsubscribe`
/// target and the fixed `List-Unsubscribe-Post` value.
pub fn has_one_click(headers: &[(&str, &str)]) -> bool {
    let get = |name: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.trim());
    let https = get(UNSUBSCRIBE).split('<').any(|t| t.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")));
    https && get(POST).eq_ignore_ascii_case(LIST_UNSUBSCRIBE_POST)
}

/// Refuses messages without the one-click headers, with
/// [`Error::OneClickRequired`]. Wrap the sender bulk mail goes through:
/// mailbox providers judge a whole sending domain, so one campaign that
/// forgets the headers hurts everything else. Do not wrap the one that
/// sends receipts and password resets.
#[derive(Debug, Clone)]
pub struct RequireOneClick<S> {
    inner: S,
}

impl<S> RequireOneClick<S> {
    /// Guard `inner`.
    pub fn new(inner: S) -> RequireOneClick<S> {
        RequireOneClick { inner }
    }

    /// The wrapped sender.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Sender> Sender for RequireOneClick<S> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        if !has_one_click(m.email.headers) {
            return Err(Error::OneClickRequired);
        }
        self.inner.send(m).await
    }

    async fn ping(&mut self) -> Result<(), Error> {
        self.inner.ping().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair() {
        let h = OneClick::new(&["https://example.com/u?t=a", "<mailto:u@example.com>"]).unwrap();
        assert_eq!(
            h.headers(),
            [
                ("List-Unsubscribe", "<https://example.com/u?t=a>, <mailto:u@example.com>"),
                ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
            ]
        );
        assert!(has_one_click(&h.headers()));
        assert!(has_one_click(&[
            ("list-unsubscribe-post", " list-unsubscribe=one-click "),
            ("LIST-UNSUBSCRIBE", "<mailto:a@b.c>, <HTTPS://b.c/>"),
        ]));
        assert!(!has_one_click(&h.headers()[..1]));
        assert!(!has_one_click(&h.headers()[1..]));
        assert!(!has_one_click(&[
            ("List-Unsubscribe", "<mailto:a@b.c>"),
            ("List-Unsubscribe-Post", LIST_UNSUBSCRIBE_POST)
        ]));
        assert!(!has_one_click(&[]));
    }

    #[test]
    fn refusals() {
        for (targets, want) in [
            (&[][..], TargetError::Missing),
            (&[" "], TargetError::Missing),
            (&["<>"], TargetError::Missing),
            (&["mailto:u@example.com"], TargetError::NoHttps),
            (&["http://example.com/u"], TargetError::Scheme),
            (&["javascript:alert(1)"], TargetError::Scheme),
            (&["example.com/u"], TargetError::Scheme),
            (&["https:"], TargetError::Malformed),
            (&["https://example.com/u\r\nBcc: x@evil.test"], TargetError::Malformed),
            (&["https://example.com/a>, <http://evil.test"], TargetError::Malformed),
            (&["https://example.com/\u{e9}"], TargetError::Malformed),
        ] {
            assert_eq!(OneClick::new(targets), Err(want), "{targets:?}");
        }
        assert_eq!(list_unsubscribe(&["mailto:u@example.com"]).unwrap(), "<mailto:u@example.com>");
    }
}
