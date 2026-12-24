//! Bounce and complaint reports read straight from raw messages.
//!
//! [`parse_dsn`] reads a delivery status notification (RFC 3464,
//! `multipart/report; report-type=delivery-status`, and the RFC 6533
//! `message/global-delivery-status` form) and [`parse_arf`] an abuse
//! report (RFC 5965, `message/feedback-report`). [`parse`] tells the two
//! apart. Every field is a slice of the input, or of the caller's scratch
//! buffer when the report part was transfer-encoded, so a warm parser
//! allocates nothing.
//!
//! Classification follows gsmail: a recipient whose status starts with `5`
//! is a [`Class::Hard`] bounce, anything else a [`Class::Soft`] one.
//!
//! Malformed input returns an [`Error`] or an empty field; it never panics.

#![forbid(unsafe_code)]

use mailo_codec::{base64_decode, find_byte, qp_decode};
use mailo_mime::{MAX_DEPTH, Message};

/// Why a message could not be read as a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input is not an RFC 5322 message.
    NotAMessage,
    /// No `message/delivery-status` part (for [`parse_dsn`]) or
    /// `message/feedback-report` part (for [`parse_arf`]) was found.
    NotAReport,
    /// The report part's transfer encoding is broken.
    Decode,
    /// The delivery status has no per-recipient block.
    NoRecipient,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::NotAMessage => "not a message",
            Error::NotAReport => "no delivery-status or feedback-report part",
            Error::Decode => "report part has a broken transfer encoding",
            Error::NoRecipient => "delivery status has no recipient block",
        })
    }
}

impl std::error::Error for Error {}

/// Hard or soft bounce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Permanent failure: stop sending to this address.
    Hard,
    /// Temporary failure: the address may work later.
    Soft,
}

/// Classify an RFC 3463 status code: `5.x.x` is hard, anything else soft.
pub fn classify(status: &[u8]) -> Class {
    if trim(status).first() == Some(&b'5') { Class::Hard } else { Class::Soft }
}

/// The original message's identifying headers, from the report's
/// `message/rfc822` or `text/rfc822-headers` part. Fields are empty when
/// absent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Original<'a> {
    /// `Message-ID`, as written (angle brackets kept).
    pub message_id: &'a [u8],
    /// `To`, as written.
    pub to: &'a [u8],
    /// `From`, as written.
    pub from: &'a [u8],
    /// `Subject`, as written (encoded words are not decoded).
    pub subject: &'a [u8],
}

/// A delivery status notification.
#[derive(Debug, Clone, Copy)]
pub struct Dsn<'a> {
    /// `Reporting-MTA`, with its type (`dns; mx.example.net`).
    pub reporting_mta: &'a [u8],
    /// `Arrival-Date`.
    pub arrival_date: &'a [u8],
    /// `Original-Envelope-Id`.
    pub envelope_id: &'a [u8],
    /// The original message, if the report carried it.
    pub original: Original<'a>,
    blocks: &'a [u8],
}

impl<'a> Dsn<'a> {
    /// The per-recipient blocks, in order.
    pub fn recipients(&self) -> Recipients<'a> {
        Recipients { rest: self.blocks }
    }

    /// The first recipient block. A [`Dsn`] returned by [`parse_dsn`]
    /// always has one.
    pub fn first(&self) -> Option<Recipient<'a>> {
        self.recipients().next()
    }
}

/// One per-recipient block of a delivery status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recipient<'a> {
    /// The address from `Final-Recipient`, without its `rfc822;` type.
    pub address: &'a [u8],
    /// The address from `Original-Recipient`, without its type.
    pub original_address: &'a [u8],
    /// `Action`: `failed`, `delayed`, `delivered`, `relayed` or `expanded`.
    pub action: &'a [u8],
    /// `Status`, such as `5.1.1`.
    pub status: &'a [u8],
    /// `Diagnostic-Code`, as written: type included (`smtp; 550 ...`),
    /// folds kept. See [`unfold`].
    pub diagnostic: &'a [u8],
    /// `Remote-MTA`.
    pub remote_mta: &'a [u8],
    /// `Last-Attempt-Date`.
    pub last_attempt: &'a [u8],
    /// `Will-Retry-Until`.
    pub retry_until: &'a [u8],
}

impl Recipient<'_> {
    /// Hard or soft, from [`status`](Self::status).
    pub fn class(&self) -> Class {
        classify(self.status)
    }

    /// Whether the report says delivery failed (`Action: failed`), as
    /// opposed to delayed or a success notice.
    pub fn failed(&self) -> bool {
        trim(self.action).eq_ignore_ascii_case(b"failed")
    }
}

/// Iterator over a delivery status's per-recipient blocks.
#[derive(Debug, Clone)]
pub struct Recipients<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Recipients<'a> {
    type Item = Recipient<'a>;

    fn next(&mut self) -> Option<Recipient<'a>> {
        loop {
            let (block, rest) = next_block(self.rest)?;
            self.rest = rest;
            let mut r = Recipient::default();
            let mut any = false;
            for (name, value) in fields(block) {
                any = true;
                let slot = match () {
                    _ if eq(name, "final-recipient") => {
                        r.address = typed_value(value);
                        continue;
                    }
                    _ if eq(name, "original-recipient") => {
                        r.original_address = typed_value(value);
                        continue;
                    }
                    _ if eq(name, "action") => &mut r.action,
                    _ if eq(name, "status") => &mut r.status,
                    _ if eq(name, "diagnostic-code") => &mut r.diagnostic,
                    _ if eq(name, "remote-mta") => &mut r.remote_mta,
                    _ if eq(name, "last-attempt-date") => &mut r.last_attempt,
                    _ if eq(name, "will-retry-until") => &mut r.retry_until,
                    _ => continue,
                };
                if slot.is_empty() {
                    *slot = value;
                }
            }
            if any {
                return Some(r);
            }
        }
    }
}

/// An abuse report (RFC 5965).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Arf<'a> {
    /// `Feedback-Type`: `abuse`, `fraud`, `virus`, `not-spam`, `other`...
    pub feedback_type: &'a [u8],
    /// `User-Agent` of the reporting system.
    pub user_agent: &'a [u8],
    /// `Version`.
    pub version: &'a [u8],
    /// `Original-Mail-From`.
    pub original_mail_from: &'a [u8],
    /// The first `Original-Rcpt-To`.
    pub original_rcpt_to: &'a [u8],
    /// `Arrival-Date` (or `Received-Date`).
    pub arrival_date: &'a [u8],
    /// `Source-IP`.
    pub source_ip: &'a [u8],
    /// `Reported-Domain`.
    pub reported_domain: &'a [u8],
    /// The original message, if the report carried it.
    pub original: Original<'a>,
}

impl<'a> Arf<'a> {
    /// Who complained: `Original-Rcpt-To` when the report has it, else the
    /// original message's `To` (what gsmail reports).
    pub fn recipient(&self) -> &'a [u8] {
        if self.original_rcpt_to.is_empty() { self.original.to } else { self.original_rcpt_to }
    }
}

/// A report of either kind.
#[derive(Debug, Clone, Copy)]
pub enum Report<'a> {
    /// A delivery status notification.
    Bounce(Dsn<'a>),
    /// An abuse report.
    Complaint(Arf<'a>),
}

/// Read `raw` as whichever report it is. `scratch` holds the report part if
/// it had to be transfer-decoded; it is cleared first.
pub fn parse<'a>(raw: &'a [u8], scratch: &'a mut Vec<u8>) -> Result<Report<'a>, Error> {
    let msg = mailo_mime::parse(raw).map_err(|_| Error::NotAMessage)?;
    let mut found = Found::default();
    walk(&msg, 0, &mut found);
    if found.status.is_some() {
        dsn_from(found, scratch).map(Report::Bounce)
    } else if found.feedback.is_some() {
        arf_from(found, scratch).map(Report::Complaint)
    } else {
        Err(Error::NotAReport)
    }
}

/// Read `raw` as a delivery status notification.
pub fn parse_dsn<'a>(raw: &'a [u8], scratch: &'a mut Vec<u8>) -> Result<Dsn<'a>, Error> {
    let msg = mailo_mime::parse(raw).map_err(|_| Error::NotAMessage)?;
    let mut found = Found::default();
    walk(&msg, 0, &mut found);
    dsn_from(found, scratch)
}

/// Read `raw` as an abuse report.
pub fn parse_arf<'a>(raw: &'a [u8], scratch: &'a mut Vec<u8>) -> Result<Arf<'a>, Error> {
    let msg = mailo_mime::parse(raw).map_err(|_| Error::NotAMessage)?;
    let mut found = Found::default();
    walk(&msg, 0, &mut found);
    arf_from(found, scratch)
}

/// Append `value` with its folds removed (each CRLF or LF followed by
/// whitespace becomes the whitespace).
pub fn unfold(value: &[u8], out: &mut Vec<u8>) {
    for &c in value {
        if c != b'\r' && c != b'\n' {
            out.push(c);
        }
    }
}

#[derive(Default)]
struct Found<'a> {
    status: Option<Message<'a>>,
    feedback: Option<Message<'a>>,
    original: Original<'a>,
    has_original: bool,
}

fn walk<'a>(m: &Message<'a>, depth: usize, found: &mut Found<'a>) {
    if depth >= MAX_DEPTH {
        return;
    }
    let ct = m.content_type();
    if ct.is_multipart() {
        for p in m.parts() {
            walk(&p, depth + 1, found);
        }
        return;
    }
    if ct.is("message/delivery-status") || ct.is("message/global-delivery-status") {
        if found.status.is_none() {
            found.status = Some(*m);
        }
    } else if ct.is("message/feedback-report") {
        if found.feedback.is_none() {
            found.feedback = Some(*m);
        }
    } else if !found.has_original
        && (ct.is("message/rfc822")
            || ct.is("text/rfc822-headers")
            || ct.is("message/global")
            || ct.is("message/global-headers"))
    {
        // Only an unencoded original is read: a transfer-encoded one would
        // need a second scratch buffer, and MTAs send these as 7bit/8bit.
        if !encoded(m) {
            if let Ok(orig) = mailo_mime::parse(m.raw_body()) {
                found.original = original_of(&orig);
                found.has_original = true;
            } else if let Some(orig) = headers_only(m.raw_body()) {
                found.original = orig;
                found.has_original = true;
            }
        }
    }
}

/// `text/rfc822-headers` may end without the blank line `parse` expects;
/// read it as a header block directly.
fn headers_only(b: &[u8]) -> Option<Original<'_>> {
    let mut o = Original::default();
    let mut any = false;
    for (name, value) in fields(b) {
        any = true;
        set_original(&mut o, name, value);
    }
    any.then_some(o)
}

fn original_of<'a>(m: &Message<'a>) -> Original<'a> {
    let mut o = Original::default();
    for h in m.headers().flatten() {
        set_original(&mut o, h.name, h.value);
    }
    o
}

fn set_original<'a>(o: &mut Original<'a>, name: &[u8], value: &'a [u8]) {
    let slot = if eq(name, "message-id") {
        &mut o.message_id
    } else if eq(name, "to") {
        &mut o.to
    } else if eq(name, "from") {
        &mut o.from
    } else if eq(name, "subject") {
        &mut o.subject
    } else {
        return;
    };
    if slot.is_empty() {
        *slot = value;
    }
}

fn encoded(m: &Message<'_>) -> bool {
    m.header("content-transfer-encoding").is_some_and(|v| {
        let v = trim(v);
        v.eq_ignore_ascii_case(b"base64") || v.eq_ignore_ascii_case(b"quoted-printable")
    })
}

/// The part's body, transfer-decoded into `scratch` when it needs to be.
fn body<'a>(m: &Message<'a>, scratch: &'a mut Vec<u8>) -> Result<&'a [u8], Error> {
    scratch.clear();
    match m.header("content-transfer-encoding").map(trim) {
        Some(v) if v.eq_ignore_ascii_case(b"base64") => {
            base64_decode(m.raw_body(), scratch).map_err(|_| Error::Decode)?;
            Ok(scratch.as_slice())
        }
        Some(v) if v.eq_ignore_ascii_case(b"quoted-printable") => {
            qp_decode(m.raw_body(), scratch);
            Ok(scratch.as_slice())
        }
        _ => Ok(m.raw_body()),
    }
}

fn dsn_from<'a>(found: Found<'a>, scratch: &'a mut Vec<u8>) -> Result<Dsn<'a>, Error> {
    let part = found.status.ok_or(Error::NotAReport)?;
    let b = body(&part, scratch)?;
    let (head, blocks) = next_block(b).ok_or(Error::NoRecipient)?;
    let mut d = Dsn { reporting_mta: &[], arrival_date: &[], envelope_id: &[], original: found.original, blocks };
    for (name, value) in fields(head) {
        let slot = if eq(name, "reporting-mta") {
            &mut d.reporting_mta
        } else if eq(name, "arrival-date") {
            &mut d.arrival_date
        } else if eq(name, "original-envelope-id") {
            &mut d.envelope_id
        } else {
            continue;
        };
        if slot.is_empty() {
            *slot = value;
        }
    }
    if d.first().is_none() {
        return Err(Error::NoRecipient);
    }
    Ok(d)
}

fn arf_from<'a>(found: Found<'a>, scratch: &'a mut Vec<u8>) -> Result<Arf<'a>, Error> {
    let part = found.feedback.ok_or(Error::NotAReport)?;
    let b = body(&part, scratch)?;
    let head = next_block(b).map_or(&[][..], |(h, _)| h);
    let mut a = Arf { original: found.original, ..Arf::default() };
    for (name, value) in fields(head) {
        let slot = if eq(name, "feedback-type") {
            &mut a.feedback_type
        } else if eq(name, "user-agent") {
            &mut a.user_agent
        } else if eq(name, "version") {
            &mut a.version
        } else if eq(name, "original-mail-from") {
            &mut a.original_mail_from
        } else if eq(name, "original-rcpt-to") {
            &mut a.original_rcpt_to
        } else if eq(name, "arrival-date") || eq(name, "received-date") {
            &mut a.arrival_date
        } else if eq(name, "source-ip") {
            &mut a.source_ip
        } else if eq(name, "reported-domain") {
            &mut a.reported_domain
        } else {
            continue;
        };
        if slot.is_empty() {
            *slot = value;
        }
    }
    Ok(a)
}

/// The next non-empty block of `s` (blocks are separated by blank lines),
/// and what follows it.
fn next_block(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut pos = 0usize;
    // Skip leading blank lines.
    loop {
        let rest = s.get(pos..)?;
        if rest.is_empty() {
            return None;
        }
        let (len, content) = line(rest);
        if !is_blank(rest.get(..content).unwrap_or_default()) {
            break;
        }
        pos += len;
    }
    let start = pos;
    loop {
        let rest = s.get(pos..).unwrap_or_default();
        if rest.is_empty() {
            return Some((s.get(start..).unwrap_or_default(), &[]));
        }
        let (len, content) = line(rest);
        if is_blank(rest.get(..content).unwrap_or_default()) {
            return Some((s.get(start..pos).unwrap_or_default(), s.get(pos + len..).unwrap_or_default()));
        }
        pos += len;
    }
}

fn is_blank(l: &[u8]) -> bool {
    l.iter().all(|&c| c == b' ' || c == b'\t' || c == b'\r')
}

/// Length of the line at the start of `s` with its break, and without.
fn line(s: &[u8]) -> (usize, usize) {
    match find_byte(b'\n', s) {
        Some(i) => {
            let content = if i > 0 && s.get(i - 1) == Some(&b'\r') { i - 1 } else { i };
            (i + 1, content)
        }
        None => (s.len(), s.len()),
    }
}

/// The `name: value` fields of a header block; folded lines join their
/// field, lines without a colon are skipped.
fn fields(block: &[u8]) -> Fields<'_> {
    Fields { rest: block }
}

struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Fields<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let s = self.rest;
            if s.is_empty() {
                return None;
            }
            let mut end = 0usize;
            let mut content_end;
            loop {
                let (len, content) = line(s.get(end..).unwrap_or_default());
                content_end = end + content;
                end += len;
                match s.get(end) {
                    Some(b' ' | b'\t') if end < s.len() => continue,
                    _ => break,
                }
            }
            self.rest = s.get(end..).unwrap_or_default();
            let field = s.get(..content_end).unwrap_or_default();
            if field.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
                continue;
            }
            let Some(colon) = find_byte(b':', field) else { continue };
            let name = trim(field.get(..colon).unwrap_or_default());
            let value = trim(field.get(colon + 1..).unwrap_or_default());
            return Some((name, value));
        }
    }
}

/// `rfc822; user@example.com` → `user@example.com`. A value without a type
/// is returned whole.
fn typed_value(v: &[u8]) -> &[u8] {
    match find_byte(b';', v) {
        Some(i) => trim(v.get(i + 1..).unwrap_or_default()),
        None => trim(v),
    }
}

fn eq(name: &[u8], lower: &str) -> bool {
    name.eq_ignore_ascii_case(lower.as_bytes())
}

fn trim(s: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(*c, b' ' | b'\t' | b'\r' | b'\n');
    let start = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !ws(c)).map_or(start, |i| i + 1);
    s.get(start..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_and_fields() {
        let s = b"\r\nA: 1\r\nB: 2\r\n  more\r\n\r\n\r\nC: 3\r\n";
        let (h, rest) = next_block(s).unwrap_or_default();
        let f: Vec<_> = fields(h).collect();
        assert_eq!(f, vec![(&b"A"[..], &b"1"[..]), (&b"B"[..], &b"2\r\n  more"[..])]);
        let (h, rest) = next_block(rest).unwrap_or_default();
        assert_eq!(h, b"C: 3\r\n");
        assert!(next_block(rest).is_none());
        assert_eq!(typed_value(b" rfc822; a@b.c "), b"a@b.c");
        assert_eq!(typed_value(b"a@b.c"), b"a@b.c");
        assert_eq!(classify(b" 5.1.1"), Class::Hard);
        assert_eq!(classify(b"4.2.2"), Class::Soft);
        assert_eq!(classify(b""), Class::Soft);
    }
}
