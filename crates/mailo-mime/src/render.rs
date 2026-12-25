//! Rendering an [`Email`] into an RFC 5322 / MIME message.

use mailo_addr as addr;
use mailo_codec::{append_plain_header, append_plain_headers, base64_encode_mime, base64_mime_len, hex_encode, words};

use crate::rand::Pool;

/// A file attached to an [`Email`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Attachment<'a> {
    /// File name shown to the recipient. Non-ASCII names are encoded per
    /// RFC 2231.
    pub filename: &'a str,
    /// MIME type; empty means `application/octet-stream`.
    pub content_type: &'a str,
    /// The file's bytes.
    pub data: &'a [u8],
    /// Set to embed the file in the HTML body (`<img src="cid:...">`)
    /// instead of attaching it.
    pub content_id: &'a str,
}

/// An outgoing message. Every field is borrowed, so building one costs
/// nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Email<'a> {
    /// `Name <addr>` or `addr`.
    pub from: &'a str,
    /// Recipients for the `To:` header. Invalid entries are skipped, as in
    /// gsmail.
    pub to: &'a [&'a str],
    /// Recipients for the `Cc:` header.
    pub cc: &'a [&'a str],
    /// Optional `Reply-To:`.
    pub reply_to: &'a str,
    /// Subject; non-ASCII text is encoded per RFC 2047.
    pub subject: &'a str,
    /// `text/plain` body.
    pub text: &'a [u8],
    /// `text/html` body.
    pub html: &'a [u8],
    /// Extra header fields. `Date` and `Message-ID` here replace the
    /// generated ones.
    pub headers: &'a [(&'a str, &'a str)],
    /// Attachments and inline parts.
    pub attachments: &'a [Attachment<'a>],
    /// Unix time for the `Date:` header; `None` means now.
    pub date: Option<i64>,
}

/// Why a message could not be rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenderError {
    /// `From` is missing or not a valid address.
    InvalidFrom(addr::AddrError),
    /// `Reply-To` is not a valid address.
    InvalidReplyTo(addr::AddrError),
    /// A header name is empty or has characters RFC 5322 forbids.
    InvalidHeaderName,
    /// A header value, subject, file name, content type or Content-ID
    /// contains CR, LF or another control character.
    HeaderInjection,
    /// A custom header tried to set a field the renderer owns
    /// (`From`, `To`, `Content-Type`, ...), or a trace field that only a
    /// server may add (`Received`, `DKIM-Signature`,
    /// `Authentication-Results`, ...).
    ReservedHeader,
    /// An attachment's content type is not `type/subtype`.
    InvalidContentType,
}

impl core::fmt::Display for RenderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RenderError::InvalidFrom(e) => write!(f, "invalid From address: {e}"),
            RenderError::InvalidReplyTo(e) => write!(f, "invalid Reply-To address: {e}"),
            RenderError::InvalidHeaderName => f.write_str("invalid header name"),
            RenderError::HeaderInjection => f.write_str("line break or control character in a header value"),
            RenderError::ReservedHeader => f.write_str("custom header would replace a generated one"),
            RenderError::InvalidContentType => f.write_str("invalid attachment content type"),
        }
    }
}

impl core::error::Error for RenderError {}

/// Renders messages, reusing its buffers. Keep one per core.
pub struct Renderer {
    buf: Vec<u8>,
    scratch: addr::Scratch,
    rng: Pool,
    date_secs: i64,
    date: [u8; mailo_time::RFC5322_LEN],
}

impl Default for Renderer {
    fn default() -> Self {
        Renderer::new()
    }
}

impl core::fmt::Debug for Renderer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Renderer").field("capacity", &self.buf.capacity()).finish_non_exhaustive()
    }
}

/// Header fields the renderer looks at by name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Known {
    /// Refused: the renderer writes it, or it says how a message travelled
    /// and a new one would claim a history it does not have.
    Reserved,
    Date,
    MessageId,
    Other,
}

/// Classify a custom header's name. The length decides first, so most
/// names cost one jump.
#[inline]
fn known(n: &str) -> Known {
    let is = |s: &str| n.eq_ignore_ascii_case(s);
    let reserved = match n.len() {
        2 => is("to") || is("cc"),
        3 => is("bcc"),
        4 if is("date") => return Known::Date,
        4 => is("from"),
        7 => is("subject"),
        8 => is("reply-to") || is("received") || is("arc-seal"),
        10 if is("message-id") => return Known::MessageId,
        10 => is("x-received"),
        11 => is("return-path"),
        12 => is("mime-version") || is("content-type") || is("delivered-to"),
        14 => is("dkim-signature"),
        19 => is("domainkey-signature"),
        21 => is("arc-message-signature"),
        22 => is("authentication-results"),
        26 => is("arc-authentication-results"),
        25 => is("content-transfer-encoding"),
        _ => false,
    };
    if reserved { Known::Reserved } else { Known::Other }
}

/// `value` without the characters that must not appear in a header field:
/// line breaks and other control characters. The renderer refuses a
/// message that has any; use this on untrusted text to send it anyway.
///
/// ```
/// let subject = mailo_mime::sanitize_header("Hi\r\nBcc: x@evil.test");
/// assert_eq!(subject, "HiBcc: x@evil.test");
/// ```
pub fn sanitize_header(value: &str) -> std::borrow::Cow<'_, str> {
    if has_ctl(value.as_bytes()) {
        value.chars().filter(|&c| c == '\t' || !c.is_ascii_control()).collect::<String>().into()
    } else {
        value.into()
    }
}

#[inline]
fn has_ctl(s: &[u8]) -> bool {
    !mailo_codec::plain_ascii(s) && s.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f)
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 76 && n.bytes().all(|c| (33..=126).contains(&c) && c != b':')
}

fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&c)
}

fn valid_content_type(ct: &str) -> bool {
    let mut parts = ct.splitn(2, '/');
    match (parts.next(), parts.next()) {
        (Some(t), Some(s)) => !t.is_empty() && !s.is_empty() && t.bytes().all(token) && s.bytes().all(token),
        _ => false,
    }
}

/// Write a plain (unencoded) header value, folding at spaces so lines stay
/// within 78 columns where the text allows it.
fn write_folded(out: &mut Vec<u8>, mut col: usize, value: &[u8]) {
    if col + value.len() <= 78 {
        out.extend_from_slice(value);
        return;
    }
    let mut rest = value;
    while col + rest.len() > 78 {
        let limit = 78usize.saturating_sub(col);
        // Last space within the limit, not at position 0.
        let cut = rest
            .get(..limit.min(rest.len()))
            .and_then(|w| w.iter().rposition(|&c| c == b' '))
            .filter(|&i| i > 0)
            .or_else(|| rest.iter().skip(1).position(|&c| c == b' ').map(|i| i + 1));
        let Some(cut) = cut else { break };
        let (line, tail) = rest.split_at(cut);
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
        // The space stays at the start of the continuation line.
        rest = tail;
        col = 0;
    }
    out.extend_from_slice(rest);
}

#[inline]
fn write_text_header(out: &mut Vec<u8>, name: &str, value: &str) {
    if !append_plain_header(name.as_bytes(), value.as_bytes(), out) {
        write_any_header(out, name, value);
    }
}

/// [`write_text_header`] for values that need folding or encoding.
fn write_any_header(out: &mut Vec<u8>, name: &str, value: &str) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    if words::is_plain(value) {
        write_folded(out, name.len() + 2, value.as_bytes());
    } else {
        words::encode_q(value, b"\r\n ", out);
    }
    out.extend_from_slice(b"\r\n");
}

/// A custom header that [`append_plain_header`] declined: invalid, or in
/// need of folding or encoding.
#[cold]
fn custom_header(out: &mut Vec<u8>, name: &str, value: &str) -> Result<(), RenderError> {
    if !valid_name(name) {
        return Err(RenderError::InvalidHeaderName);
    }
    if has_ctl(value.as_bytes()) {
        return Err(RenderError::HeaderInjection);
    }
    write_any_header(out, name, value);
    Ok(())
}

/// Append `name="value"` and, for non-ASCII values, `name*=utf-8''%XX`
/// (RFC 2231) before it. The quoted form then has `_` for each character
/// that does not fit: old versions of Outlook read only that one, and
/// would call the file `ATT00001.dat` without it. Some parsers read only
/// the first, so the exact name goes there.
fn write_param(out: &mut Vec<u8>, name: &str, value: &str) {
    if value.bytes().any(|c| !(0x20..0x7f).contains(&c)) {
        out.extend_from_slice(b"; ");
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"*=utf-8''");
        for &c in value.as_bytes() {
            if c.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&c) {
                out.push(c);
            } else {
                const H: &[u8; 16] = b"0123456789ABCDEF";
                out.push(b'%');
                out.push(H.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
                out.push(H.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
            }
        }
    }
    out.extend_from_slice(b"; ");
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"=\"");
    for c in value.chars() {
        match c {
            '"' | '\\' => out.extend_from_slice(&[b'\\', c as u8]),
            ' '..='~' => out.push(c as u8),
            _ => out.push(b'_'),
        }
    }
    out.push(b'"');
}

const BOUNDARY_PREFIX: &[u8] = b"=_mailo_";
const BOUNDARY_RANDOM: usize = 12;
type Boundary = [u8; BOUNDARY_PREFIX.len() + BOUNDARY_RANDOM * 2];

impl Renderer {
    /// A renderer with empty buffers.
    pub fn new() -> Renderer {
        Renderer {
            buf: Vec::new(),
            scratch: addr::Scratch::default(),
            rng: Pool::new(),
            date_secs: i64::MIN,
            date: [0; mailo_time::RFC5322_LEN],
        }
    }

    /// Render `e` and return the message. The slice is valid until the
    /// next call.
    pub fn render(&mut self, e: &Email<'_>) -> Result<&[u8], RenderError> {
        let mut buf = core::mem::take(&mut self.buf);
        buf.clear();
        let r = self.render_into(e, &mut buf);
        self.buf = buf;
        r.map(|()| self.buf.as_slice())
    }

    /// Render `e`, appending to `out`. On error `out` is left as it was.
    pub fn render_into(&mut self, e: &Email<'_>, out: &mut Vec<u8>) -> Result<(), RenderError> {
        let mark = out.len();
        let r = self.write_message(e, out);
        if r.is_err() {
            out.truncate(mark);
        }
        r
    }

    fn boundary(&mut self) -> Boundary {
        let mut raw = [0u8; BOUNDARY_RANDOM];
        self.rng.fill(&mut raw);
        let mut b: Boundary = [0; BOUNDARY_PREFIX.len() + BOUNDARY_RANDOM * 2];
        let mut hex = [0u8; BOUNDARY_RANDOM * 2];
        to_hex(&raw, &mut hex);
        for (d, s) in b.iter_mut().zip(BOUNDARY_PREFIX.iter().chain(hex.iter())) {
            *d = *s;
        }
        b
    }

    fn write_message(&mut self, e: &Email<'_>, out: &mut Vec<u8>) -> Result<(), RenderError> {
        // Custom headers are checked as they are written; everything else
        // that can fail is checked first. `render_into` drops a message cut
        // short by an error.
        let from = addr::parse(e.from).map_err(RenderError::InvalidFrom)?;
        if !e.reply_to.is_empty() {
            addr::parse(e.reply_to).map_err(RenderError::InvalidReplyTo)?;
        }
        if has_ctl(e.subject.as_bytes()) {
            return Err(RenderError::HeaderInjection);
        }
        let mut custom_date = false;
        let mut custom_id = false;
        let mut size = 0usize;
        for (n, v) in e.headers {
            size += n.len() + v.len();
            match known(n) {
                Known::Other => {}
                Known::Reserved => return Err(RenderError::ReservedHeader),
                Known::Date => custom_date = true,
                Known::MessageId => custom_id = true,
            }
        }
        for a in e.attachments {
            if has_ctl(a.filename.as_bytes()) || has_ctl(a.content_type.as_bytes()) || has_ctl(a.content_id.as_bytes())
            {
                return Err(RenderError::HeaderInjection);
            }
            if !a.content_type.is_empty() && !valid_content_type(a.content_type) {
                return Err(RenderError::InvalidContentType);
            }
            if a.content_id.bytes().any(|c| c == b'<' || c == b'>' || c == b' ') {
                return Err(RenderError::HeaderInjection);
            }
        }

        out.reserve(
            1024 + size
                + 4 * e.headers.len()
                + base64_mime_len(e.text.len())
                + base64_mime_len(e.html.len())
                + e.attachments.iter().map(|a| base64_mime_len(a.data.len()) + 256).sum::<usize>(),
        );

        // From
        out.extend_from_slice(b"From: ");
        // What parses can still have a name that no header may hold.
        if addr::write_list([e.from], 6, out, &mut self.scratch) == 0 {
            return Err(RenderError::InvalidFrom(addr::AddrError::IllegalChar));
        }
        out.extend_from_slice(b"\r\n");
        if !e.to.is_empty() {
            self.address_header(out, "To", e.to);
        }
        if !e.cc.is_empty() {
            self.address_header(out, "Cc", e.cc);
        }
        if !e.reply_to.is_empty() {
            out.extend_from_slice(b"Reply-To: ");
            if addr::write_list([e.reply_to], 10, out, &mut self.scratch) == 0 {
                return Err(RenderError::InvalidReplyTo(addr::AddrError::IllegalChar));
            }
            out.extend_from_slice(b"\r\n");
        }
        write_text_header(out, "Subject", e.subject);
        out.extend_from_slice(b"MIME-Version: 1.0\r\n");
        if !custom_date {
            let secs = match e.date {
                Some(s) => s,
                None => mailo_time::now(),
            };
            if secs != self.date_secs {
                mailo_time::write_rfc5322(secs, &mut self.date);
                self.date_secs = secs;
            }
            out.extend_from_slice(b"Date: ");
            out.extend_from_slice(&self.date);
            out.extend_from_slice(b"\r\n");
        }
        if !custom_id {
            let mut raw = [0u8; 16];
            self.rng.fill(&mut raw);
            out.extend_from_slice(b"Message-ID: <");
            hex_encode(&raw, out);
            out.push(b'@');
            let d = from.domain();
            // A domain literal or a name in UTF-8 has no place here.
            let plain = !d.is_empty() && d.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
            out.extend_from_slice(if plain { d.as_bytes() } else { b"localhost" });
            out.extend_from_slice(b">\r\n");
        }
        let mut rest = e.headers;
        while !rest.is_empty() {
            // Checks and copies in one pass; a field it declines gets the
            // full checks. The caller drops the output on an error.
            rest = rest.get(append_plain_headers(rest, out)..).unwrap_or_default();
            if let Some(((n, v), tail)) = rest.split_first() {
                custom_header(out, n, v)?;
                rest = tail;
            }
        }

        let (inline, regular) = e
            .attachments
            .iter()
            .fold((0usize, 0usize), |(i, r), a| if a.content_id.is_empty() { (i, r + 1) } else { (i + 1, r) });
        if regular > 0 {
            let b = self.boundary();
            open_multipart(out, b"mixed", &b);
            self.write_related(e, inline, out);
            for a in e.attachments.iter().filter(|a| a.content_id.is_empty()) {
                delimiter(out, &b);
                write_attachment(out, a, b"attachment");
            }
            close_multipart(out, &b);
        } else {
            self.write_related(e, inline, out);
        }
        Ok(())
    }

    fn address_header(&mut self, out: &mut Vec<u8>, name: &str, list: &[&str]) {
        let mark = out.len();
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        let n = addr::write_list(list.iter().copied(), name.len() + 2, out, &mut self.scratch);
        if n == 0 {
            out.truncate(mark);
        } else {
            out.extend_from_slice(b"\r\n");
        }
    }

    fn write_related(&mut self, e: &Email<'_>, inline: usize, out: &mut Vec<u8>) {
        if inline == 0 {
            self.write_alternative(e, out);
            return;
        }
        let b = self.boundary();
        open_multipart(out, b"related", &b);
        self.write_alternative(e, out);
        for a in e.attachments.iter().filter(|a| !a.content_id.is_empty()) {
            delimiter(out, &b);
            out.extend_from_slice(b"Content-ID: <");
            out.extend_from_slice(a.content_id.as_bytes());
            out.extend_from_slice(b">\r\n");
            write_attachment(out, a, b"inline");
        }
        close_multipart(out, &b);
    }

    fn write_alternative(&mut self, e: &Email<'_>, out: &mut Vec<u8>) {
        match (e.text.is_empty(), e.html.is_empty()) {
            (false, false) => {
                let b = self.boundary();
                open_multipart(out, b"alternative", &b);
                write_leaf(out, b"text/plain; charset=\"UTF-8\"", e.text);
                delimiter(out, &b);
                write_leaf(out, b"text/html; charset=\"UTF-8\"", e.html);
                close_multipart(out, &b);
            }
            (true, false) => write_leaf(out, b"text/html; charset=\"UTF-8\"", e.html),
            _ => write_leaf(out, b"text/plain; charset=\"UTF-8\"", e.text),
        }
    }
}

fn to_hex(raw: &[u8], out: &mut [u8]) {
    const H: &[u8; 16] = b"0123456789abcdef";
    for (pair, &b) in out.chunks_exact_mut(2).zip(raw) {
        if let [hi, lo] = pair {
            *hi = H.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
            *lo = H.get(usize::from(b & 15)).copied().unwrap_or(b'0');
        }
    }
}

/// Write the multipart Content-Type and the first delimiter. Used both for
/// the top-level header block and for nested parts, which share a format.
fn open_multipart(out: &mut Vec<u8>, sub: &[u8], b: &Boundary) {
    out.extend_from_slice(b"Content-Type: multipart/");
    out.extend_from_slice(sub);
    out.extend_from_slice(b"; boundary=\"");
    out.extend_from_slice(b);
    out.extend_from_slice(b"\"\r\n\r\n--");
    out.extend_from_slice(b);
    out.extend_from_slice(b"\r\n");
}

fn delimiter(out: &mut Vec<u8>, b: &Boundary) {
    // Every part body ends with CRLF (base64 lines do), which is the CRLF
    // that belongs to this delimiter.
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(b);
    out.extend_from_slice(b"\r\n");
}

fn close_multipart(out: &mut Vec<u8>, b: &Boundary) {
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(b);
    out.extend_from_slice(b"--\r\n");
}

/// A text part, always base64: the boundary prefix `=_` can never occur in
/// base64 output, so no boundary check over the content is needed.
fn write_leaf(out: &mut Vec<u8>, ctype: &[u8], data: &[u8]) {
    out.extend_from_slice(b"Content-Type: ");
    out.extend_from_slice(ctype);
    out.extend_from_slice(b"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    base64_encode_mime(data, out);
}

fn write_attachment(out: &mut Vec<u8>, a: &Attachment<'_>, disposition: &[u8]) {
    out.extend_from_slice(b"Content-Type: ");
    out.extend_from_slice(if a.content_type.is_empty() {
        b"application/octet-stream"
    } else {
        a.content_type.as_bytes()
    });
    out.extend_from_slice(b"\r\nContent-Disposition: ");
    out.extend_from_slice(disposition);
    if !a.filename.is_empty() {
        write_param(out, "filename", a.filename);
    }
    out.extend_from_slice(b"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    base64_encode_mime(a.data, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_long_plain_subject() {
        let mut o = Vec::new();
        let long = "word ".repeat(40);
        write_text_header(&mut o, "Subject", long.trim_end());
        let s = String::from_utf8(o).unwrap_or_default();
        for l in s.split("\r\n") {
            assert!(l.len() <= 78, "{l}");
        }
        assert_eq!(s.replace("\r\n", ""), format!("Subject: {}", long.trim_end()));
    }

    #[test]
    fn rfc2231_filename() {
        let mut o = Vec::new();
        write_param(&mut o, "filename", "r\u{e9}sum\u{e9} 1.pdf");
        assert_eq!(o, b"; filename*=utf-8''r%C3%A9sum%C3%A9%201.pdf; filename=\"r_sum_ 1.pdf\"");
        o.clear();
        write_param(&mut o, "filename", "a \"b\".txt");
        assert_eq!(o, b"; filename=\"a \\\"b\\\".txt\"");
    }
}
