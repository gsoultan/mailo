//! Parsing raw messages into borrowed views.

use core::ops::Range;

use mailo_addr as addr;
use mailo_codec::{DecodeError, base64_decode, find, find_byte, qp_decode, words};

/// Deepest multipart nesting [`Extracted`] follows. Deeper parts are
/// skipped, so a hostile message can't exhaust the stack.
pub const MAX_DEPTH: usize = 16;

/// Why a message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The first line is not a header field.
    NotAMessage,
    /// A body's transfer encoding is corrupt.
    Decode(DecodeError),
    /// A header block has a line with no colon.
    MalformedHeader,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::NotAMessage => f.write_str("input does not start with a header field"),
            ParseError::Decode(e) => write!(f, "body decoding failed: {e}"),
            ParseError::MalformedHeader => f.write_str("header line without a colon"),
        }
    }
}

impl core::error::Error for ParseError {}

/// A message or MIME part: its header block and body, borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    header: &'a [u8],
    body: &'a [u8],
}

/// The header fields mailo reads most, found in one pass over the header
/// block. The first occurrence of each wins, like [`Message::header`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Fields<'a> {
    /// `From`.
    pub from: Option<&'a [u8]>,
    /// `To`.
    pub to: Option<&'a [u8]>,
    /// `Cc`.
    pub cc: Option<&'a [u8]>,
    /// `Reply-To`.
    pub reply_to: Option<&'a [u8]>,
    /// `Subject`.
    pub subject: Option<&'a [u8]>,
    /// `Content-Type`.
    pub content_type: Option<&'a [u8]>,
    /// `Content-Disposition`.
    pub disposition: Option<&'a [u8]>,
    /// `Content-Transfer-Encoding`.
    pub encoding: Option<&'a [u8]>,
    /// `Content-ID`.
    pub content_id: Option<&'a [u8]>,
    /// `Message-ID`.
    pub message_id: Option<&'a [u8]>,
    /// `Date`.
    pub date: Option<&'a [u8]>,
}

impl<'a> Fields<'a> {
    fn set(&mut self, h: Header<'a>) {
        let n = h.name;
        let slot = match n.len() {
            2 if n.eq_ignore_ascii_case(b"to") => &mut self.to,
            2 if n.eq_ignore_ascii_case(b"cc") => &mut self.cc,
            4 if n.eq_ignore_ascii_case(b"date") => &mut self.date,
            4 if n.eq_ignore_ascii_case(b"from") => &mut self.from,
            7 if n.eq_ignore_ascii_case(b"subject") => &mut self.subject,
            8 if n.eq_ignore_ascii_case(b"reply-to") => &mut self.reply_to,
            10 if n.eq_ignore_ascii_case(b"message-id") => &mut self.message_id,
            10 if n.eq_ignore_ascii_case(b"content-id") => &mut self.content_id,
            12 if n.eq_ignore_ascii_case(b"content-type") => &mut self.content_type,
            19 if n.eq_ignore_ascii_case(b"content-disposition") => &mut self.disposition,
            25 if n.eq_ignore_ascii_case(b"content-transfer-encoding") => &mut self.encoding,
            _ => return,
        };
        if slot.is_none() {
            *slot = Some(h.value);
        }
    }

    /// `Content-Type`, defaulting to `text/plain`.
    pub fn content_type(&self) -> ContentType<'a> {
        content_type_of(self.content_type)
    }

    /// `Content-Disposition`, if present.
    pub fn disposition(&self) -> Option<ContentType<'a>> {
        self.disposition.map(ContentType::parse)
    }
}

fn content_type_of(v: Option<&[u8]>) -> ContentType<'_> {
    match v {
        Some(v) if !v.is_empty() => ContentType::parse(v),
        _ => ContentType { value: b"text/plain", params: &[] },
    }
}

fn encoding_of(v: Option<&[u8]>) -> Encoding {
    match v.map(trim) {
        Some(v) if v.eq_ignore_ascii_case(b"base64") => Encoding::Base64,
        Some(v) if v.eq_ignore_ascii_case(b"quoted-printable") => Encoding::QuotedPrintable,
        _ => Encoding::Identity,
    }
}

/// One header field. `value` is as written: leading whitespace removed,
/// folds (CRLF + space) still inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    /// Field name, without the colon.
    pub name: &'a [u8],
    /// Raw value.
    pub value: &'a [u8],
}

/// Length of the line starting at `s` including its line break, and the
/// length without it.
#[inline]
fn line(s: &[u8]) -> (usize, usize) {
    match find_byte(b'\n', s) {
        Some(i) => {
            let content = if i > 0 && s.get(i - 1) == Some(&b'\r') { i - 1 } else { i };
            (i + 1, content)
        }
        None => (s.len(), s.len()),
    }
}

/// Split `raw` into header block and body.
pub fn parse(raw: &[u8]) -> Result<Message<'_>, ParseError> {
    let (first_len, first_content) = line(raw);
    if first_content > 0 && find_byte(b':', raw.get(..first_content).unwrap_or_default()).is_none() {
        return Err(ParseError::NotAMessage);
    }
    if raw.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
        return Err(ParseError::NotAMessage);
    }
    let _ = first_len;
    Ok(split(raw))
}

/// Split without checks: used for parts, where an empty header block is
/// legal.
fn split(raw: &[u8]) -> Message<'_> {
    let mut pos = 0usize;
    loop {
        let rest = raw.get(pos..).unwrap_or_default();
        if rest.is_empty() {
            return Message { header: raw, body: &[] };
        }
        let (len, content) = line(rest);
        if content == 0 {
            return Message {
                header: raw.get(..pos).unwrap_or_default(),
                body: raw.get(pos + len..).unwrap_or_default(),
            };
        }
        pos += len;
    }
}

/// Iterator over the fields of a header block.
#[derive(Debug, Clone)]
pub struct Headers<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Headers<'a> {
    type Item = Result<Header<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let s = self.rest;
        if s.is_empty() {
            return None;
        }
        // The field runs until a line that doesn't start with whitespace.
        let mut end = 0usize;
        let mut content_end;
        loop {
            let (len, content) = line(s.get(end..).unwrap_or_default());
            content_end = end + content;
            end += len;
            match s.get(end) {
                Some(b' ' | b'\t') => continue,
                _ => break,
            }
        }
        self.rest = s.get(end..).unwrap_or_default();
        let field = s.get(..content_end).unwrap_or_default();
        let Some(colon) = find_byte(b':', field) else {
            return Some(Err(ParseError::MalformedHeader));
        };
        let name = trim_end(field.get(..colon).unwrap_or_default());
        let value = trim(field.get(colon + 1..).unwrap_or_default());
        Some(Ok(Header { name, value }))
    }
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !is_ws(c)).unwrap_or(s.len());
    trim_end(s.get(start..).unwrap_or_default())
}

fn trim_end(s: &[u8]) -> &[u8] {
    let end = s.iter().rposition(|&c| !is_ws(c)).map_or(0, |i| i + 1);
    s.get(..end).unwrap_or_default()
}

/// A parsed `Content-Type` (or `Content-Disposition`) value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentType<'a> {
    /// `type/subtype` (or the disposition), as written.
    pub value: &'a [u8],
    params: &'a [u8],
}

impl<'a> ContentType<'a> {
    fn parse(raw: &'a [u8]) -> ContentType<'a> {
        match find_byte(b';', raw) {
            Some(i) => ContentType {
                value: trim(raw.get(..i).unwrap_or_default()),
                params: raw.get(i + 1..).unwrap_or_default(),
            },
            None => ContentType { value: trim(raw), params: &[] },
        }
    }

    /// Case-insensitive comparison of the value.
    pub fn is(&self, v: &str) -> bool {
        self.value.eq_ignore_ascii_case(v.as_bytes())
    }

    /// Whether this is `multipart/*`.
    pub fn is_multipart(&self) -> bool {
        self.value.len() > 10 && self.value.get(..10).is_some_and(|p| p.eq_ignore_ascii_case(b"multipart/"))
    }

    /// A parameter's value with surrounding quotes removed (escapes are
    /// kept as written).
    pub fn param(&self, name: &str) -> Option<&'a [u8]> {
        let mut rest = self.params;
        while !rest.is_empty() {
            let r = trim(rest);
            let eq = find_byte(b'=', r)?;
            let key = trim(r.get(..eq).unwrap_or_default());
            let after = trim(r.get(eq + 1..).unwrap_or_default());
            let (val, next) = if after.first() == Some(&b'"') {
                let mut i = 1;
                let mut esc = false;
                while let Some(&c) = after.get(i) {
                    if esc {
                        esc = false;
                    } else if c == b'\\' {
                        esc = true;
                    } else if c == b'"' {
                        break;
                    }
                    i += 1;
                }
                let v = after.get(1..i).unwrap_or_default();
                let tail = after.get(i + 1..).unwrap_or_default();
                let next = find_byte(b';', tail).map_or(&[][..], |j| tail.get(j + 1..).unwrap_or_default());
                (v, next)
            } else {
                match find_byte(b';', after) {
                    Some(j) => (trim(after.get(..j).unwrap_or_default()), after.get(j + 1..).unwrap_or_default()),
                    None => (trim(after), &[][..]),
                }
            };
            if key.eq_ignore_ascii_case(name.as_bytes()) {
                return Some(val);
            }
            rest = next;
        }
        None
    }
}

/// Body transfer encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Base64,
    QuotedPrintable,
    Identity,
}

impl<'a> Message<'a> {
    /// The header block, as written.
    pub fn raw_header(&self) -> &'a [u8] {
        self.header
    }

    /// The body, still transfer-encoded.
    pub fn raw_body(&self) -> &'a [u8] {
        self.body
    }

    /// Iterate the header fields.
    pub fn headers(&self) -> Headers<'a> {
        Headers { rest: self.header }
    }

    /// The first field called `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&'a [u8]> {
        self.headers().flatten().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.value)
    }

    /// The first field called `name` as text: encoded words decoded, folds
    /// and control characters removed. Safe to log or to copy into another
    /// message, whoever wrote it.
    pub fn header_text(&self, name: &str) -> Option<String> {
        let mut out = Vec::new();
        words::decode_header(self.header(name)?, &mut out, &mut Vec::new());
        sanitize_tail(&mut out, 0);
        Some(match String::from_utf8(out) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        })
    }

    /// `Content-Type`, defaulting to `text/plain`.
    pub fn content_type(&self) -> ContentType<'a> {
        content_type_of(self.header("content-type"))
    }

    /// The common header fields, in one pass. Prefer this to several
    /// [`header`](Self::header) calls, which each scan the whole block.
    pub fn fields(&self) -> Fields<'a> {
        let mut f = Fields::default();
        for h in self.headers().flatten() {
            f.set(h);
        }
        f
    }

    /// `Content-Disposition`, if present.
    pub fn disposition(&self) -> Option<ContentType<'a>> {
        self.header("content-disposition").map(ContentType::parse)
    }

    /// Append the body with its transfer encoding removed.
    pub fn decode_body(&self, out: &mut Vec<u8>) -> Result<(), ParseError> {
        self.decode_body_with(encoding_of(self.header("content-transfer-encoding")), out)
    }

    fn decode_body_with(&self, enc: Encoding, out: &mut Vec<u8>) -> Result<(), ParseError> {
        match enc {
            Encoding::Base64 => base64_decode(self.body, out).map_err(ParseError::Decode),
            Encoding::QuotedPrintable => {
                qp_decode(self.body, out);
                Ok(())
            }
            Encoding::Identity => {
                out.extend_from_slice(self.body);
                Ok(())
            }
        }
    }

    /// The parts of a multipart body. Empty for other types.
    pub fn parts(&self) -> Parts<'a> {
        let ct = self.content_type();
        let boundary = if ct.is_multipart() { ct.param("boundary").unwrap_or_default() } else { &[] };
        if boundary.is_empty() || boundary.len() > 200 {
            return Parts { rest: &[], boundary: &[], started: true };
        }
        Parts { rest: self.body, boundary, started: false }
    }

    /// Append the part's file name: `Content-Disposition` `filename*`
    /// (RFC 2231) or `filename`, else `Content-Type` `name`, decoded to
    /// UTF-8. Returns whether there was one.
    pub fn filename_into(&self, out: &mut Vec<u8>, scratch: &mut Vec<u8>, scratch2: &mut Vec<u8>) -> bool {
        filename_of(self.disposition(), self.content_type(), out, scratch, scratch2)
    }
}

fn filename_of(
    disp: Option<ContentType<'_>>,
    ct: ContentType<'_>,
    out: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
    scratch2: &mut Vec<u8>,
) -> bool {
    if let Some(v) = disp.and_then(|d| d.param("filename*")) {
        rfc2231_decode(v, out);
        return true;
    }
    let plain = disp.and_then(|d| d.param("filename")).or_else(|| ct.param("name"));
    match plain {
        Some(v) => {
            unescape_into(v, scratch);
            words::decode_header(scratch, out, scratch2);
            true
        }
        None => false,
    }
}

fn unescape_into(v: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut esc = false;
    for &c in v {
        if esc || c != b'\\' {
            out.push(c);
            esc = false;
        } else {
            esc = true;
        }
    }
}

/// `utf-8'lang'%XX%YY` → bytes (charset assumed UTF-8 or ASCII).
fn rfc2231_decode(v: &[u8], out: &mut Vec<u8>) {
    let text = match (find_byte(b'\'', v), v.iter().rposition(|&c| c == b'\'')) {
        (Some(a), Some(b)) if b > a => v.get(b + 1..).unwrap_or_default(),
        _ => v,
    };
    let mut i = 0;
    while let Some(&c) = text.get(i) {
        if c == b'%' {
            let h = text.get(i + 1).and_then(|c| (*c as char).to_digit(16));
            let l = text.get(i + 2).and_then(|c| (*c as char).to_digit(16));
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
}

/// Iterator over the parts of a multipart body.
#[derive(Debug, Clone)]
pub struct Parts<'a> {
    rest: &'a [u8],
    boundary: &'a [u8],
    started: bool,
}

impl<'a> Parts<'a> {
    /// Position of the next delimiter line (`--boundary` at a line start)
    /// in `s`, returning (start of the CRLF before it or of the line, end of
    /// the boundary text).
    fn next_delim(&self, s: &[u8], from: usize) -> Option<(usize, usize)> {
        let mut at = from;
        loop {
            let i = at + find(self.boundary, s.get(at..)?)?;
            let dash = i.checked_sub(2);
            let ok_dashes = dash.and_then(|d| s.get(d..i)) == Some(b"--");
            if let (true, Some(d)) = (ok_dashes, dash) {
                if d == 0 {
                    return Some((0, i + self.boundary.len()));
                }
                if s.get(d - 1) == Some(&b'\n') {
                    let start = if d >= 2 && s.get(d - 2) == Some(&b'\r') { d - 2 } else { d - 1 };
                    return Some((start, i + self.boundary.len()));
                }
            }
            at = i + 1;
        }
    }
}

impl<'a> Iterator for Parts<'a> {
    type Item = Message<'a>;

    fn next(&mut self) -> Option<Message<'a>> {
        let s = self.rest;
        if !self.started {
            self.started = true;
            let (_, end) = self.next_delim(s, 0)?;
            if s.get(end..end + 2) == Some(b"--") {
                self.rest = &[];
                return None;
            }
            let (len, _) = line(s.get(end..).unwrap_or_default());
            self.rest = s.get(end + len..).unwrap_or_default();
            return self.next();
        }
        if s.is_empty() {
            return None;
        }
        match self.next_delim(s, 0) {
            Some((start, end)) => {
                let part = s.get(..start).unwrap_or_default();
                if s.get(end..end + 2) == Some(b"--") {
                    self.rest = &[];
                } else {
                    let (len, _) = line(s.get(end..).unwrap_or_default());
                    self.rest = s.get(end + len..).unwrap_or_default();
                }
                Some(split(part))
            }
            None => {
                // No closing delimiter: the rest is the last part.
                self.rest = &[];
                Some(split(s))
            }
        }
    }
}

/// An attachment found by [`Extracted::read`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct AttachmentRange {
    filename: Range<usize>,
    content_type: Range<usize>,
    content_id: Range<usize>,
    data: Range<usize>,
}

/// A view of one extracted attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractedAttachment<'a> {
    /// File name (UTF-8, may be empty).
    pub filename: &'a str,
    /// Content type as written.
    pub content_type: &'a str,
    /// Content-ID without angle brackets, for inline parts.
    pub content_id: &'a str,
    /// Decoded bytes.
    pub data: &'a [u8],
}

/// Everything gsmail's `ParseRawEmail` extracts, decoded into buffers that
/// are reused across messages: keep one per core and parsing allocates
/// nothing after warm-up.
#[derive(Debug, Default)]
pub struct Extracted {
    text: Vec<u8>,
    data: Vec<u8>,
    scratch: Vec<u8>,
    scratch2: Vec<u8>,
    scratch3: Vec<u8>,
    from: Range<usize>,
    subject: Range<usize>,
    reply_to: Range<usize>,
    message_id: Range<usize>,
    date: Range<usize>,
    to: Vec<(Range<usize>, Range<usize>)>,
    cc: Vec<(Range<usize>, Range<usize>)>,
    body_text: Option<Range<usize>>,
    body_html: Option<Range<usize>>,
    attachments: Vec<AttachmentRange>,
}

fn str_of<'a>(buf: &'a [u8], r: &Range<usize>) -> &'a str {
    core::str::from_utf8(buf.get(r.clone()).unwrap_or_default()).unwrap_or("")
}

/// Append `bytes` as valid UTF-8 (invalid sequences become U+FFFD).
fn push_utf8(bytes: &[u8], out: &mut Vec<u8>) {
    for chunk in bytes.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            out.extend_from_slice("\u{FFFD}".as_bytes());
        }
    }
}

/// Remove CR/LF and control characters: values extracted from untrusted
/// mail must not carry a header break to wherever the caller takes them.
fn sanitize_tail(buf: &mut Vec<u8>, from: usize) {
    let mut w = from;
    for r in from..buf.len() {
        let c = buf.get(r).copied().unwrap_or(b' ');
        if c >= 0x20 && c != 0x7f || c == b'\t' {
            if let Some(slot) = buf.get_mut(w) {
                *slot = c;
            }
            w += 1;
        }
    }
    buf.truncate(w);
}

impl Extracted {
    /// Empty buffers.
    pub fn new() -> Extracted {
        Extracted::default()
    }

    /// Parse `raw`, replacing what was read before.
    pub fn read(&mut self, raw: &[u8]) -> Result<(), ParseError> {
        self.text.clear();
        self.data.clear();
        self.to.clear();
        self.cc.clear();
        self.attachments.clear();
        self.body_text = None;
        self.body_html = None;
        let m = parse(raw)?;
        let f = m.fields();
        self.from = self.decoded(f.from);
        self.subject = self.decoded(f.subject);
        self.reply_to = self.decoded(f.reply_to);
        self.message_id = self.plain(f.message_id);
        self.date = self.plain(f.date);
        let mut to = core::mem::take(&mut self.to);
        self.addresses(f.to, &mut to);
        self.to = to;
        let mut cc = core::mem::take(&mut self.cc);
        self.addresses(f.cc, &mut cc);
        self.cc = cc;
        self.walk(m, f, 0)
    }

    fn decoded(&mut self, v: Option<&[u8]>) -> Range<usize> {
        let start = self.text.len();
        if let Some(v) = v {
            words::decode_header(v, &mut self.text, &mut self.scratch);
            sanitize_tail(&mut self.text, start);
        }
        start..self.text.len()
    }

    /// A field that holds no encoded words.
    fn plain(&mut self, v: Option<&[u8]>) -> Range<usize> {
        let start = self.text.len();
        push_utf8(v.unwrap_or_default(), &mut self.text);
        sanitize_tail(&mut self.text, start);
        start..self.text.len()
    }

    fn addresses(&mut self, v: Option<&[u8]>, list: &mut Vec<(Range<usize>, Range<usize>)>) {
        let Some(v) = v else { return };
        // Unfold, then split; names are decoded after splitting (RFC 2047
        // §5: encoded-words may hold commas). Most values are one line, so
        // only copy when there is a fold to remove.
        let folded = find_byte(b'\n', v).is_some() || find_byte(b'\r', v).is_some();
        // Taken out of `self` so `self.text` can grow while `s` borrows it;
        // always put back below, so its capacity is kept.
        let mut unfolded = core::mem::take(&mut self.scratch2);
        unfolded.clear();
        if folded {
            unfolded.extend(v.iter().copied().filter(|&c| c != b'\r' && c != b'\n'));
        }
        let bytes = if folded { unfolded.as_slice() } else { v };
        let s = match core::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                self.scratch2 = unfolded;
                return;
            }
        };
        for a in addr::parse_list(s).flatten() {
            let n0 = self.text.len();
            a.name_into(&mut self.text, &mut self.scratch);
            sanitize_tail(&mut self.text, n0);
            let name = n0..self.text.len();
            let e0 = self.text.len();
            self.text.extend_from_slice(a.email.as_bytes());
            list.push((name, e0..self.text.len()));
        }
        self.scratch2 = unfolded;
    }

    fn walk(&mut self, m: Message<'_>, f: Fields<'_>, depth: usize) -> Result<(), ParseError> {
        let ct = f.content_type();
        if ct.is_multipart() {
            if depth >= MAX_DEPTH {
                return Ok(());
            }
            for p in m.parts() {
                self.walk(p, p.fields(), depth + 1)?;
            }
            return Ok(());
        }
        let disp = f.disposition();
        let enc = encoding_of(f.encoding);
        let is_attachment = disp.is_some_and(|d| d.is("attachment"));
        self.scratch.clear();
        let mut name = core::mem::take(&mut self.scratch);
        let mut s2 = core::mem::take(&mut self.scratch2);
        let has_name = filename_of(disp, ct, &mut name, &mut s2, &mut self.scratch3);
        self.scratch2 = s2;
        let is_text = ct.is("text/plain") || ct.is("text/html");
        if !is_attachment && !has_name && is_text {
            let slot_free = if ct.is("text/html") { self.body_html.is_none() } else { self.body_text.is_none() };
            if slot_free {
                let d0 = self.data.len();
                m.decode_body_with(enc, &mut self.data)?;
                let r = Some(d0..self.data.len());
                if ct.is("text/html") {
                    self.body_html = r;
                } else {
                    self.body_text = r;
                }
                self.scratch = name;
                return Ok(());
            }
        }
        let f0 = self.text.len();
        push_utf8(&name, &mut self.text);
        sanitize_tail(&mut self.text, f0);
        let filename = f0..self.text.len();
        self.scratch = name;
        let c0 = self.text.len();
        push_utf8(ct.value, &mut self.text);
        sanitize_tail(&mut self.text, c0);
        let content_type = c0..self.text.len();
        let i0 = self.text.len();
        if let Some(cid) = f.content_id {
            let cid = trim(cid);
            let cid = cid.strip_prefix(b"<").and_then(|c| c.strip_suffix(b">")).unwrap_or(cid);
            push_utf8(cid, &mut self.text);
            sanitize_tail(&mut self.text, i0);
        }
        let content_id = i0..self.text.len();
        let d0 = self.data.len();
        m.decode_body_with(enc, &mut self.data)?;
        self.attachments.push(AttachmentRange { filename, content_type, content_id, data: d0..self.data.len() });
        Ok(())
    }

    /// `From`, decoded.
    pub fn from(&self) -> &str {
        str_of(&self.text, &self.from)
    }

    /// `Subject`, decoded.
    pub fn subject(&self) -> &str {
        str_of(&self.text, &self.subject)
    }

    /// `Reply-To`, decoded.
    pub fn reply_to(&self) -> &str {
        str_of(&self.text, &self.reply_to)
    }

    /// `Message-ID` without its angle brackets; empty if there is none.
    ///
    /// The sender chose it. It is good for threading and for skipping
    /// duplicates, and no basis for a security decision.
    pub fn message_id(&self) -> &str {
        let id = str_of(&self.text, &self.message_id).trim();
        let id = id.strip_prefix('<').unwrap_or(id);
        id.strip_suffix('>').unwrap_or(id).trim()
    }

    /// `Date`, as written.
    pub fn date(&self) -> &str {
        str_of(&self.text, &self.date)
    }

    /// `To` recipients as (name, address).
    pub fn to(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.to.iter().map(|(n, e)| (str_of(&self.text, n), str_of(&self.text, e)))
    }

    /// `Cc` recipients as (name, address).
    pub fn cc(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.cc.iter().map(|(n, e)| (str_of(&self.text, n), str_of(&self.text, e)))
    }

    /// The first `text/plain` body, decoded.
    pub fn text(&self) -> &[u8] {
        self.body_text.as_ref().and_then(|r| self.data.get(r.clone())).unwrap_or_default()
    }

    /// The first `text/html` body, decoded.
    pub fn html(&self) -> &[u8] {
        self.body_html.as_ref().and_then(|r| self.data.get(r.clone())).unwrap_or_default()
    }

    /// Attachments and inline parts, decoded.
    pub fn attachments(&self) -> impl Iterator<Item = ExtractedAttachment<'_>> + '_ {
        self.attachments.iter().map(|a| ExtractedAttachment {
            filename: str_of(&self.text, &a.filename),
            content_type: str_of(&self.text, &a.content_type),
            content_id: str_of(&self.text, &a.content_id),
            data: self.data.get(a.data.clone()).unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_message() {
        let raw = b"From: sender@example.com\r\nTo: receiver1@example.com, receiver2@example.com\r\nSubject: Test\r\n Subject\r\n\r\nHello World!";
        let mut x = Extracted::new();
        assert_eq!(x.read(raw), Ok(()));
        assert_eq!(x.from(), "sender@example.com");
        assert_eq!(x.subject(), "Test Subject");
        let to: Vec<_> = x.to().map(|(_, e)| e).collect();
        assert_eq!(to, ["receiver1@example.com", "receiver2@example.com"]);
        assert_eq!(x.text(), b"Hello World!");
    }

    #[test]
    fn lf_only_and_headers() {
        let raw = b"From: a@b.c\nX-Long: one\n two\nSubject: =?utf-8?q?caf=C3=A9?=\n\nbody\n";
        let m = parse(raw).ok();
        let m = m.as_ref();
        assert_eq!(m.and_then(|m| m.header("x-long")), Some(&b"one\n two"[..]));
        assert_eq!(m.map(|m| m.raw_body()), Some(&b"body\n"[..]));
        let mut x = Extracted::new();
        assert_eq!(x.read(raw), Ok(()));
        assert_eq!(x.subject(), "caf\u{e9}");
    }

    #[test]
    fn rejects_non_messages() {
        assert_eq!(parse(b"hello world\r\n\r\n"), Err(ParseError::NotAMessage));
        assert_eq!(parse(b" folded: x\r\n\r\n"), Err(ParseError::NotAMessage));
        assert!(parse(b"").is_ok());
    }

    #[test]
    fn content_type_params() {
        let ct = ContentType::parse(b"multipart/mixed; charset=utf-8; boundary=\"a;b \\\" c\" ; x=y");
        assert!(ct.is_multipart());
        assert_eq!(ct.param("BOUNDARY"), Some(&b"a;b \\\" c"[..]));
        assert_eq!(ct.param("x"), Some(&b"y"[..]));
        assert_eq!(ct.param("charset"), Some(&b"utf-8"[..]));
        assert_eq!(ct.param("nope"), None);
    }

    #[test]
    fn sanitizes_injected_breaks() {
        let raw = b"From: a@b.c\r\nSubject: =?utf-8?q?hi=0D=0ABcc:_evil@x.y?=\r\n\r\nx";
        let mut x = Extracted::new();
        assert_eq!(x.read(raw), Ok(()));
        assert!(!x.subject().contains('\n') && !x.subject().contains('\r'));
    }
}
