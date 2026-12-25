//! Parsing raw messages into borrowed views.

use core::ops::Range;

use mailo_addr as addr;
use mailo_codec::{
    DecodeError, append_plain, base64_decode, find_byte, find_lf_dashes, lf_and_colon_masks, printable_str, qp_decode,
    scan_line, words,
};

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
        // The length picks the only candidates.
        let slot = match n.len() {
            2 if is_name(n, b"to") => &mut self.to,
            2 if is_name(n, b"cc") => &mut self.cc,
            4 if is_name(n, b"date") => &mut self.date,
            4 if is_name(n, b"from") => &mut self.from,
            7 if is_name(n, b"subject") => &mut self.subject,
            8 if is_name(n, b"reply-to") => &mut self.reply_to,
            10 if is_name(n, b"message-id") => &mut self.message_id,
            10 if is_name(n, b"content-id") => &mut self.content_id,
            12 if is_name(n, b"content-type") => &mut self.content_type,
            19 if is_name(n, b"content-disposition") => &mut self.disposition,
            25 if is_name(n, b"content-transfer-encoding") => &mut self.encoding,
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

/// Whether `name` is `lower` (given in lowercase) in any case. The fixed
/// length lets this compile to a few word compares.
#[inline(always)]
fn is_name<const N: usize>(name: &[u8], lower: &[u8; N]) -> bool {
    let Ok(name) = <&[u8; N]>::try_from(name) else { return false };
    let mut diff = 0u8;
    for (&c, &l) in name.iter().zip(lower) {
        // Only letters fold; anything else must match exactly.
        diff |= (c | if l.is_ascii_lowercase() { 0x20 } else { 0 }) ^ l;
    }
    diff == 0
}

fn content_type_of(v: Option<&[u8]>) -> ContentType<'_> {
    match v {
        Some(v) if !v.is_empty() => ContentType::parse(v),
        _ => ContentType { value: b"text/plain", params: &[] },
    }
}

fn encoding_of(v: Option<&[u8]>) -> Encoding {
    match v.map(trim) {
        Some(v) if is_name(v, b"base64") => Encoding::Base64,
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
    check_start(raw)?;
    Ok(split(raw))
}

/// Refuse input whose first line is not a header field.
fn check_start(raw: &[u8]) -> Result<(), ParseError> {
    let (end, colon) = scan_line(raw);
    let blank = matches!(raw.get(..end), Some(b"" | b"\r")) && end < raw.len() || raw.is_empty();
    if colon >= end && !blank || matches!(raw.first(), Some(b' ' | b'\t')) {
        return Err(ParseError::NotAMessage);
    }
    Ok(())
}

/// Split without checks: used for parts, where an empty header block is
/// legal.
fn split(raw: &[u8]) -> Message<'_> {
    let (end, body) = scan_fields(raw, |_| ());
    Message { header: raw.get(..end).unwrap_or_default(), body: raw.get(body..).unwrap_or_default() }
}

/// Walks the lines of a text, looking at 64 bytes at a time. Finding the
/// next line is a couple of bit operations, so one line's scan does not
/// wait for the one before it.
struct Lines<'a> {
    s: &'a [u8],
    /// Where the current window starts.
    base: usize,
    /// LFs and colons not passed yet, relative to `base`.
    lf: u64,
    colon: u64,
}

impl<'a> Lines<'a> {
    #[inline]
    fn new(s: &'a [u8]) -> Lines<'a> {
        let (lf, colon) = lf_and_colon_masks(s);
        Lines { s, base: 0, lf, colon }
    }

    /// Where the next line ends (its LF, or the end of the text), and its
    /// first colon (`usize::MAX` if it has none).
    #[inline(always)]
    fn next_line(&mut self) -> (usize, usize) {
        let mut colon = usize::MAX;
        loop {
            // Everything up to and including the first LF, or all bits.
            let upto = self.lf ^ self.lf.wrapping_sub(1);
            let here = self.colon & upto;
            if here != 0 && colon == usize::MAX {
                colon = self.base + here.trailing_zeros() as usize;
            }
            if self.lf != 0 {
                let end = self.base + self.lf.trailing_zeros() as usize;
                self.lf &= self.lf - 1;
                self.colon &= !upto;
                return (end, colon);
            }
            self.base += 64;
            let Some(rest) = self.s.get(self.base..) else { return (self.s.len(), colon) };
            (self.lf, self.colon) = lf_and_colon_masks(rest);
        }
    }
}

/// Hand every header field of `raw` to `each`; lines without a colon are
/// skipped. Returns where the header block ends and where the body starts
/// (after the blank line).
#[inline]
fn scan_fields<'a>(raw: &'a [u8], mut each: impl FnMut(Header<'a>)) -> (usize, usize) {
    let mut lines = Lines::new(raw);
    let mut at = 0;
    loop {
        match raw.get(at..) {
            None | Some([]) => return (raw.len(), raw.len()),
            Some([b'\n', ..]) => return (at, at + 1),
            Some([b'\r', b'\n', ..]) => return (at, at + 2),
            _ => {}
        }
        let (mut end, mut colon) = lines.next_line();
        while let Some(b' ' | b'\t') = raw.get(end + 1) {
            let (e, c) = lines.next_line();
            colon = colon.min(c);
            end = e;
        }
        if let Some(h) = field_at(raw, at, colon, end) {
            each(h);
        }
        at = end + 1;
    }
}

/// The field in `s[from..end]` with its first colon at `colon`, if any.
#[inline(always)]
fn field_at(s: &[u8], from: usize, colon: usize, end: usize) -> Option<Header<'_>> {
    // `trim` also takes the CR before the final LF off the value.
    let value = trim(s.get(colon.checked_add(1)?..end)?);
    Some(Header { name: trim_end(s.get(from..colon)?), value })
}

/// Collect the common fields of `raw` and return its body. Fills `f` in
/// place: it is large enough for copies to show up in profiles.
fn read_fields<'a>(raw: &'a [u8], f: &mut Fields<'a>) -> &'a [u8] {
    let (_, body) = scan_fields(raw, |h| f.set(h));
    raw.get(body..).unwrap_or_default()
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
        let mut lines = Lines::new(s);
        let (mut end, mut colon) = lines.next_line();
        while let Some(b' ' | b'\t') = s.get(end + 1) {
            let (e, c) = lines.next_line();
            colon = colon.min(c);
            end = e;
        }
        self.rest = s.get(end + 1..).unwrap_or_default();
        Some(field_at(s, 0, colon, end).ok_or(ParseError::MalformedHeader))
    }
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn trim(s: &[u8]) -> &[u8] {
    trim_end(trim_start(s))
}

#[inline]
fn trim_start(mut s: &[u8]) -> &[u8] {
    while let [c, tail @ ..] = s {
        if !is_ws(*c) {
            break;
        }
        s = tail;
    }
    s
}

#[inline]
fn trim_end(mut s: &[u8]) -> &[u8] {
    while let [head @ .., c] = s {
        if !is_ws(*c) {
            break;
        }
        s = head;
    }
    s
}

/// A parsed `Content-Type` (or `Content-Disposition`) value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentType<'a> {
    /// `type/subtype` (or the disposition), as written.
    pub value: &'a [u8],
    params: &'a [u8],
}

impl<'a> ContentType<'a> {
    #[inline]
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
        self.value.len() > 10 && self.value.get(..10).is_some_and(|p| is_name(p, b"multipart/"))
    }

    /// A parameter's value with surrounding quotes removed (escapes are
    /// kept as written).
    pub fn param(&self, name: &str) -> Option<&'a [u8]> {
        self.params().find(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes())).map(|(_, v)| v)
    }

    /// The parameters in order.
    #[inline]
    fn params(&self) -> Params<'a> {
        Params { rest: self.params }
    }
}

/// Iterator over `name=value` parameters, quotes removed.
struct Params<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Params<'a> {
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let r = self.rest;
        let Some(eq) = find_byte(b'=', r) else {
            self.rest = &[];
            return None;
        };
        let key = trim(r.get(..eq).unwrap_or_default());
        let after = trim_start(r.get(eq + 1..).unwrap_or_default());
        let (val, tail) = if let Some(inner) = after.strip_prefix(b"\"") {
            let end = quoted_end(inner);
            (inner.get(..end).unwrap_or_default(), inner.get(end + 1..).unwrap_or_default())
        } else {
            let end = find_byte(b';', after).unwrap_or(after.len());
            (trim_end(after.get(..end).unwrap_or_default()), after.get(end..).unwrap_or_default())
        };
        self.rest = find_byte(b';', tail).map_or(&[][..], |j| tail.get(j + 1..).unwrap_or_default());
        Some((key, val))
    }
}

/// Length of a quoted string's content: up to the first unescaped quote.
fn quoted_end(s: &[u8]) -> usize {
    let mut esc = false;
    for (i, &c) in s.iter().enumerate() {
        if esc {
            esc = false;
        } else if c == b'\\' {
            esc = true;
        } else if c == b'"' {
            return i;
        }
    }
    s.len()
}

/// Body transfer encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Base64,
    QuotedPrintable,
    Identity,
}

impl Encoding {
    fn decode(self, body: &[u8], out: &mut Vec<u8>) -> Result<(), ParseError> {
        match self {
            Encoding::Base64 => base64_decode(body, out).map_err(ParseError::Decode),
            Encoding::QuotedPrintable => {
                qp_decode(body, out);
                Ok(())
            }
            Encoding::Identity => {
                out.extend_from_slice(body);
                Ok(())
            }
        }
    }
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
        encoding_of(self.header("content-transfer-encoding")).decode(self.body, out)
    }

    /// The parts of a multipart body. Empty for other types.
    pub fn parts(&self) -> Parts<'a> {
        Parts::of(self.content_type(), self.body)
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
    let name = FileName::find(disp, ct);
    name.write(out, scratch, scratch2);
    !matches!(name, FileName::None)
}

/// Where a part's file name is, still encoded.
#[derive(Clone, Copy)]
enum FileName<'a> {
    None,
    /// `filename*=` (RFC 2231).
    Extended(&'a [u8]),
    /// `filename=` or `name=`, possibly with encoded-words.
    Plain(&'a [u8]),
}

impl<'a> FileName<'a> {
    #[inline]
    fn find(disp: Option<ContentType<'a>>, ct: ContentType<'a>) -> FileName<'a> {
        let mut plain = None;
        if let Some(d) = disp {
            for (k, v) in d.params() {
                match k.len() {
                    9 if k.eq_ignore_ascii_case(b"filename*") => return FileName::Extended(v),
                    8 if plain.is_none() && is_name(k, b"filename") => plain = Some(v),
                    _ => {}
                }
            }
        }
        if plain.is_none() && !ct.params.is_empty() {
            plain = ct.param("name");
        }
        plain.map_or(FileName::None, FileName::Plain)
    }

    /// Append the decoded name. An extended one may not be valid UTF-8.
    fn write(self, out: &mut Vec<u8>, scratch: &mut Vec<u8>, scratch2: &mut Vec<u8>) {
        match self {
            FileName::None => {}
            FileName::Extended(v) => rfc2231_decode(v, out),
            FileName::Plain(v) => {
                unescape_into(v, scratch);
                words::decode_header(scratch, out, scratch2);
            }
        }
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
    fn of(ct: ContentType<'a>, body: &'a [u8]) -> Parts<'a> {
        let boundary = if ct.is_multipart() { ct.param("boundary").unwrap_or_default() } else { &[] };
        if boundary.is_empty() || boundary.len() > 200 {
            return Parts { rest: &[], boundary: &[], started: true };
        }
        Parts { rest: body, boundary, started: false }
    }

    /// Position of the next delimiter line (`--boundary` at a line start)
    /// in `s`, returning (start of the CRLF before it or of the line, end of
    /// the boundary text).
    fn next_delim(&self, s: &[u8]) -> Option<(usize, usize)> {
        let here = |at: usize| s.get(at..).is_some_and(|t| t.starts_with(self.boundary));
        if s.starts_with(b"--") && here(2) {
            return Some((0, 2 + self.boundary.len()));
        }
        let mut from = 0;
        loop {
            let lf = from + find_lf_dashes(s.get(from..)?)?;
            if here(lf + 3) {
                let start = if lf >= 1 && s.get(lf - 1) == Some(&b'\r') { lf - 1 } else { lf };
                return Some((start, lf + 3 + self.boundary.len()));
            }
            from = lf + 1;
        }
    }

    /// The next part, not yet split into headers and body.
    fn next_raw(&mut self) -> Option<&'a [u8]> {
        if !self.started {
            self.started = true;
            let (_, end) = self.next_delim(self.rest)?;
            self.after_delim(end);
        }
        let s = self.rest;
        if s.is_empty() {
            return None;
        }
        match self.next_delim(s) {
            Some((start, end)) => {
                self.after_delim(end);
                s.get(..start)
            }
            None => {
                // No closing delimiter: the rest is the last part.
                self.rest = &[];
                Some(s)
            }
        }
    }

    /// Move past a delimiter line whose boundary text ends at `end`.
    fn after_delim(&mut self, end: usize) {
        let tail = self.rest.get(end..).unwrap_or_default();
        self.rest = if tail.starts_with(b"--") { &[] } else { tail.get(line(tail).0..).unwrap_or_default() };
    }
}

impl<'a> Iterator for Parts<'a> {
    type Item = Message<'a>;

    fn next(&mut self) -> Option<Message<'a>> {
        self.next_raw().map(split)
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
    /// Every decoded string, back to back; the ranges below point here.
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
    to: Vec<NameAndEmail>,
    cc: Vec<NameAndEmail>,
    body_text: Option<Range<usize>>,
    body_html: Option<Range<usize>>,
    attachments: Vec<AttachmentRange>,
}

fn str_of<'a>(buf: &'a [u8], r: &Range<usize>) -> &'a str {
    let b = buf.get(r.clone()).unwrap_or_default();
    printable_str(b).unwrap_or_else(|| core::str::from_utf8(b).unwrap_or(""))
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

/// Append `bytes` as UTF-8 without control characters; returns where.
#[inline]
fn push_clean(bytes: &[u8], out: &mut Vec<u8>) -> Range<usize> {
    let start = out.len();
    if !append_plain(bytes, out) {
        push_utf8(bytes, out);
        sanitize_tail(out, start);
    }
    start..out.len()
}

/// Remove CR/LF and control characters: values extracted from untrusted
/// mail must not carry a header break to wherever the caller takes them.
fn sanitize_tail(buf: &mut Vec<u8>, from: usize) {
    if from == buf.len() {
        return;
    }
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

type NameAndEmail = (Range<usize>, Range<usize>);

/// Append the names and addresses of the list `v` to `text` and where they
/// are to `list`.
fn addresses(
    v: &[u8],
    text: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
    unfolded: &mut Vec<u8>,
    list: &mut Vec<NameAndEmail>,
) {
    let s = printable_str(v).or_else(|| {
        // Unfold, then split; names are decoded after splitting (RFC 2047
        // §5: encoded-words may hold commas).
        unfolded.clear();
        unfolded.extend(v.iter().copied().filter(|&c| c != b'\r' && c != b'\n'));
        core::str::from_utf8(unfolded).ok()
    });
    let Some(s) = s else { return };
    addr::parse_list(s).for_each_valid(|a| {
        let n0 = text.len();
        if !a.name.is_empty() {
            a.name_into(text, scratch);
            sanitize_tail(text, n0);
        }
        let e0 = text.len();
        // Usually one short masked copy; otherwise any other text.
        if !append_plain(a.email.as_bytes(), text) {
            text.extend_from_slice(a.email.as_bytes());
        }
        list.push((n0..e0, e0..text.len()));
    });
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
        self.from = 0..0;
        self.subject = 0..0;
        self.reply_to = 0..0;
        check_start(raw)?;
        let mut f = Fields::default();
        let body = read_fields(raw, &mut f);
        self.from = self.decoded(f.from);
        self.subject = self.decoded(f.subject);
        self.reply_to = self.decoded(f.reply_to);
        self.message_id = self.plain(f.message_id);
        self.date = self.plain(f.date);
        if let Some(v) = f.to {
            addresses(v, &mut self.text, &mut self.scratch, &mut self.scratch2, &mut self.to);
        }
        if let Some(v) = f.cc {
            addresses(v, &mut self.text, &mut self.scratch, &mut self.scratch2, &mut self.cc);
        }
        self.walk(body, &f, 0)
    }

    fn decoded(&mut self, v: Option<&[u8]>) -> Range<usize> {
        let start = self.text.len();
        if let Some(v) = v {
            // Printable ASCII is already decoded and holds no controls.
            // (Values are trimmed, so no trailing space to drop.)
            if !append_plain(v, &mut self.text) {
                words::decode_header(v, &mut self.text, &mut self.scratch);
                sanitize_tail(&mut self.text, start);
            }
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

    /// Append a file name, decoded and cleaned.
    fn filename(&mut self, name: FileName<'_>) -> Range<usize> {
        let start = self.text.len();
        match name {
            FileName::None => return start..start,
            // Printable, nothing escaped, no trailing space: as written.
            FileName::Plain(v) if !v.contains(&b'\\') && v.last() != Some(&b' ') && append_plain(v, &mut self.text) => {
                return start..self.text.len();
            }
            _ => {}
        }
        let mut buf = core::mem::take(&mut self.scratch);
        buf.clear();
        name.write(&mut buf, &mut self.scratch2, &mut self.scratch3);
        let r = push_clean(&buf, &mut self.text);
        self.scratch = buf;
        r
    }

    fn walk(&mut self, body: &[u8], f: &Fields<'_>, depth: usize) -> Result<(), ParseError> {
        let ct = f.content_type();
        if ct.is_multipart() {
            if depth >= MAX_DEPTH {
                return Ok(());
            }
            let mut parts = Parts::of(ct, body);
            while let Some(raw) = parts.next_raw() {
                let mut f = Fields::default();
                let body = read_fields(raw, &mut f);
                self.walk(body, &f, depth + 1)?;
            }
            return Ok(());
        }
        let disp = f.disposition();
        let enc = encoding_of(f.encoding);
        let is_attachment = disp.is_some_and(|d| is_name(d.value, b"attachment"));
        let name = FileName::find(disp, ct);
        let has_name = !matches!(name, FileName::None);
        let is_html = is_name(ct.value, b"text/html");
        let is_text = is_html || is_name(ct.value, b"text/plain");
        if !is_attachment && !has_name && is_text {
            let slot_free = if is_html { self.body_html.is_none() } else { self.body_text.is_none() };
            if slot_free {
                let d0 = self.data.len();
                enc.decode(body, &mut self.data)?;
                let r = Some(d0..self.data.len());
                if is_html {
                    self.body_html = r;
                } else {
                    self.body_text = r;
                }
                return Ok(());
            }
        }
        let filename = self.filename(name);
        let content_type = push_clean(ct.value, &mut self.text);
        let cid = f.content_id.unwrap_or_default();
        let cid = cid.strip_prefix(b"<").and_then(|c| c.strip_suffix(b">")).unwrap_or(cid);
        let content_id = push_clean(cid, &mut self.text);
        let d0 = self.data.len();
        enc.decode(body, &mut self.data)?;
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
    fn names_fold_letters_only() {
        assert!(is_name(b"Content-TYPE", b"content-type"));
        assert!(!is_name(b"content\rtype", b"content-type"));
        assert!(!is_name(b"base\x16\x14", b"base64"));
        assert!(!is_name(b"content-typ", b"content-type"));
        // Every single-byte change matches exactly when the std check does.
        for i in 0..12 {
            for c in 0..=255u8 {
                let mut n = *b"content-type";
                n[i] = c;
                assert_eq!(is_name(&n, b"content-type"), n.eq_ignore_ascii_case(b"content-type"));
            }
        }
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
