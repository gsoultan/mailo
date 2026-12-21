//! IMAP4rev1 (RFC 3501) without I/O: command encoding, the response parser,
//! modified UTF-7 mailbox names, SEARCH criteria and sequence sets.
//!
//! The parser borrows from the buffer the response was read into and never
//! allocates; values that need unescaping are copied out on request into a
//! caller-owned buffer. Every function is total: malformed input is an
//! error value, never a panic.

use core::fmt;

/// Most nesting of parenthesised lists accepted in a response.
pub const MAX_DEPTH: usize = 16;

/// A response could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed IMAP response: {}", self.0)
    }
}

impl core::error::Error for ParseError {}

type R<T> = Result<T, ParseError>;

/// A string value from a response: an atom, a quoted string (still
/// escaped) or a literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Str<'a> {
    /// An atom or a literal's bytes, as is.
    Raw(&'a [u8]),
    /// The inside of a quoted string, with `\"` and `\\` escapes.
    Quoted(&'a [u8]),
}

impl<'a> Str<'a> {
    /// Append the value, unescaped, to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        match *self {
            Str::Raw(b) => out.extend_from_slice(b),
            Str::Quoted(b) => {
                let mut esc = false;
                for &c in b {
                    if !esc && c == b'\\' {
                        esc = true;
                        continue;
                    }
                    esc = false;
                    out.push(c);
                }
            }
        }
    }

    /// The bytes, if no unescaping is needed (atoms, literals, and quoted
    /// strings without a backslash).
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match *self {
            Str::Raw(b) => Some(b),
            Str::Quoted(b) => (!b.contains(&b'\\')).then_some(b),
        }
    }

    /// Compare with `s`, ASCII case-insensitively.
    pub fn eq_ignore_case(&self, s: &str) -> bool {
        match self.as_bytes() {
            Some(b) => b.eq_ignore_ascii_case(s.as_bytes()),
            None => {
                let mut v = Vec::new();
                self.write_to(&mut v);
                v.eq_ignore_ascii_case(s.as_bytes())
            }
        }
    }
}

/// OK, NO or BAD (and the untagged PREAUTH and BYE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Success.
    Ok,
    /// Operational failure.
    No,
    /// Protocol error.
    Bad,
    /// Greeting: already authenticated.
    PreAuth,
    /// The server is closing the connection.
    Bye,
}

/// A response code (`[UIDVALIDITY 1]`, `[APPENDUID 1 5]`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code<'a> {
    /// The code's name, such as `UIDVALIDITY`.
    pub name: &'a str,
    /// Its arguments, unparsed (empty if none).
    pub args: &'a [u8],
}

impl Code<'_> {
    /// The `n`th space-separated argument as a number.
    pub fn number(&self, n: usize) -> Option<u64> {
        let s = core::str::from_utf8(self.args).ok()?;
        s.split_ascii_whitespace().nth(n)?.parse().ok()
    }
}

/// A status response's code and text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusText<'a> {
    /// The status.
    pub status: Status,
    /// The response code, if any.
    pub code: Option<Code<'a>>,
    /// Human-readable text.
    pub text: &'a str,
}

/// The data items of one FETCH response that this client reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fetch<'a> {
    /// The message sequence number.
    pub seq: u32,
    /// `UID`.
    pub uid: Option<u32>,
    /// `FLAGS`, the inside of the list (iterate with [`flags`]).
    pub flags: Option<&'a [u8]>,
    /// `RFC822.SIZE`.
    pub size: Option<u64>,
    /// `INTERNALDATE`, as sent.
    pub internal_date: Option<&'a [u8]>,
    /// `BODY[]` (or `RFC822`, `BODY[HEADER]`, any single section): the
    /// message bytes. `None` for NIL.
    pub body: Option<&'a [u8]>,
    /// `MODSEQ` (RFC 7162).
    pub modseq: Option<u64>,
}

/// One untagged response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Untagged<'a> {
    /// `* OK/NO/BAD/PREAUTH/BYE ...`.
    Status(StatusText<'a>),
    /// `* CAPABILITY ...`: the capability words.
    Capability(&'a str),
    /// `* n EXISTS`.
    Exists(u32),
    /// `* n RECENT`.
    Recent(u32),
    /// `* n EXPUNGE`.
    Expunge(u32),
    /// `* n FETCH (...)`.
    Fetch(Fetch<'a>),
    /// `* SEARCH n n n`: the numbers (iterate with [`numbers`]).
    Search(&'a str),
    /// `* LIST (flags) "delim" name` (and LSUB).
    List {
        /// Attribute flags, the inside of the list.
        flags: &'a [u8],
        /// Hierarchy delimiter, if any.
        delimiter: Option<u8>,
        /// The name, in modified UTF-7 (decode with [`decode_mailbox`]).
        name: Str<'a>,
    },
    /// `* FLAGS (...)`.
    Flags(&'a [u8]),
    /// Anything else (ignored).
    Other,
}

/// One complete response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response<'a> {
    /// `tag OK/NO/BAD ...`.
    Tagged {
        /// The command's tag.
        tag: &'a str,
        /// Status, code and text.
        status: StatusText<'a>,
    },
    /// `* ...`.
    Untagged(Untagged<'a>),
    /// `+ ...`: the server wants more (a literal, or a SASL step).
    Continue(&'a str),
}

/// Iterate the numbers of a SEARCH response.
pub fn numbers(s: &str) -> impl Iterator<Item = u32> + '_ {
    s.split_ascii_whitespace().filter_map(|w| w.parse().ok())
}

/// Iterate the flags in a FLAGS list (`\Seen \Answered $Label`).
pub fn flags(list: &[u8]) -> impl Iterator<Item = &str> + '_ {
    core::str::from_utf8(list).unwrap_or("").split_ascii_whitespace()
}

/// If `line` (one line, with its CRLF) ends in a literal announcement
/// `{n}` or `{n+}`, the literal's length.
pub fn literal_len(line: &[u8]) -> Result<Option<u64>, ParseError> {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    let l = l.strip_suffix(b"\r").unwrap_or(l);
    let Some(l) = l.strip_suffix(b"}") else { return Ok(None) };
    let Some(open) = l.iter().rposition(|&c| c == b'{') else { return Ok(None) };
    let digits = l.get(open + 1..).unwrap_or_default();
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(ParseError("bad literal length"));
    }
    let n = digits.iter().fold(0u64, |n, &d| n.saturating_mul(10).saturating_add(u64::from(d - b'0')));
    Ok(Some(n))
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, c: u8, what: &'static str) -> R<()> {
        if self.eat(c) { Ok(()) } else { Err(ParseError(what)) }
    }
    fn sp(&mut self) -> R<()> {
        self.expect(b' ', "expected a space")
    }
    fn rest(&self) -> &'a [u8] {
        self.b.get(self.i..).unwrap_or_default()
    }
    /// Characters up to (not including) a space, `(`, `)` or CRLF.
    fn atom(&mut self) -> R<&'a [u8]> {
        let rest = self.rest();
        let n = rest.iter().position(|&c| matches!(c, b' ' | b'(' | b')' | b'\r' | b'\n')).unwrap_or(rest.len());
        if n == 0 {
            return Err(ParseError("expected an atom"));
        }
        self.i += n;
        Ok(rest.get(..n).unwrap_or_default())
    }
    fn atom_str(&mut self) -> R<&'a str> {
        core::str::from_utf8(self.atom()?).map_err(|_| ParseError("atom is not UTF-8"))
    }
    fn number(&mut self) -> R<u64> {
        let rest = self.rest();
        let n = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 || n > 19 {
            return Err(ParseError("expected a number"));
        }
        self.i += n;
        Ok(rest.iter().take(n).fold(0u64, |a, &d| a * 10 + u64::from(d - b'0')))
    }
    fn number32(&mut self) -> R<u32> {
        u32::try_from(self.number()?).map_err(|_| ParseError("number too large"))
    }
    /// A quoted string or literal (or an atom, for astring).
    fn string(&mut self, atom_ok: bool) -> R<Str<'a>> {
        match self.peek() {
            Some(b'"') => {
                self.i += 1;
                let start = self.i;
                let mut esc = false;
                loop {
                    let c = self.peek().ok_or(ParseError("unterminated quoted string"))?;
                    self.i += 1;
                    match c {
                        b'\r' | b'\n' => return Err(ParseError("line break in a quoted string")),
                        b'\\' if !esc => esc = true,
                        b'"' if !esc => break,
                        _ => esc = false,
                    }
                }
                Ok(Str::Quoted(self.b.get(start..self.i - 1).unwrap_or_default()))
            }
            Some(b'{') => {
                let close = self.rest().iter().position(|&c| c == b'}').ok_or(ParseError("bad literal"))?;
                let digits = self.rest().get(1..close).unwrap_or_default();
                let digits = digits.strip_suffix(b"+").unwrap_or(digits);
                if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
                    return Err(ParseError("bad literal length"));
                }
                let n = digits.iter().fold(0usize, |n, &d| n.saturating_mul(10).saturating_add(usize::from(d - b'0')));
                self.i += close + 1;
                if !(self.eat(b'\r') && self.eat(b'\n')) && !self.eat(b'\n') {
                    return Err(ParseError("literal length not followed by CRLF"));
                }
                let start = self.i;
                let end = start.checked_add(n).filter(|&e| e <= self.b.len()).ok_or(ParseError("literal cut short"))?;
                self.i = end;
                Ok(Str::Raw(self.b.get(start..end).unwrap_or_default()))
            }
            _ if atom_ok => Ok(Str::Raw(self.atom()?)),
            _ => Err(ParseError("expected a string")),
        }
    }
    /// nstring: NIL or a string.
    fn nstring(&mut self) -> R<Option<Str<'a>>> {
        if self.rest().get(..3).is_some_and(|w| w.eq_ignore_ascii_case(b"NIL"))
            && !self.rest().get(3).is_some_and(|c| c.is_ascii_alphanumeric())
        {
            self.i += 3;
            return Ok(None);
        }
        self.string(false).map(Some)
    }
    /// A parenthesised list: returns its inside.
    fn list(&mut self) -> R<&'a [u8]> {
        self.expect(b'(', "expected '('")?;
        let start = self.i;
        self.skip_list_body(1)?;
        Ok(self.b.get(start..self.i - 1).unwrap_or_default())
    }
    /// Skip to the `)` closing a list opened before the call.
    fn skip_list_body(&mut self, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(ParseError("lists nested too deeply"));
        }
        loop {
            match self.peek() {
                None => return Err(ParseError("unterminated list")),
                Some(b')') => {
                    self.i += 1;
                    return Ok(());
                }
                Some(b' ') => self.i += 1,
                _ => self.skip_value(depth)?,
            }
        }
    }
    /// Skip any one value.
    fn skip_value(&mut self, depth: usize) -> R<()> {
        match self.peek() {
            Some(b'(') => {
                self.i += 1;
                self.skip_list_body(depth + 1)
            }
            Some(b'"' | b'{') => self.string(false).map(|_| ()),
            Some(b'\r' | b'\n') | None => Err(ParseError("value expected")),
            _ => {
                // An atom, possibly with a section `[...]` holding spaces
                // (`BODY[HEADER.FIELDS (A B)]`).
                let rest = self.rest();
                let mut n = 0usize;
                let mut bracket = 0usize;
                while let Some(&c) = rest.get(n) {
                    match c {
                        b'[' => bracket += 1,
                        b']' => bracket = bracket.saturating_sub(1),
                        b' ' | b'(' | b')' if bracket == 0 => break,
                        b'\r' | b'\n' => break,
                        _ => {}
                    }
                    n += 1;
                }
                if n == 0 {
                    return Err(ParseError("value expected"));
                }
                self.i += n;
                Ok(())
            }
        }
    }
    /// The text after a status: optional `[code]` then text to CRLF.
    fn status_text(&mut self, status: Status) -> R<StatusText<'a>> {
        // The space before the text is optional when there is no text.
        let _ = self.eat(b' ');
        let mut code = None;
        if self.eat(b'[') {
            let rest = self.rest();
            let close = rest.iter().position(|&c| c == b']').ok_or(ParseError("unterminated response code"))?;
            let inner = rest.get(..close).unwrap_or_default();
            let (name, args) = match inner.iter().position(|&c| c == b' ') {
                Some(s) => (inner.get(..s).unwrap_or_default(), inner.get(s + 1..).unwrap_or_default()),
                None => (inner, &[][..]),
            };
            let name = core::str::from_utf8(name).map_err(|_| ParseError("response code is not UTF-8"))?;
            code = Some(Code { name, args });
            self.i += close + 1;
            let _ = self.eat(b' ');
        }
        let text = self.line_rest();
        Ok(StatusText { status, code, text })
    }
    fn line_rest(&mut self) -> &'a str {
        let rest = self.rest();
        let n = rest.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(rest.len());
        self.i += n;
        core::str::from_utf8(rest.get(..n).unwrap_or_default()).unwrap_or("(response text is not UTF-8)")
    }
}

fn status_word(w: &[u8]) -> Option<Status> {
    Some(match () {
        _ if w.eq_ignore_ascii_case(b"OK") => Status::Ok,
        _ if w.eq_ignore_ascii_case(b"NO") => Status::No,
        _ if w.eq_ignore_ascii_case(b"BAD") => Status::Bad,
        _ if w.eq_ignore_ascii_case(b"PREAUTH") => Status::PreAuth,
        _ if w.eq_ignore_ascii_case(b"BYE") => Status::Bye,
        _ => return None,
    })
}

/// Parse one complete response: its line, with any literals inline (as
/// read: `{n}` CRLF then the n bytes), up to and including the final CRLF.
pub fn parse(buf: &[u8]) -> Result<Response<'_>, ParseError> {
    let mut p = P { b: buf, i: 0 };
    if p.eat(b'+') {
        let _ = p.eat(b' ');
        return Ok(Response::Continue(p.line_rest()));
    }
    if p.eat(b'*') {
        p.sp()?;
        return untagged(&mut p).map(Response::Untagged);
    }
    let tag = p.atom_str()?;
    p.sp()?;
    let w = p.atom()?;
    let status = status_word(w).filter(|s| matches!(s, Status::Ok | Status::No | Status::Bad));
    let status = status.ok_or(ParseError("tagged response without OK, NO or BAD"))?;
    Ok(Response::Tagged { tag, status: p.status_text(status)? })
}

fn untagged<'a>(p: &mut P<'a>) -> R<Untagged<'a>> {
    if p.peek().is_some_and(|c| c.is_ascii_digit()) {
        let n = p.number32()?;
        p.sp()?;
        let w = p.atom()?;
        return Ok(match () {
            _ if w.eq_ignore_ascii_case(b"EXISTS") => Untagged::Exists(n),
            _ if w.eq_ignore_ascii_case(b"RECENT") => Untagged::Recent(n),
            _ if w.eq_ignore_ascii_case(b"EXPUNGE") => Untagged::Expunge(n),
            _ if w.eq_ignore_ascii_case(b"FETCH") => {
                p.sp()?;
                Untagged::Fetch(fetch(p, n)?)
            }
            _ => Untagged::Other,
        });
    }
    let w = p.atom()?;
    if let Some(s) = status_word(w) {
        return Ok(Untagged::Status(p.status_text(s)?));
    }
    Ok(match () {
        _ if w.eq_ignore_ascii_case(b"CAPABILITY") => {
            let _ = p.eat(b' ');
            Untagged::Capability(p.line_rest())
        }
        _ if w.eq_ignore_ascii_case(b"SEARCH") => {
            let _ = p.eat(b' ');
            Untagged::Search(p.line_rest())
        }
        _ if w.eq_ignore_ascii_case(b"FLAGS") => {
            p.sp()?;
            Untagged::Flags(p.list()?)
        }
        _ if w.eq_ignore_ascii_case(b"LIST") || w.eq_ignore_ascii_case(b"LSUB") => {
            p.sp()?;
            let flags = p.list()?;
            p.sp()?;
            let delimiter = match p.nstring()? {
                None => None,
                Some(s) => {
                    let mut d = [0u8; 2];
                    let b = s.as_bytes().unwrap_or(&d[..0]);
                    // `"\\"` (escaped backslash) is the one escaped delimiter.
                    let c = match b {
                        [c] => *c,
                        [b'\\', c] => *c,
                        _ => {
                            d[0] = b'/';
                            d[0]
                        }
                    };
                    Some(c)
                }
            };
            p.sp()?;
            let name = p.string(true)?;
            Untagged::List { flags, delimiter, name }
        }
        _ => Untagged::Other,
    })
}

fn fetch<'a>(p: &mut P<'a>, seq: u32) -> R<Fetch<'a>> {
    let mut f = Fetch { seq, ..Fetch::default() };
    p.expect(b'(', "FETCH data must be a list")?;
    loop {
        match p.peek() {
            Some(b')') => {
                p.i += 1;
                return Ok(f);
            }
            Some(b' ') => p.i += 1,
            None => return Err(ParseError("unterminated FETCH data")),
            _ => {
                let start = p.i;
                p.skip_value(1)?;
                let name = p.b.get(start..p.i).unwrap_or_default();
                p.sp()?;
                let up = |s: &[u8]| name.eq_ignore_ascii_case(s);
                if up(b"UID") {
                    f.uid = Some(p.number32()?);
                } else if up(b"FLAGS") {
                    f.flags = Some(p.list()?);
                } else if up(b"RFC822.SIZE") {
                    f.size = Some(p.number()?);
                } else if up(b"MODSEQ") {
                    p.expect(b'(', "MODSEQ must be a list")?;
                    f.modseq = Some(p.number()?);
                    p.expect(b')', "MODSEQ must be a list")?;
                } else if up(b"INTERNALDATE") {
                    f.internal_date = p.nstring()?.and_then(|s| s.as_bytes());
                } else if is_body_item(name) {
                    f.body = match p.nstring()? {
                        // A body in a quoted string with escapes is
                        // unusual; keep it raw rather than allocate.
                        Some(Str::Raw(b) | Str::Quoted(b)) => Some(b),
                        None => None,
                    };
                } else {
                    p.skip_value(1)?;
                }
            }
        }
    }
}

/// `BODY[...]`, `BODY[...]<n>`, `BINARY[...]`, `RFC822`, `RFC822.HEADER`,
/// `RFC822.TEXT`: items whose value is message bytes. (`BODY` alone and
/// `BODYSTRUCTURE` are structures, skipped.)
fn is_body_item(name: &[u8]) -> bool {
    let starts = |p: &[u8]| name.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    starts(b"BODY[")
        || starts(b"BINARY[")
        || name.eq_ignore_ascii_case(b"RFC822")
        || name.eq_ignore_ascii_case(b"RFC822.HEADER")
        || name.eq_ignore_ascii_case(b"RFC822.TEXT")
}

// ---- Encoding ----------------------------------------------------------

/// How a string argument must be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// As an atom.
    Atom,
    /// As a quoted string.
    Quoted,
    /// As a literal: CR, LF, NUL or 8-bit bytes (without UTF8=ACCEPT).
    Literal,
}

/// The form `s` needs.
pub fn form(s: &[u8], utf8: bool) -> Form {
    if s.is_empty() {
        return Form::Quoted;
    }
    let mut f = Form::Atom;
    for &c in s {
        match c {
            0 | b'\r' | b'\n' => return Form::Literal,
            0x80.. if !utf8 => return Form::Literal,
            0x80.. => f = Form::Quoted,
            b'(' | b')' | b'{' | b' ' | b'%' | b'*' | b'"' | b'\\' | b']' | 0x01..=0x1f | 0x7f => f = Form::Quoted,
            _ => {}
        }
    }
    f
}

/// Append `s` as an atom or quoted string. Returns `false`, writing
/// nothing, if it needs a literal (see [`form`]).
pub fn push_string(out: &mut Vec<u8>, s: &[u8], utf8: bool) -> bool {
    match form(s, utf8) {
        Form::Atom => out.extend_from_slice(s),
        Form::Quoted => {
            out.push(b'"');
            for &c in s {
                if c == b'"' || c == b'\\' {
                    out.push(b'\\');
                }
                out.push(c);
            }
            out.push(b'"');
        }
        Form::Literal => return false,
    }
    true
}

/// Append a decimal number.
pub fn push_num(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    let mut n = v;
    while let Some(d) = i.checked_sub(1).and_then(|j| buf.get_mut(j)) {
        *d = b'0' + (n % 10) as u8;
        i -= 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(i..).unwrap_or_default());
}

/// Append a sequence set for `ids`, compressed into ranges (`1:5,9,12:13`).
/// `ids` should be sorted for the best compression; any order is correct.
/// Writes `*`... never: an empty `ids` writes nothing.
pub fn push_set(out: &mut Vec<u8>, ids: &[u32]) {
    let mut it = ids.iter().copied().peekable();
    let mut first = true;
    while let Some(start) = it.next() {
        let mut end = start;
        while it.peek() == Some(&end.wrapping_add(1)) && end != u32::MAX {
            end += 1;
            it.next();
        }
        if !first {
            out.push(b',');
        }
        first = false;
        push_num(out, u64::from(start));
        if end != start {
            out.push(b':');
            push_num(out, u64::from(end));
        }
    }
}

/// Append an IMAP date (`1-Feb-2024`) for a Unix time.
pub fn push_date(out: &mut Vec<u8>, unix: i64) {
    const MONTHS: [&[u8]; 12] =
        [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];
    let dt = mailo_time::from_unix(unix);
    push_num(out, u64::from(dt.day));
    out.push(b'-');
    out.extend_from_slice(MONTHS.get(usize::from(dt.month.saturating_sub(1))).copied().unwrap_or(b"Jan"));
    out.push(b'-');
    push_num(out, u64::try_from(dt.year).unwrap_or(1970));
}

// ---- Modified UTF-7 (RFC 3501 §5.1.3) ------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Append `name` (UTF-8) to `out` in modified UTF-7.
pub fn encode_mailbox(name: &str, out: &mut Vec<u8>) {
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if (' '..='~').contains(&c) {
            out.push(c as u8);
            if c == '&' {
                out.push(b'-');
            }
            continue;
        }
        // A run of non-printable characters, as UTF-16 in modified base64.
        out.push(b'&');
        let (mut acc, mut bits) = (0u32, 0u32);
        let mut push16 = |u: u16, out: &mut Vec<u8>| {
            acc = (acc << 16) | u32::from(u);
            bits += 16;
            while bits >= 6 {
                bits -= 6;
                out.push(B64.get(((acc >> bits) & 63) as usize).copied().unwrap_or(b'A'));
            }
        };
        let mut cur = Some(c);
        while let Some(ch) = cur {
            let mut units = [0u16; 2];
            for u in ch.encode_utf16(&mut units) {
                push16(*u, out);
            }
            cur = chars.next_if(|n| !(' '..='~').contains(n));
        }
        if bits > 0 {
            out.push(B64.get(((acc << (6 - bits)) & 63) as usize).copied().unwrap_or(b'A'));
        }
        out.push(b'-');
    }
}

/// Decode a modified UTF-7 mailbox name to UTF-8, appending to `out`.
/// Names that are not valid modified UTF-7 are copied as sent (servers
/// with UTF8=ACCEPT send UTF-8 directly).
pub fn decode_mailbox(name: &[u8], out: &mut String) {
    let start = out.len();
    if decode_utf7(name, out).is_none() {
        out.truncate(start);
        out.push_str(&String::from_utf8_lossy(name));
    }
}

fn decode_utf7(name: &[u8], out: &mut String) -> Option<()> {
    let mut i = 0usize;
    while let Some(&c) = name.get(i) {
        i += 1;
        if c != b'&' {
            if !(0x20..0x7f).contains(&c) {
                return None;
            }
            out.push(char::from(c));
            continue;
        }
        let rest = name.get(i..)?;
        let end = rest.iter().position(|&c| c == b'-')?;
        i += end + 1;
        let run = rest.get(..end)?;
        if run.is_empty() {
            out.push('&');
            continue;
        }
        let (mut acc, mut bits) = (0u32, 0u32);
        let mut units = Vec::with_capacity(run.len() * 6 / 16);
        for &b in run {
            let v = B64.iter().position(|&x| x == b)? as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 16 {
                bits -= 16;
                units.push(((acc >> bits) & 0xffff) as u16);
            }
        }
        for ch in char::decode_utf16(units) {
            out.push(ch.ok()?);
        }
    }
    Some(())
}

// ---- SEARCH --------------------------------------------------------------

/// SEARCH criteria (all must match). Build with struct update syntax.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Search<'a> {
    /// `FROM` contains.
    pub from: Option<&'a str>,
    /// `TO` contains.
    pub to: Option<&'a str>,
    /// `SUBJECT` contains.
    pub subject: Option<&'a str>,
    /// `HEADER Message-ID` contains.
    pub message_id: Option<&'a str>,
    /// `SINCE` (internal date, on or after this day; Unix time).
    pub since: Option<i64>,
    /// `BEFORE` (internal date, before this day; Unix time).
    pub before: Option<i64>,
    /// `UNSEEN`.
    pub unseen: bool,
    /// `UID n:*`: only messages with this UID or higher.
    pub uid_from: Option<u32>,
}

/// Why a command could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeError(pub &'static str);

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for EncodeError {}

/// Append the criteria (after `UID SEARCH `), writing each search string
/// with `string` (which may send it as a literal). Search strings may not
/// hold CR, LF or NUL. Adds `CHARSET UTF-8` when a string is not ASCII.
pub fn push_search(
    out: &mut Vec<u8>,
    s: &Search<'_>,
    mut string: impl FnMut(&mut Vec<u8>, &[u8]),
) -> Result<(), EncodeError> {
    let strs = [s.from, s.to, s.subject, s.message_id];
    if strs.iter().flatten().any(|v| v.bytes().any(|c| matches!(c, 0 | b'\r' | b'\n'))) {
        return Err(EncodeError("search text may not contain CR, LF or NUL"));
    }
    if strs.iter().flatten().any(|v| !v.is_ascii()) {
        out.extend_from_slice(b"CHARSET UTF-8 ");
    }
    let start = out.len();
    let key = |out: &mut Vec<u8>, k: &[u8]| {
        if out.len() > start {
            out.push(b' ');
        }
        out.extend_from_slice(k);
    };
    for (k, v) in
        [(&b"FROM "[..], s.from), (b"TO ", s.to), (b"SUBJECT ", s.subject), (b"HEADER Message-ID ", s.message_id)]
    {
        if let Some(v) = v {
            key(out, k);
            string(out, v.as_bytes());
        }
    }
    if let Some(t) = s.since {
        key(out, b"SINCE ");
        push_date(out, t);
    }
    if let Some(t) = s.before {
        key(out, b"BEFORE ");
        push_date(out, t);
    }
    if s.unseen {
        key(out, b"UNSEEN");
    }
    if let Some(u) = s.uid_from {
        key(out, b"UID ");
        push_num(out, u64::from(u));
        out.extend_from_slice(b":*");
    }
    if out.len() == start {
        out.extend_from_slice(b"ALL");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;

    #[test]
    fn tagged_and_status() {
        let r = parse(b"A1 OK [UIDVALIDITY 42] SELECT done\r\n").unwrap();
        let Response::Tagged { tag, status } = r else { panic!() };
        assert_eq!(tag, "A1");
        assert_eq!(status.status, Status::Ok);
        let c = status.code.unwrap();
        assert_eq!((c.name, c.number(0)), ("UIDVALIDITY", Some(42)));
        assert_eq!(status.text, "SELECT done");
        let Response::Tagged { status, .. } = parse(b"A2 NO [APPENDUID 9 77] ok\r\n").unwrap() else { panic!() };
        assert_eq!(status.code.unwrap().number(1), Some(77));
        assert_eq!(parse(b"+ go ahead\r\n").unwrap(), Response::Continue("go ahead"));
        assert_eq!(parse(b"+\r\n").unwrap(), Response::Continue(""));
        assert!(parse(b"A3 MAYBE\r\n").is_err());
        let Response::Untagged(Untagged::Status(s)) = parse(b"* BYE logging out\r\n").unwrap() else { panic!() };
        assert_eq!(s.status, Status::Bye);
        let Response::Untagged(Untagged::Status(s)) = parse(b"* OK [UIDNEXT 5]\r\n").unwrap() else { panic!() };
        assert_eq!(s.code.unwrap().number(0), Some(5));
    }

    #[test]
    fn untagged() {
        assert_eq!(parse(b"* 23 EXISTS\r\n").unwrap(), Response::Untagged(Untagged::Exists(23)));
        assert_eq!(parse(b"* 3 expunge\r\n").unwrap(), Response::Untagged(Untagged::Expunge(3)));
        let Response::Untagged(Untagged::Capability(c)) = parse(b"* CAPABILITY IMAP4rev1 IDLE MOVE\r\n").unwrap()
        else {
            panic!()
        };
        assert_eq!(c, "IMAP4rev1 IDLE MOVE");
        let Response::Untagged(Untagged::Search(s)) = parse(b"* SEARCH 2 84 882\r\n").unwrap() else { panic!() };
        assert_eq!(numbers(s).collect::<Vec<_>>(), [2, 84, 882]);
        let Response::Untagged(Untagged::Search(s)) = parse(b"* SEARCH\r\n").unwrap() else { panic!() };
        assert_eq!(numbers(s).count(), 0);
        let Response::Untagged(Untagged::List { flags: f, delimiter, name }) =
            parse(b"* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Items\"\r\n").unwrap()
        else {
            panic!()
        };
        assert_eq!(flags(f).collect::<Vec<_>>(), ["\\HasNoChildren", "\\Sent"]);
        assert_eq!(delimiter, Some(b'/'));
        assert_eq!(name, Str::Quoted(b"Sent Items"));
        let Response::Untagged(Untagged::List { delimiter, name, .. }) =
            parse(b"* LIST () NIL {5}\r\nIN\"BX\r\n").unwrap()
        else {
            panic!()
        };
        assert_eq!(delimiter, None);
        assert_eq!(name, Str::Raw(b"IN\"BX"));
        assert_eq!(parse(b"* 1 XYZ\r\n").unwrap(), Response::Untagged(Untagged::Other));
    }

    #[test]
    fn fetch_items() {
        let raw = b"* 12 FETCH (UID 99 FLAGS (\\Seen $Junk) RFC822.SIZE 11 INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 3 1) BODY[HEADER.FIELDS (FROM TO)] {4}\r\nab\r\n BODY[] {12}\r\nhello\r\nworld MODSEQ (7))\r\n";
        let Response::Untagged(Untagged::Fetch(f)) = parse(raw).unwrap() else { panic!() };
        assert_eq!(f.seq, 12);
        assert_eq!(f.uid, Some(99));
        assert_eq!(flags(f.flags.unwrap()).collect::<Vec<_>>(), ["\\Seen", "$Junk"]);
        assert_eq!(f.size, Some(11));
        assert_eq!(f.internal_date, Some(&b"17-Jul-1996 02:44:25 -0700"[..]));
        assert_eq!(f.body, Some(&b"hello\r\nworld"[..]));
        assert_eq!(f.modseq, Some(7));
        let Response::Untagged(Untagged::Fetch(f)) = parse(b"* 1 FETCH (BODY[] NIL UID 4)\r\n").unwrap() else {
            panic!()
        };
        assert_eq!((f.body, f.uid), (None, Some(4)));
        // A literal longer than the buffer is an error, not a panic.
        assert!(parse(b"* 1 FETCH (BODY[] {99}\r\nshort)\r\n").is_err());
        assert!(parse(b"* 1 FETCH (UID 1").is_err());
        let deep = [&b"* 1 FETCH (X "[..], &[b'('; 40], &[b')'; 41], b"\r\n"].concat();
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn literals() {
        assert_eq!(literal_len(b"* 1 FETCH (BODY[] {123}\r\n").unwrap(), Some(123));
        assert_eq!(literal_len(b"A1 APPEND x {5+}\r\n").unwrap(), Some(5));
        assert_eq!(literal_len(b"* OK hi\r\n").unwrap(), None);
        assert_eq!(literal_len(b"* OK {}\r\n"), Err(ParseError("bad literal length")));
    }

    #[test]
    fn encoding() {
        let mut out = Vec::new();
        assert!(push_string(&mut out, b"INBOX", false));
        out.push(b' ');
        assert!(push_string(&mut out, b"a \"b\" \\c", false));
        out.push(b' ');
        assert!(push_string(&mut out, b"", false));
        assert_eq!(out, b"INBOX \"a \\\"b\\\" \\\\c\" \"\"");
        assert!(!push_string(&mut out, b"a\r\nb", true));
        assert!(!push_string(&mut out, "é".as_bytes(), false));
        let mut out = Vec::new();
        push_set(&mut out, &[1, 2, 3, 5, 7, 8, u32::MAX]);
        assert_eq!(out, b"1:3,5,7:8,4294967295");
        let mut out = Vec::new();
        push_date(&mut out, 1_706_745_600); // 2024-02-01
        assert_eq!(out, b"1-Feb-2024");
    }

    #[test]
    fn mailbox_names() {
        for (utf8, enc) in [
            ("INBOX", "INBOX"),
            ("Entwürfe", "Entw&APw-rfe"),
            ("A&B", "A&-B"),
            ("台北", "&U,BTFw-"),
            ("😀 x", "&2D3eAA- x"),
        ] {
            let mut out = Vec::new();
            encode_mailbox(utf8, &mut out);
            assert_eq!(out, enc.as_bytes(), "{utf8}");
            let mut s = String::new();
            decode_mailbox(enc.as_bytes(), &mut s);
            assert_eq!(s, utf8);
        }
        let mut s = String::new();
        decode_mailbox("Gesendete Elemente é".as_bytes(), &mut s);
        assert_eq!(s, "Gesendete Elemente é");
    }

    fn q(out: &mut Vec<u8>, s: &[u8]) {
        assert!(push_string(out, s, true));
    }

    #[test]
    fn search() {
        let mut out = Vec::new();
        push_search(
            &mut out,
            &Search {
                from: Some("a@b.c"),
                subject: Some("hello world"),
                unseen: true,
                since: Some(1_706_745_600),
                uid_from: Some(10),
                ..Search::default()
            },
            q,
        )
        .unwrap();
        assert_eq!(out, b"FROM a@b.c SUBJECT \"hello world\" SINCE 1-Feb-2024 UNSEEN UID 10:*");
        let mut out = Vec::new();
        push_search(&mut out, &Search::default(), q).unwrap();
        assert_eq!(out, b"ALL");
        let mut out = Vec::new();
        push_search(&mut out, &Search { subject: Some("café"), ..Search::default() }, q).unwrap();
        assert_eq!(out, "CHARSET UTF-8 SUBJECT \"café\"".as_bytes());
        assert!(
            push_search(&mut Vec::new(), &Search { from: Some("x\r\nA1 LOGOUT"), ..Search::default() }, q).is_err()
        );
    }
}
