//! Email addresses: parse RFC 5322 mailboxes and address lists into
//! borrowed views, format them for header fields, and validate them.
//!
//! Nothing here allocates except the `Vec` you pass to the formatters.
#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

mod ip;

use alloc::vec::Vec;
use mailo_codec::{Classes, classify, words};

pub use ip::is_public_ip;

/// Why an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddrError {
    /// Nothing but whitespace.
    Empty,
    /// CR, LF, NUL or another control character: a header injection attempt
    /// or corrupt input.
    IllegalChar,
    /// Not of the form `local@domain`, or an unbalanced `<`, `>` or quote.
    Malformed,
    /// Longer than RFC 5321 allows (64 local, 254 total).
    TooLong,
}

impl core::fmt::Display for AddrError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            AddrError::Empty => "address is empty",
            AddrError::IllegalChar => "address contains an illegal character",
            AddrError::Malformed => "address is malformed",
            AddrError::TooLong => "address is too long",
        })
    }
}

impl core::error::Error for AddrError {}

/// A mailbox, borrowed from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address<'a> {
    /// The display name as written, without surrounding whitespace. It may
    /// still be quoted or contain encoded-words; see [`Address::name_into`].
    pub name: &'a str,
    /// `local@domain`.
    pub email: &'a str,
}

impl<'a> Address<'a> {
    /// The domain part of the address.
    pub fn domain(&self) -> &'a str {
        match self.email.rfind('@') {
            Some(i) => self.email.get(i + 1..).unwrap_or(""),
            None => "",
        }
    }

    /// Append the display name as plain UTF-8: quotes removed, escapes
    /// undone, encoded-words decoded.
    pub fn name_into(&self, out: &mut Vec<u8>, scratch: &mut Vec<u8>) {
        let n = self.name.as_bytes();
        if n.is_empty() {
            return;
        }
        if let Some(inner) = n.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")) {
            let mut esc = false;
            for &c in inner {
                if esc || c != b'\\' {
                    out.push(c);
                    esc = false;
                } else {
                    esc = true;
                }
            }
        } else {
            words::decode_header(n, out, scratch);
        }
    }
}

#[inline]
fn is_atext(c: u8) -> bool {
    ATEXT.get(usize::from(c)).copied().unwrap_or(false)
}

/// RFC 5322 `atext`, as a table so the hot loops do one load per byte.
// Built at compile time: an out-of-range index fails the build.
#[allow(clippy::indexing_slicing)]
static ATEXT: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as u8;
        t[i] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            );
        i += 1;
    }
    t
};

#[inline]
fn is_illegal(c: u8) -> bool {
    c < 0x20 && c != b'\t' || c == 0x7f
}

/// Check `local@domain`: atext and dots in the local part (or a quoted
/// local part), letters, digits, hyphens and dots in the domain (or a
/// domain literal), and the RFC 5321 length limits. UTF-8 is allowed
/// (SMTPUTF8).
pub fn check_addr_spec(s: &str) -> Result<(), AddrError> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(AddrError::Empty);
    }
    if b.len() > 254 {
        return Err(AddrError::TooLong);
    }
    if b.iter().any(|&c| is_illegal(c)) {
        return Err(AddrError::IllegalChar);
    }
    let at = b.iter().rposition(|&c| c == b'@').ok_or(AddrError::Malformed)?;
    let (local, domain) = (b.get(..at).unwrap_or_default(), b.get(at + 1..).unwrap_or_default());
    if local.is_empty() || domain.is_empty() {
        return Err(AddrError::Malformed);
    }
    if local.len() > 64 {
        return Err(AddrError::TooLong);
    }
    if let Some(q) = local.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")) {
        let mut esc = false;
        for &c in q {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                return Err(AddrError::Malformed);
            }
        }
        if esc {
            return Err(AddrError::Malformed);
        }
    } else {
        if local.first() == Some(&b'.') || local.last() == Some(&b'.') || local.windows(2).any(|w| w == b"..") {
            return Err(AddrError::Malformed);
        }
        if !local.iter().all(|&c| is_atext(c) || c == b'.' || c >= 0x80) {
            return Err(AddrError::Malformed);
        }
    }
    if domain.first() == Some(&b'[') {
        if domain.last() != Some(&b']') || domain.iter().any(|&c| c == b' ' || c == b'\\') {
            return Err(AddrError::Malformed);
        }
    } else {
        if domain.first() == Some(&b'.') || domain.last() == Some(&b'.') || domain.windows(2).any(|w| w == b"..") {
            return Err(AddrError::Malformed);
        }
        if !domain.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c >= 0x80) {
            return Err(AddrError::Malformed);
        }
    }
    Ok(())
}

/// `local@domain` made only of atext, dots and one `@`: formats to itself.
fn is_bare(s: &[u8]) -> bool {
    let mut at = false;
    for &c in s {
        if c == b'@' {
            if at {
                return false;
            }
            at = true;
        } else if !(is_atext(c) || c == b'.') {
            return false;
        }
    }
    at
}

/// A mailbox recognised from character classes alone: `a@b`, `<a@b>` or
/// `Plain Name <a@b>`, up to 64 bytes. Each field is a single bit marking a
/// position in the text the classes were taken from.
#[derive(Clone, Copy)]
struct Quick {
    /// First character that is not a space.
    first: u64,
    /// The `<`, or 0 for a bare address.
    open: u64,
    /// Length of the text (it ends with the address or its `>`).
    len: usize,
    /// The spaces before `<`.
    spaces: u64,
}

/// Read one mailbox from the first `len` bytes (at most 64) described by
/// `c`. `None` means "not one of the plain forms", not "invalid": the
/// caller falls back to the byte-by-byte parser, which decides. Everything
/// accepted here passes [`check_addr_spec`] too.
///
/// Works on single-bit masks (`x & x.wrapping_neg()`, `x - 1`) rather than
/// bit indices, which keeps slow variable shifts out of the common path.
#[inline(always)]
fn quick(c: &Classes, len: usize) -> Option<Quick> {
    if len == 0 || len > 64 {
        return None;
    }
    let all = u64::MAX >> ((64 - len) & 63);
    let last = all ^ (all >> 1);
    let text = all & !c.space;
    if text & last == 0 {
        return None; // trailing space, or nothing at all
    }
    let first = text & text.wrapping_neg();
    let span = all & !(first - 1);
    let open = c.open & span;

    let (spec, spec_first, spec_last) = if open == 0 {
        (span, first, last)
    } else {
        // Exactly one `<`, and one `>` at the very end.
        let name = (open.wrapping_sub(1)) & span;
        if open & (open - 1) != 0 || c.close & span != last || name & !(c.atext | c.space) != 0 {
            return None;
        }
        (span & !(open | (open - 1) | last), open << 1, last >> 1)
    };

    // local@domain: one `@`, no dot at either end of a part or next to
    // another dot, neither part empty, and only letters, digits, `-` and
    // dots in the domain. (`>` is in no class allowed here.)
    let at = c.at & spec;
    let dots = c.dot & spec;
    let domain = spec & !(at | at.wrapping_sub(1));
    let bad = (at & at.wrapping_sub(1))
        | (spec & !(c.atext | c.dot | c.at))
        | (dots & (spec_first | spec_last | (at >> 1) | (at << 1) | (dots << 1)))
        | (at & (spec_first | spec_last))
        | (domain & !(c.label | c.dot));
    if at == 0 || bad != 0 {
        return None;
    }
    Some(Quick { first, open, len, spaces: c.space & span & open.wrapping_sub(1) })
}

/// [`quick`] for a whole string.
#[inline(always)]
fn quick_str(s: &str) -> Option<Quick> {
    quick(&classify(s.as_bytes()), s.len())
}

/// The first mailbox of a list and its length, if the text up to the first
/// comma is a plain one. (A comma inside `<...>` leaves an unmatched `<`,
/// so that is left to the full scan.)
#[inline(always)]
fn first_quick(list: &str) -> Option<(Quick, usize)> {
    let c = classify(list.as_bytes());
    let len = match c.comma.trailing_zeros() as usize {
        // `quick` refuses a length over 64.
        64 => list.len(),
        i => i,
    };
    Some((quick(&c, len)?, len))
}

impl Quick {
    #[inline]
    fn address<'a>(&self, s: &'a str) -> Option<Address<'a>> {
        let start = self.first.trailing_zeros() as usize;
        if self.open == 0 {
            return Some(Address { name: "", email: s.get(start..self.len)? });
        }
        let open = self.open.trailing_zeros() as usize;
        let name = s.get(start..open)?.trim_end_matches(' ');
        Some(Address { name, email: s.get(open + 1..self.len - 1)? })
    }

    /// The text [`format_into`] writes, if it can be copied as it stands.
    #[inline]
    fn text<'a>(&self, s: &'a str) -> Option<&'a str> {
        if self.open == self.first {
            // `<a@b>`: the address alone.
            return s.get(self.open.trailing_zeros() as usize + 1..self.len - 1);
        }
        // With a name: single spaces only, one of them before the `<`.
        if self.open != 0 && (self.spaces & (self.open >> 1) == 0 || self.spaces & (self.spaces << 1) != 0) {
            return None;
        }
        s.get(self.first.trailing_zeros() as usize..self.len)
    }
}

fn trim(s: &str) -> &str {
    s.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r' || c == '\n')
}

/// Parse one mailbox: `a@b`, `<a@b>`, `Name <a@b>` or `"Name, Jr." <a@b>`.
/// Folding whitespace around the parts is allowed; a line break inside the
/// address and other control characters are refused.
#[inline]
pub fn parse(input: &str) -> Result<Address<'_>, AddrError> {
    if let Some(a) = quick_str(input).and_then(|q| q.address(input)) {
        return Ok(a);
    }
    parse_any(input)
}

/// [`parse`] byte by byte, for every form.
fn parse_any(input: &str) -> Result<Address<'_>, AddrError> {
    let s = trim(input);
    if s.is_empty() {
        return Err(AddrError::Empty);
    }
    let b = s.as_bytes();
    if is_bare(b) {
        return check_addr_spec(s).map(|()| Address { name: "", email: s });
    }
    if b.iter().any(|&c| is_illegal(c) && c != b'\r' && c != b'\n') {
        return Err(AddrError::IllegalChar);
    }
    if b.last() == Some(&b'>') {
        // Find the `<` that opens the angle-addr, outside quotes.
        let mut in_q = false;
        let mut esc = false;
        let mut open = None;
        for (i, &c) in b.iter().enumerate() {
            if esc {
                esc = false;
                continue;
            }
            match c {
                b'\\' if in_q => esc = true,
                b'"' => in_q = !in_q,
                b'<' if !in_q => open = Some(i),
                _ => {}
            }
        }
        let open = open.ok_or(AddrError::Malformed)?;
        let email = trim(s.get(open + 1..s.len() - 1).ok_or(AddrError::Malformed)?);
        let name = trim(s.get(..open).ok_or(AddrError::Malformed)?);
        if email.bytes().any(|c| c == b'\r' || c == b'\n') {
            return Err(AddrError::IllegalChar);
        }
        check_addr_spec(email)?;
        if name.starts_with('"') && !(name.len() >= 2 && name.ends_with('"')) {
            return Err(AddrError::Malformed);
        }
        return Ok(Address { name, email });
    }
    if b.iter().any(|&c| c == b'\r' || c == b'\n') {
        return Err(AddrError::IllegalChar);
    }
    check_addr_spec(s).map(|()| Address { name: "", email: s })
}

/// Iterator over the mailboxes of an address list (`To:`, `Cc:`). Commas
/// inside quotes, angle brackets and comments don't split. Empty entries
/// are skipped; group syntax (`team: a@b, c@d;`) yields its members.
#[derive(Debug, Clone)]
pub struct AddressList<'a> {
    rest: &'a str,
}

/// Iterate the mailboxes in `list`.
pub fn parse_list(list: &str) -> AddressList<'_> {
    AddressList { rest: list }
}

impl<'a> Iterator for AddressList<'a> {
    type Item = Result<Address<'a>, AddrError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self.next_quick() {
            Some(a) => Some(Ok(a)),
            None => self.next_any(),
        }
    }
}

impl<'a> AddressList<'a> {
    /// Call `f` with every valid mailbox; the rest are skipped. The same as
    /// looping over the iterator and ignoring errors, but quicker.
    #[inline]
    pub fn for_each_valid(mut self, mut f: impl FnMut(Address<'a>)) {
        // Held in a local, so the plain case never goes through memory.
        let mut rest = self.rest;
        while !rest.is_empty() {
            if let Some((q, len)) = first_quick(rest) {
                if let Some(a) = q.address(rest) {
                    f(a);
                }
                rest = rest.get(len + 1..).unwrap_or("");
                continue;
            }
            self.rest = rest;
            match self.next_any() {
                Some(Ok(a)) => f(a),
                Some(Err(_)) => {}
                None => return,
            }
            rest = self.rest;
        }
    }

    #[inline]
    fn next_quick(&mut self) -> Option<Address<'a>> {
        let (q, len) = first_quick(self.rest)?;
        let a = q.address(self.rest)?;
        self.rest = self.rest.get(len + 1..).unwrap_or("");
        Some(a)
    }

    fn next_any(&mut self) -> Option<Result<Address<'a>, AddrError>> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let b = self.rest.as_bytes();
            let (mut in_q, mut esc, mut angle, mut paren) = (false, false, 0u32, 0u32);
            let mut end = b.len();
            let mut group_colon = None;
            for (i, &c) in b.iter().enumerate() {
                if esc {
                    esc = false;
                    continue;
                }
                match c {
                    b'\\' if in_q || paren > 0 => esc = true,
                    b'"' if paren == 0 => in_q = !in_q,
                    b'(' if !in_q => paren += 1,
                    b')' if !in_q => paren = paren.saturating_sub(1),
                    b'<' if !in_q && paren == 0 => angle += 1,
                    b'>' if !in_q && paren == 0 => angle = angle.saturating_sub(1),
                    b':' if !in_q && paren == 0 && angle == 0 && group_colon.is_none() => group_colon = Some(i),
                    b',' | b';' if !in_q && paren == 0 && angle == 0 => {
                        end = i;
                        break;
                    }
                    _ => {}
                }
            }
            let mut item = self.rest.get(..end).unwrap_or("");
            self.rest = self.rest.get(end + 1..).unwrap_or("");
            if let Some(c) = group_colon {
                // "group: first@x" — drop the group name.
                item = item.get(c + 1..).unwrap_or("");
            }
            let item = strip_comment(item);
            if trim(item).is_empty() {
                continue;
            }
            return Some(parse_any(item));
        }
    }
}

/// Drop a trailing `(comment)` after an address, the common case of
/// comments in practice (`a@b (Alice)`).
fn strip_comment(s: &str) -> &str {
    let t = trim(s);
    if t.ends_with(')') {
        if let Some(i) = t.rfind('(') {
            let before = trim(t.get(..i).unwrap_or(t));
            if !before.is_empty() && !before.ends_with('"') {
                return before;
            }
        }
    }
    s
}

/// Append `addr` formatted for a header field: the bare address if there
/// is no name, `Name <addr>` if the name is plain atoms, `"Name" <addr>`
/// when it needs quoting, and an RFC 2047 encoded-word for non-ASCII
/// names. `name` is plain text (not already quoted or encoded).
pub fn write(name: &str, email: &str, out: &mut Vec<u8>) -> Result<(), AddrError> {
    check_addr_spec(email)?;
    if name.bytes().any(is_illegal) {
        return Err(AddrError::IllegalChar);
    }
    let name = trim(name);
    if name.is_empty() {
        out.extend_from_slice(email.as_bytes());
        return Ok(());
    }
    if !words::is_plain(name) {
        words::encode_q(name, b" ", out);
    } else if name.bytes().all(|c| is_atext(c) || c == b' ') && !name.contains("  ") {
        out.extend_from_slice(name.as_bytes());
    } else {
        out.push(b'"');
        for &c in name.as_bytes() {
            if c == b'"' || c == b'\\' {
                out.push(b'\\');
            }
            out.push(c);
        }
        out.push(b'"');
    }
    out.extend_from_slice(b" <");
    out.extend_from_slice(email.as_bytes());
    out.push(b'>');
    Ok(())
}

/// Whether `n` is one quoted string of printable ASCII, and not two with
/// something between them.
fn is_quoted(n: &[u8]) -> bool {
    let Some(inner) = n.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")) else { return false };
    let mut esc = false;
    for &c in inner {
        if !c.is_ascii() || (c == b'"' && !esc) {
            return false;
        }
        esc = c == b'\\' && !esc;
    }
    !esc
}

/// Parse `input` (any form [`parse`] accepts) and append it in canonical
/// header form. The equivalent of gsmail's `FormatAddress`. `scratch` and
/// `scratch2` are reused between calls. A name with a line break in it is
/// refused, although [`parse`] takes one from a folded header.
pub fn format_into(
    input: &str,
    out: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
    scratch2: &mut Vec<u8>,
) -> Result<(), AddrError> {
    if let Some(t) = quick_str(input).and_then(|q| q.text(input)) {
        out.extend_from_slice(t.as_bytes());
        return Ok(());
    }
    format_any(input, out, scratch, scratch2)
}

fn format_any(input: &str, out: &mut Vec<u8>, scratch: &mut Vec<u8>, scratch2: &mut Vec<u8>) -> Result<(), AddrError> {
    let a = parse_any(input)?;
    if a.name.is_empty() {
        out.extend_from_slice(a.email.as_bytes());
        return Ok(());
    }
    let n = a.name.as_bytes();
    if n.iter().any(|&c| is_illegal(c)) {
        return Err(AddrError::IllegalChar);
    }
    // Plain atoms or an already well-formed quoted string pass through.
    if is_quoted(n) || (n.iter().all(|&c| is_atext(c) || c == b' ') && !a.name.contains("  ")) {
        out.extend_from_slice(n);
        out.extend_from_slice(b" <");
        out.extend_from_slice(a.email.as_bytes());
        out.push(b'>');
        return Ok(());
    }
    scratch.clear();
    a.name_into(scratch, scratch2);
    let name = core::str::from_utf8(scratch).map_err(|_| AddrError::Malformed)?;
    write(name, a.email, out)
}

/// Scratch buffers for [`write_list`], kept between calls.
#[derive(Debug, Default)]
pub struct Scratch {
    a: Vec<u8>,
    b: Vec<u8>,
}

/// Append every address of `list` formatted and separated by `, `, folding
/// the line before it passes 76 columns. `col` is the column the first
/// address starts at (the header name's length plus 2). Entries that fail
/// to parse are skipped, as gsmail's `FormatAddressList` does; the number
/// written is returned.
pub fn write_list<'a, I>(list: I, mut col: usize, out: &mut Vec<u8>, s: &mut Scratch) -> usize
where
    I: IntoIterator<Item = &'a str>,
{
    let mut n = 0;
    for item in list {
        let mark = out.len();
        if n > 0 {
            out.extend_from_slice(b", ");
        }
        let start = out.len();
        if format_into(item, out, &mut s.a, &mut s.b).is_err() {
            out.truncate(mark);
            continue;
        }
        let w = out.len() - start;
        if n > 0 && col + 2 + w > 76 {
            // Turn ", " into ",\r\n " by inserting the break.
            if let Some(sp) = out.get_mut(start - 1) {
                *sp = b'\r';
            }
            let tail_len = out.len() - start;
            out.extend_from_slice(b"\n ");
            out.get_mut(start..).unwrap_or_default().rotate_right(2);
            col = 1 + tail_len;
        } else {
            col += if n > 0 { 2 + w } else { w };
        }
        n += 1;
    }
    n
}

/// gsmail's `IsValidEmail`: 3–254 characters matching
/// `^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`, case-insensitive.
pub fn is_valid_email(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 || b.len() > 254 {
        return false;
    }
    let Some(at) = b.iter().position(|&c| c == b'@') else { return false };
    let (local, domain) = (b.get(..at).unwrap_or_default(), b.get(at + 1..).unwrap_or_default());
    let local_ok = !local.is_empty()
        && local.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-'));
    let Some(dot) = domain.iter().rposition(|&c| c == b'.') else { return false };
    let (host, tld) = (domain.get(..dot).unwrap_or_default(), domain.get(dot + 1..).unwrap_or_default());
    // The regex's `[a-z0-9.\-]+\.` backtracks to the last dot, so the TLD
    // is what follows it and must be 2+ letters.
    local_ok
        && !host.is_empty()
        && host.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
        && tld.len() >= 2
        && tld.iter().all(|c| c.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn fmt(s: &str) -> Result<String, AddrError> {
        let (mut o, mut t, mut u) = (Vec::new(), Vec::new(), Vec::new());
        format_into(s, &mut o, &mut t, &mut u).map(|()| String::from_utf8(o).unwrap_or_default())
    }

    #[test]
    fn parse_forms() {
        assert_eq!(parse("a@example.com"), Ok(Address { name: "", email: "a@example.com" }));
        assert_eq!(parse("  <a@example.com> "), Ok(Address { name: "", email: "a@example.com" }));
        assert_eq!(parse("Alice <a@example.com>"), Ok(Address { name: "Alice", email: "a@example.com" }));
        assert_eq!(
            parse("\"Smith, Bob <x>\" <b@example.com>"),
            Ok(Address { name: "\"Smith, Bob <x>\"", email: "b@example.com" })
        );
        assert_eq!(parse("a@example.com\r\nBcc: x@y.z"), Err(AddrError::IllegalChar));
        assert_eq!(parse("Alice <a@exa\nmple.com>"), Err(AddrError::IllegalChar));
        assert_eq!(parse(""), Err(AddrError::Empty));
        assert_eq!(parse("nope"), Err(AddrError::Malformed));
        assert_eq!(parse("a@@b"), Err(AddrError::Malformed));
        assert_eq!(parse("Alice <>"), Err(AddrError::Empty));
        assert_eq!(parse("\"unterminated <a@b.c>"), Err(AddrError::Malformed));
    }

    /// The mask-based reader must agree with the byte-by-byte one on
    /// everything it accepts, and accept the ordinary forms.
    #[test]
    fn quick_agrees_with_full_parser() {
        const ALPHABET: &[u8] = b"ab1.-@@<>  ,_=\"(:;\t\r\\";
        let mut x = 0x0bad_cafe_1234_5678u64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as usize % n
        };
        let seeds = ["a.b@c-d.io", "<a@b.c>", "Al Bo <a@b.c>", " x@y ", "a@b, C <d@e>,f@g", "Al  Bo <a@b>", "A<a@b>"];
        let mut quicks = 0;
        for i in 0..400_000 {
            let mut s: Vec<u8> = Vec::new();
            if i % 2 == 0 {
                s.extend((0..next(12)).map(|_| ALPHABET[next(ALPHABET.len())]));
            } else {
                s.extend_from_slice(seeds[next(seeds.len())].as_bytes());
                for _ in 0..next(3) {
                    let at = next(s.len());
                    s[at] = ALPHABET[next(ALPHABET.len())];
                }
                if next(20) == 0 {
                    s.resize(60 + next(8), b'z');
                }
            }
            let s = String::from_utf8(s).unwrap();
            if let Some(q) = quick_str(&s) {
                quicks += 1;
                assert_eq!(q.address(&s).ok_or(AddrError::Empty), parse_any(&s), "{s:?}");
                if let Some(t) = q.text(&s) {
                    let mut o = Vec::new();
                    assert_eq!(format_any(&s, &mut o, &mut Vec::new(), &mut Vec::new()), Ok(()));
                    assert_eq!(o, t.as_bytes(), "{s:?}");
                }
            }
            let mut slow = parse_list(&s);
            let slow: Vec<_> = core::iter::from_fn(|| slow.next_any()).collect();
            assert_eq!(parse_list(&s).collect::<Vec<_>>(), slow, "{s:?}");
            let mut valid = Vec::new();
            parse_list(&s).for_each_valid(|a| valid.push(a));
            assert_eq!(valid, slow.into_iter().flatten().collect::<Vec<_>>(), "{s:?}");
        }
        assert!(quicks > 50_000, "{quicks}");
        for s in ["a@example.com", "Alice <a@example.com>", " <a@b.c>", "A.b+c@d.e"] {
            assert!(quick_str(s).is_some(), "{s}");
        }
    }

    #[test]
    fn a_quoted_name_cannot_leave_its_quotes() {
        assert_eq!(fmt("\"x\r\nBcc: v@e.x\" <a@b.c>"), Err(AddrError::IllegalChar));
        assert_eq!(fmt("\"x\ny\" <a@b.c>"), Err(AddrError::IllegalChar));
        assert_eq!(fmt("=?utf-8?q?x=0D=0ABcc:_v@e.x?= <a@b.c>"), Err(AddrError::IllegalChar));
        // Two mailboxes in one string are a strange name, not two mailboxes.
        let two = fmt("\"a\" <evil@x.y>, \"b\" <a@b.c>").unwrap_or_default();
        assert_eq!(parse_list(&two).map(|a| a.map(|a| a.email)).collect::<Vec<_>>(), [Ok("a@b.c")], "{two}");
        assert_eq!(fmt("\"a \\\"b\\\", c\" <a@b.c>").as_deref(), Ok("\"a \\\"b\\\", c\" <a@b.c>"));
        // The last quote is escaped, so it does not close the string.
        let open = fmt("\"a\\\" <a@b.c>").unwrap_or_default();
        assert!(open.is_empty() || parse(&open).is_ok_and(|a| a.email == "a@b.c"), "{open}");
    }

    #[test]
    fn lists() {
        let v: Vec<_> = parse_list("Alice <a@x.io>, \"B, C\" <b@x.io>,, c@x.io (Carl); team: d@x.io, e@x.io;")
            .map(|r| r.map(|a| a.email))
            .collect();
        assert_eq!(v, [Ok("a@x.io"), Ok("b@x.io"), Ok("c@x.io"), Ok("d@x.io"), Ok("e@x.io")]);
    }

    #[test]
    fn formatting() {
        assert_eq!(fmt("Sender Name <sender@example.com>").as_deref(), Ok("Sender Name <sender@example.com>"));
        assert_eq!(fmt("b@example.com").as_deref(), Ok("b@example.com"));
        assert_eq!(fmt("\"Smith, Bob\" <b@example.com>").as_deref(), Ok("\"Smith, Bob\" <b@example.com>"));
        assert_eq!(fmt("Caf\u{e9} <c@example.com>").as_deref(), Ok("=?utf-8?q?Caf=C3=A9?= <c@example.com>"));
        let mut o = Vec::new();
        assert_eq!(write("O\"Neil", "o@x.io", &mut o), Ok(()));
        assert_eq!(o, b"\"O\\\"Neil\" <o@x.io>");
        assert_eq!(write("x\r\nBcc: y", "o@x.io", &mut Vec::new()), Err(AddrError::IllegalChar));
    }

    #[test]
    fn list_folds() {
        let many: Vec<String> = (0..10).map(|i| alloc::format!("Person Number {i} <person{i}@example.com>")).collect();
        let (mut o, mut s) = (Vec::new(), Scratch::default());
        let n = write_list(many.iter().map(String::as_str), 4, &mut o, &mut s);
        assert_eq!(n, 10);
        let text = String::from_utf8(o).unwrap_or_default();
        for (i, line) in text.split("\r\n").enumerate() {
            assert!(line.len() + if i == 0 { 4 } else { 0 } <= 78, "{line}");
        }
        let back: Vec<_> = parse_list(&text).map(|r| r.map(|a| a.email)).collect();
        assert_eq!(back.len(), 10);
        assert!(back.iter().all(Result::is_ok), "{text}");
    }

    #[test]
    fn gsmail_validity() {
        for ok in ["a@b.co", "First.Last+tag@sub.example.com", "x_y%z@a-b.io"] {
            assert!(is_valid_email(ok), "{ok}");
        }
        for bad in ["", "a@b", "a@b.c", "@b.com", "a@.com1", "a b@c.com", "a@b.c0m", "a@@b.com"] {
            assert!(!is_valid_email(bad), "{bad}");
        }
    }
}
