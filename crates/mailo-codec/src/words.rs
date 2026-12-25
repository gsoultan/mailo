//! RFC 2047 encoded-words: `=?utf-8?q?caf=C3=A9?=` in header fields.

use alloc::vec::Vec;

use crate::{HEX_UPPER, base64_decode, nib, unhex};

/// Longest encoded-word RFC 2047 §2 allows.
const MAX_WORD: usize = 75;
const PREFIX: &[u8] = b"=?utf-8?q?";
const SUFFIX: &[u8] = b"?=";

/// Whether `text` can go into a header unencoded: printable ASCII and
/// spaces only, and nothing that looks like an encoded-word.
pub fn is_plain(text: &str) -> bool {
    let b = text.as_bytes();
    if crate::plain_ascii(b) {
        return true;
    }
    b.iter().all(|&c| (0x20..0x7f).contains(&c) || c == b'\t') && !contains(b, b"=?")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Whether `c` may appear literally inside a Q-encoded word in a phrase
/// (RFC 2047 §5 rule 3, the strictest context).
#[inline]
fn q_literal(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'!' | b'*' | b'+' | b'-' | b'/')
}

/// Append `text` as one or more Q encoded-words separated by `sep`
/// (use `b"\r\n "` to fold, `b" "` otherwise). Words never split a UTF-8
/// character and stay within 75 bytes.
pub fn encode_q(text: &str, sep: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(PREFIX);
    let mut len = PREFIX.len();
    let mut buf = [0u8; 4];
    for ch in text.chars() {
        let enc = ch.encode_utf8(&mut buf).as_bytes();
        let need: usize = enc.iter().map(|&c| if q_literal(c) || c == b' ' { 1 } else { 3 }).sum();
        if len + need + SUFFIX.len() > MAX_WORD {
            out.extend_from_slice(SUFFIX);
            out.extend_from_slice(sep);
            out.extend_from_slice(PREFIX);
            len = PREFIX.len();
        }
        for &c in enc {
            if q_literal(c) {
                out.push(c);
            } else if c == b' ' {
                out.push(b'_');
            } else {
                out.extend_from_slice(&[b'=', nib(HEX_UPPER, c >> 4), nib(HEX_UPPER, c)]);
            }
        }
        len += need;
    }
    out.extend_from_slice(SUFFIX);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Charset {
    Utf8,
    Latin1,
    Windows1252,
}

fn charset(name: &[u8]) -> Option<Charset> {
    // RFC 2231 language suffix: utf-8*en
    let name = match name.iter().position(|&c| c == b'*') {
        Some(i) => name.get(..i).unwrap_or(name),
        None => name,
    };
    let is = |s: &[u8]| name.eq_ignore_ascii_case(s);
    if is(b"utf-8") || is(b"utf8") || is(b"us-ascii") || is(b"ascii") {
        Some(Charset::Utf8)
    } else if is(b"iso-8859-1") || is(b"latin1") || is(b"iso_8859-1") {
        Some(Charset::Latin1)
    } else if is(b"windows-1252") || is(b"cp1252") {
        Some(Charset::Windows1252)
    } else {
        None
    }
}

/// Windows-1252 0x80–0x9F, where it differs from Latin-1.
const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD,
    0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
    0x0153, 0xFFFD, 0x017E, 0x0178,
];

fn push_char(c: char, out: &mut Vec<u8>) {
    let mut b = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
}

/// Convert `bytes` in `cs` to UTF-8, appending to `out`. Invalid UTF-8
/// becomes U+FFFD.
fn to_utf8(cs: Charset, bytes: &[u8], out: &mut Vec<u8>) {
    match cs {
        Charset::Utf8 => match core::str::from_utf8(bytes) {
            Ok(s) => out.extend_from_slice(s.as_bytes()),
            Err(_) => {
                for chunk in bytes.utf8_chunks() {
                    out.extend_from_slice(chunk.valid().as_bytes());
                    if !chunk.invalid().is_empty() {
                        push_char('\u{FFFD}', out);
                    }
                }
            }
        },
        Charset::Latin1 | Charset::Windows1252 => {
            for &b in bytes {
                let cp = if cs == Charset::Windows1252 && (0x80..0xa0).contains(&b) {
                    CP1252_HIGH.get(usize::from(b - 0x80)).copied().unwrap_or(0xFFFD)
                } else {
                    u16::from(b)
                };
                push_char(char::from_u32(u32::from(cp)).unwrap_or('\u{FFFD}'), out);
            }
        }
    }
}

/// Decode one encoded-word body (`text` between `?q?` and `?=`).
fn decode_word(enc: u8, text: &[u8], scratch: &mut Vec<u8>) -> bool {
    scratch.clear();
    match enc {
        b'b' | b'B' => base64_decode(text, scratch).is_ok(),
        b'q' | b'Q' => {
            let mut i = 0;
            while let Some(&c) = text.get(i) {
                match c {
                    b'_' => scratch.push(b' '),
                    b'=' => {
                        match (text.get(i + 1).copied().and_then(unhex), text.get(i + 2).copied().and_then(unhex)) {
                            (Some(h), Some(l)) => {
                                scratch.push(h << 4 | l);
                                i += 2;
                            }
                            _ => return false,
                        }
                    }
                    _ => scratch.push(c),
                }
                i += 1;
            }
            true
        }
        _ => false,
    }
}

/// Try to read an encoded-word at the start of `s`. Returns
/// (charset, encoding, text, total length).
fn parse_word(s: &[u8]) -> Option<(&[u8], u8, &[u8], usize)> {
    let rest = s.strip_prefix(b"=?")?;
    let q1 = rest.iter().position(|&c| c == b'?')?;
    let cs = rest.get(..q1)?;
    let enc = *rest.get(q1 + 1)?;
    if rest.get(q1 + 2) != Some(&b'?') {
        return None;
    }
    let body = rest.get(q1 + 3..)?;
    let end = body.windows(2).position(|w| w == b"?=")?;
    let text = body.get(..end)?;
    if text.iter().any(|&c| c == b' ' || c == b'\t' || c == b'\r' || c == b'\n') {
        return None;
    }
    Some((cs, enc, text, 2 + q1 + 3 + end + 2))
}

/// Append the decoded, unfolded form of a raw header value to `out` as
/// UTF-8: line folds are removed and encoded-words are decoded. Whitespace
/// between two adjacent encoded-words is dropped (RFC 2047 §6.2). Unknown
/// charsets and malformed words are kept as written. `scratch` is reused
/// between calls.
#[inline]
pub fn decode_header(raw: &[u8], out: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    // One line of printable ASCII with no `=` decodes to itself, bar
    // trailing spaces, which are dropped.
    if raw.last() != Some(&b' ') && crate::append_plain(raw, out) {
        return;
    }
    decode_any(raw, out, scratch);
}

fn decode_any(raw: &[u8], out: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let mut i = 0usize;
    let mut pending_ws: (usize, usize) = (0, 0);
    let mut last_was_word = false;
    while let Some(&c) = raw.get(i) {
        if c == b'\r' || c == b'\n' {
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' {
            let start = i;
            while matches!(raw.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                i += 1;
            }
            pending_ws = (start, i);
            continue;
        }
        if c == b'=' {
            if let Some((cs, enc, text, len)) = parse_word(raw.get(i..).unwrap_or_default()) {
                if let Some(cs) = charset(cs) {
                    if decode_word(enc, text, scratch) {
                        if !last_was_word {
                            flush_ws(raw, pending_ws, out);
                        }
                        pending_ws = (0, 0);
                        to_utf8(cs, scratch, out);
                        last_was_word = true;
                        i += len;
                        continue;
                    }
                }
            }
        }
        flush_ws(raw, pending_ws, out);
        pending_ws = (0, 0);
        last_was_word = false;
        // Copy a run of ordinary bytes at once.
        let start = i;
        i += 1;
        while let Some(&d) = raw.get(i) {
            if matches!(d, b' ' | b'\t' | b'\r' | b'\n' | b'=') {
                break;
            }
            i += 1;
        }
        let run = raw.get(start..i).unwrap_or_default();
        to_utf8(Charset::Utf8, run, out);
    }
}

fn flush_ws(raw: &[u8], (a, b): (usize, usize), out: &mut Vec<u8>) {
    if b > a {
        for &c in raw.get(a..b).unwrap_or_default() {
            if c == b' ' || c == b'\t' {
                out.push(c);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn dec(s: &str) -> String {
        let (mut o, mut t) = (Vec::new(), Vec::new());
        decode_header(s.as_bytes(), &mut o, &mut t);
        String::from_utf8(o).unwrap_or_default()
    }

    #[test]
    fn rfc2047_examples() {
        assert_eq!(dec("=?ISO-8859-1?Q?a?="), "a");
        assert_eq!(dec("=?ISO-8859-1?Q?a?= b"), "a b");
        assert_eq!(dec("=?ISO-8859-1?Q?a?= =?ISO-8859-1?Q?b?="), "ab");
        assert_eq!(dec("=?ISO-8859-1?Q?a?=  \r\n  =?ISO-8859-1?Q?b?="), "ab");
        assert_eq!(dec("=?ISO-8859-1?Q?a_b?="), "a b");
        assert_eq!(dec("=?utf-8?b?Y2Fmw6k=?="), "caf\u{e9}");
        assert_eq!(dec("=?windows-1252?q?=80?="), "\u{20ac}");
        assert_eq!(dec("plain\r\n text"), "plain text");
        assert_eq!(dec("=?unknown?q?x?= y"), "=?unknown?q?x?= y");
        assert_eq!(dec("=?utf-8?q?bad=Z?="), "=?utf-8?q?bad=Z?=");
    }

    #[test]
    fn plain_values_decode_the_same_both_ways() {
        for s in ["", " ", "a", " a", "a ", "  a  b  ", "plain text: here", "a=b", "tab\there", "x\r\n y"] {
            let (mut a, mut b, mut t) = (Vec::new(), Vec::new(), Vec::new());
            decode_header(s.as_bytes(), &mut a, &mut t);
            decode_any(s.as_bytes(), &mut b, &mut t);
            assert_eq!(a, b, "{s:?}");
        }
    }

    #[test]
    fn encode_round_trip_and_limits() {
        let long = "\u{e9}t\u{e9} ".repeat(40);
        for s in ["Caf\u{e9}", "\u{1F600} smile", long.as_str(), "a=?b"] {
            let mut o = Vec::new();
            encode_q(s, b"\r\n ", &mut o);
            for w in o.split(|&c| c == b'\n') {
                assert!(w.len() <= MAX_WORD + 2);
            }
            assert_eq!(dec(core::str::from_utf8(&o).unwrap_or("")), s);
        }
        assert!(is_plain("Hello there"));
        assert!(!is_plain("Caf\u{e9}"));
        assert!(!is_plain("=?x?"));
    }
}
