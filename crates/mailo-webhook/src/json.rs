//! A JSON reader that borrows from the document and allocates nothing.
//!
//! [`Value::parse`] checks the whole document once (depth at most
//! [`MAX_DEPTH`]); lookups then walk the bytes again. Strings stay escaped
//! until asked for: [`Str::is`] and [`Str::chunks`] unescape on the fly.

use core::fmt;

/// Deepest nesting [`Value::parse`] accepts.
pub const MAX_DEPTH: usize = 64;

/// The document is not JSON this reader accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonError {
    /// Byte offset where reading stopped.
    pub at: usize,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed JSON at byte {}", self.at)
    }
}

impl std::error::Error for JsonError {}

/// One JSON value: the exact bytes of it, surrounding whitespace removed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Value<'a> {
    raw: &'a [u8],
}

impl fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Value({})", String::from_utf8_lossy(self.raw))
    }
}

impl Value<'static> {
    pub(crate) const EMPTY_ARRAY: Value<'static> = Value { raw: b"[]" };
}

impl<'a> Value<'a> {
    /// Check `doc` and return its top-level value. Only whitespace may
    /// follow it.
    pub fn parse(doc: &'a [u8]) -> Result<Value<'a>, JsonError> {
        let start = skip_ws(doc, 0);
        let end = skip_value(doc, start, 0).ok_or(JsonError { at: start })?;
        let tail = skip_ws(doc, end);
        if tail != doc.len() {
            return Err(JsonError { at: tail });
        }
        Ok(Value { raw: doc.get(start..end).unwrap_or_default() })
    }

    /// The value's bytes as written.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Whether this is `null`.
    pub fn is_null(&self) -> bool {
        self.raw == b"null"
    }

    /// Whether this is an object.
    pub fn is_object(&self) -> bool {
        self.raw.first() == Some(&b'{')
    }

    /// Whether this is an array.
    pub fn is_array(&self) -> bool {
        self.raw.first() == Some(&b'[')
    }

    /// The string, if this is one.
    pub fn str(&self) -> Option<Str<'a>> {
        match (self.raw.first(), self.raw.len()) {
            (Some(b'"'), n) if n >= 2 => Some(Str { raw: self.raw.get(1..n - 1).unwrap_or_default() }),
            _ => None,
        }
    }

    /// The string, or an empty one when this is not a string.
    pub fn str_or_empty(&self) -> Str<'a> {
        self.str().unwrap_or(Str::EMPTY)
    }

    /// `true` or `false`.
    pub fn bool(&self) -> Option<bool> {
        match self.raw {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        }
    }

    /// An integer number; a fraction is cut off (`1.9` is `1`). Also reads
    /// a string holding one, as several providers send timestamps that way.
    pub fn i64(&self) -> Option<i64> {
        let b = match self.str() {
            Some(s) => s.raw,
            None => self.raw,
        };
        int_prefix(b)
    }

    /// A number as `f64` (or a string holding one).
    pub fn f64(&self) -> Option<f64> {
        let b = match self.str() {
            Some(s) => s.raw,
            None => self.raw,
        };
        core::str::from_utf8(b).ok()?.parse().ok()
    }

    /// The member called `key`, if this is an object that has one. The
    /// first wins when a key repeats.
    pub fn get(&self, key: &str) -> Option<Value<'a>> {
        self.members().find(|(k, _)| k.is(key)).map(|(_, v)| v)
    }

    /// Follow a path of keys through nested objects.
    pub fn path(&self, keys: &[&str]) -> Option<Value<'a>> {
        let mut v = *self;
        for k in keys {
            v = v.get(k)?;
        }
        Some(v)
    }

    /// The members of an object, in order. Empty for other values.
    pub fn members(&self) -> Members<'a> {
        let pos = if self.is_object() { 1 } else { self.raw.len() };
        Members { raw: self.raw, pos }
    }

    /// The items of an array, in order. Empty for other values.
    pub fn items(&self) -> Items<'a> {
        let pos = if self.is_array() { 1 } else { self.raw.len() };
        Items { raw: self.raw, pos }
    }
}

/// Iterator over an object's members.
#[derive(Debug, Clone)]
pub struct Members<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Members<'a> {
    type Item = (Str<'a>, Value<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let s = self.raw;
        let mut i = skip_ws(s, self.pos);
        if s.get(i) == Some(&b',') {
            i = skip_ws(s, i + 1);
        }
        if s.get(i) != Some(&b'"') {
            self.pos = s.len();
            return None;
        }
        let kend = skip_string(s, i)?;
        let key = Str { raw: s.get(i + 1..kend - 1).unwrap_or_default() };
        let colon = skip_ws(s, kend);
        if s.get(colon) != Some(&b':') {
            self.pos = s.len();
            return None;
        }
        let vstart = skip_ws(s, colon + 1);
        let Some(vend) = skip_value(s, vstart, 0) else {
            self.pos = s.len();
            return None;
        };
        self.pos = vend;
        Some((key, Value { raw: s.get(vstart..vend).unwrap_or_default() }))
    }
}

/// Iterator over an array's items.
#[derive(Debug, Clone)]
pub struct Items<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Items<'a> {
    type Item = Value<'a>;

    fn next(&mut self) -> Option<Value<'a>> {
        let s = self.raw;
        let mut i = skip_ws(s, self.pos);
        if s.get(i) == Some(&b',') {
            i = skip_ws(s, i + 1);
        }
        match s.get(i) {
            None | Some(b']') => {
                self.pos = s.len();
                return None;
            }
            _ => {}
        }
        let Some(end) = skip_value(s, i, 0) else {
            self.pos = s.len();
            return None;
        };
        self.pos = end;
        Some(Value { raw: s.get(i..end).unwrap_or_default() })
    }
}

/// A JSON string's contents, still escaped.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Str<'a> {
    raw: &'a [u8],
}

impl fmt::Debug for Str<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = Vec::new();
        self.unescape_into(&mut out);
        write!(f, "{:?}", String::from_utf8_lossy(&out))
    }
}

impl<'a> Str<'a> {
    /// The empty string.
    pub const EMPTY: Str<'static> = Str { raw: b"" };
    pub(crate) const ABUSE: Str<'static> = Str { raw: b"abuse" };

    /// The contents as written, escapes included.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Whether the string is empty.
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// The contents when they hold no escape, which is the usual case for
    /// addresses, ids and timestamps.
    pub fn plain(&self) -> Option<&'a [u8]> {
        (!self.raw.contains(&b'\\')).then_some(self.raw)
    }

    /// Hand the unescaped bytes to `f`, in pieces. Invalid escapes and lone
    /// surrogates come out as U+FFFD.
    pub fn chunks(&self, mut f: impl FnMut(&[u8])) {
        let s = self.raw;
        let mut i = 0usize;
        let mut run = 0usize;
        while let Some(&c) = s.get(i) {
            if c != b'\\' {
                i += 1;
                continue;
            }
            if run < i {
                f(s.get(run..i).unwrap_or_default());
            }
            let (used, buf, n) = escape(s.get(i..).unwrap_or_default());
            f(buf.get(..n).unwrap_or_default());
            i += used;
            run = i;
        }
        if run < s.len() {
            f(s.get(run..).unwrap_or_default());
        }
    }

    /// Append the unescaped bytes to `out`.
    pub fn unescape_into(&self, out: &mut Vec<u8>) {
        self.chunks(|b| out.extend_from_slice(b));
    }

    /// Whether the unescaped string equals `other`.
    pub fn is(&self, other: &str) -> bool {
        if let Some(p) = self.plain() {
            return p == other.as_bytes();
        }
        let mut rest = other.as_bytes();
        let mut ok = true;
        self.chunks(|b| {
            if ok {
                match rest.strip_prefix(b) {
                    Some(r) => rest = r,
                    None => ok = false,
                }
            }
        });
        ok && rest.is_empty()
    }

    /// [`is`](Self::is), ignoring ASCII case.
    pub fn is_ignore_case(&self, other: &str) -> bool {
        match self.plain() {
            Some(p) => p.eq_ignore_ascii_case(other.as_bytes()),
            None => {
                let mut rest = other.as_bytes();
                let mut ok = true;
                self.chunks(|b| {
                    if ok {
                        match rest.get(..b.len()) {
                            Some(h) if h.eq_ignore_ascii_case(b) => rest = rest.get(b.len()..).unwrap_or_default(),
                            _ => ok = false,
                        }
                    }
                });
                ok && rest.is_empty()
            }
        }
    }
}

/// Decode the escape at the start of `s` (which begins with `\`). Returns
/// the bytes it used and up to 4 bytes of UTF-8.
fn escape(s: &[u8]) -> (usize, [u8; 4], usize) {
    const BAD: ([u8; 4], usize) = ([0xEF, 0xBF, 0xBD, 0], 3);
    let simple = |b: u8| (2usize, [b, 0, 0, 0], 1usize);
    match s.get(1) {
        Some(b'"') => simple(b'"'),
        Some(b'\\') => simple(b'\\'),
        Some(b'/') => simple(b'/'),
        Some(b'b') => simple(0x08),
        Some(b'f') => simple(0x0C),
        Some(b'n') => simple(b'\n'),
        Some(b'r') => simple(b'\r'),
        Some(b't') => simple(b'\t'),
        Some(b'u') => {
            let Some(hi) = hex4(s.get(2..6)) else { return (2, BAD.0, BAD.1) };
            let (cp, used) = if (0xD800..0xDC00).contains(&hi) {
                match (s.get(6), s.get(7), hex4(s.get(8..12))) {
                    (Some(b'\\'), Some(b'u'), Some(lo)) if (0xDC00..0xE000).contains(&lo) => {
                        (0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00), 12)
                    }
                    _ => return (6, BAD.0, BAD.1),
                }
            } else if (0xDC00..0xE000).contains(&hi) {
                return (6, BAD.0, BAD.1);
            } else {
                (hi, 6)
            };
            match char::from_u32(cp) {
                Some(ch) => {
                    let mut buf = [0u8; 4];
                    let n = ch.encode_utf8(&mut buf).len();
                    (used, buf, n)
                }
                None => (used, BAD.0, BAD.1),
            }
        }
        Some(_) => (2, BAD.0, BAD.1),
        None => (1, BAD.0, BAD.1),
    }
}

fn hex4(b: Option<&[u8]>) -> Option<u32> {
    let b = b?;
    if b.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for &c in b {
        v = v * 16 + (c as char).to_digit(16)?;
    }
    Some(v)
}

fn int_prefix(b: &[u8]) -> Option<i64> {
    let (neg, digits) = match b.first() {
        Some(b'-') => (true, b.get(1..)?),
        _ => (false, b),
    };
    let mut v: i64 = 0;
    let mut any = false;
    for &c in digits {
        if !c.is_ascii_digit() {
            break;
        }
        v = v.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
        any = true;
    }
    any.then_some(if neg { -v } else { v })
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while matches!(s.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        i += 1;
    }
    i
}

/// End (exclusive) of the string starting at `s[i] == '"'`.
fn skip_string(s: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    loop {
        match *s.get(j)? {
            b'"' => return Some(j + 1),
            b'\\' => j += 2,
            c if c < 0x20 => return None,
            _ => j += 1,
        }
    }
}

/// End (exclusive) of the value starting at `i`, checking it.
fn skip_value(s: &[u8], i: usize, depth: usize) -> Option<usize> {
    match *s.get(i)? {
        b'"' => skip_string(s, i),
        b'{' => {
            if depth >= MAX_DEPTH {
                return None;
            }
            let mut j = skip_ws(s, i + 1);
            if s.get(j) == Some(&b'}') {
                return Some(j + 1);
            }
            loop {
                if s.get(j) != Some(&b'"') {
                    return None;
                }
                j = skip_ws(s, skip_string(s, j)?);
                if s.get(j) != Some(&b':') {
                    return None;
                }
                j = skip_ws(s, skip_value(s, skip_ws(s, j + 1), depth + 1)?);
                match s.get(j)? {
                    b',' => j = skip_ws(s, j + 1),
                    b'}' => return Some(j + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            if depth >= MAX_DEPTH {
                return None;
            }
            let mut j = skip_ws(s, i + 1);
            if s.get(j) == Some(&b']') {
                return Some(j + 1);
            }
            loop {
                j = skip_ws(s, skip_value(s, j, depth + 1)?);
                match s.get(j)? {
                    b',' => j = skip_ws(s, j + 1),
                    b']' => return Some(j + 1),
                    _ => return None,
                }
            }
        }
        b't' => literal(s, i, b"true"),
        b'f' => literal(s, i, b"false"),
        b'n' => literal(s, i, b"null"),
        b'-' | b'0'..=b'9' => {
            let mut j = i;
            if s.get(j) == Some(&b'-') {
                j += 1;
            }
            let d0 = j;
            while s.get(j).is_some_and(u8::is_ascii_digit) {
                j += 1;
            }
            if j == d0 {
                return None;
            }
            if s.get(j) == Some(&b'.') {
                j += 1;
                let f0 = j;
                while s.get(j).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                }
                if j == f0 {
                    return None;
                }
            }
            if matches!(s.get(j), Some(b'e' | b'E')) {
                j += 1;
                if matches!(s.get(j), Some(b'+' | b'-')) {
                    j += 1;
                }
                let e0 = j;
                while s.get(j).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                }
                if j == e0 {
                    return None;
                }
            }
            Some(j)
        }
        _ => None,
    }
}

fn literal(s: &[u8], i: usize, lit: &[u8]) -> Option<usize> {
    (s.get(i..i + lit.len())? == lit).then_some(i + lit.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads() {
        let doc = br#" {"a": 1, "b": [true, null, -2.5e3, "x\"y"], "c": {"d": "\u00e9\ud83d\ude00"}, "a": 2} "#;
        let v = Value::parse(doc).unwrap_or(Value { raw: b"" });
        assert_eq!(v.get("a").and_then(|v| v.i64()), Some(1));
        let b: Vec<_> = v.get("b").map(|b| b.items().collect()).unwrap_or_default();
        assert_eq!(b.len(), 4);
        assert_eq!(b.first().and_then(Value::bool), Some(true));
        assert!(b.get(1).is_some_and(Value::is_null));
        assert_eq!(b.get(2).and_then(Value::f64), Some(-2500.0));
        assert!(b.get(3).and_then(Value::str).is_some_and(|s| s.is("x\"y")));
        let d = v.path(&["c", "d"]).and_then(|v| v.str()).unwrap_or_default();
        let mut out = Vec::new();
        d.unescape_into(&mut out);
        assert_eq!(out, "é😀".as_bytes());
        assert!(d.is("é😀"));
        assert!(!d.is("é"));
        assert_eq!(v.members().count(), 4);
        for bad in [&b"{"[..], b"[1,]", b"{\"a\" 1}", b"01x", b"\"\x01\"", b"[1] 2", b"-", b"1.", b"1e"] {
            assert!(Value::parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = [b'['; 200];
        assert!(Value::parse(&deep).is_err());
        assert_eq!(Value::parse(b"\"1700000000\"").ok().and_then(|v| v.i64()), Some(1_700_000_000));
    }
}
