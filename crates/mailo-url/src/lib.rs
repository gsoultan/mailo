//! URL parsing and printing as Go's `net/url` does it (Go 1.27): `Parse`
//! and `URL.String`, which gsmail's Outlook helpers use to vet links.
//!
//! [`Url::parse`] borrows the text and checks it exactly where Go's parser
//! would fail; [`Url::write`] appends what Go's `String` prints, decoding
//! and re-encoding on the fly. Neither allocates.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// Why a URL did not parse. The messages are Go's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A control byte (below 0x20, or 0x7f) before the fragment.
    ControlCharacter,
    /// The text starts with `:`.
    MissingScheme,
    /// A relative URL whose first segment has a colon.
    ColonInFirstSegment,
    /// A `%` not followed by two hex digits, or one a host may not carry.
    BadEscape,
    /// A host byte that must not appear unescaped.
    BadHostCharacter,
    /// `[` anywhere in a host but its start, or an IPv4 literal in brackets.
    BadIpLiteral,
    /// `[` without a closing `]`.
    MissingBracket,
    /// What follows the host is not `:digits`.
    BadPort,
    /// Not a valid IPv6 address between brackets.
    BadIpv6,
    /// A userinfo byte that must not appear.
    BadUserinfo,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::ControlCharacter => "net/url: invalid control character in URL",
            Error::MissingScheme => "missing protocol scheme",
            Error::ColonInFirstSegment => "first path segment in URL cannot contain colon",
            Error::BadEscape => "invalid URL escape",
            Error::BadHostCharacter => "invalid character in host name",
            Error::BadIpLiteral => "invalid IP-literal",
            Error::MissingBracket => "missing ']' in host",
            Error::BadPort => "invalid port after host",
            Error::BadIpv6 => "invalid host",
            Error::BadUserinfo => "net/url: invalid userinfo",
        })
    }
}

/// A parsed URL: slices of the text it came from, still encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Url<'a> {
    scheme: &'a str,
    opaque: &'a str,
    /// Username and, after the first `:`, the password.
    user: Option<(&'a str, Option<&'a str>)>,
    host: &'a str,
    path: &'a str,
    omit_host: bool,
    force_query: bool,
    query: &'a str,
    fragment: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Path,
    Host,
    Zone,
    UserPassword,
    Fragment,
}

/// Go's `shouldEscape` for the modes parsing uses.
fn should_escape(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if matches!(mode, Mode::Host | Mode::Zone)
        && matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        )
    {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Mode::Path => return c == b'?',
            Mode::UserPassword => return matches!(c, b'@' | b'/' | b'?' | b':'),
            Mode::Fragment => return false,
            Mode::Host | Mode::Zone => {}
        },
        _ => {}
    }
    !(mode == Mode::Fragment && matches!(c, b'!' | b'(' | b')' | b'*'))
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The checks of Go's `unescape`, without producing the result.
fn check_unescape(s: &[u8], mode: Mode) -> Result<(), Error> {
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if c == b'%' {
            let (Some(h), Some(l)) = (s.get(i + 1).copied().and_then(unhex), s.get(i + 2).copied().and_then(unhex))
            else {
                return Err(Error::BadEscape);
            };
            let is25 = h == 2 && l == 5;
            if mode == Mode::Host && h < 8 && !is25 {
                return Err(Error::BadEscape);
            }
            if mode == Mode::Zone {
                let v = h << 4 | l;
                if !is25 && v != b' ' && should_escape(v, Mode::Host) {
                    return Err(Error::BadEscape);
                }
            }
            i += 3;
        } else {
            if matches!(mode, Mode::Host | Mode::Zone) && c < 0x80 && should_escape(c, mode) {
                return Err(Error::BadHostCharacter);
            }
            i += 1;
        }
    }
    Ok(())
}

/// The bytes of an already checked escaped string, decoded.
fn decoded(s: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let mut i = 0;
    core::iter::from_fn(move || {
        let c = *s.get(i)?;
        if c == b'%' {
            let v = s.get(i + 1).copied().and_then(unhex).unwrap_or(0) << 4
                | s.get(i + 2).copied().and_then(unhex).unwrap_or(0);
            i += 3;
            Some(v)
        } else {
            i += 1;
            Some(c)
        }
    })
}

/// `%XX` for a byte.
fn pct(c: u8) -> [u8; 3] {
    let hex = |n: u8| if n < 10 { b'0' + n } else { b'A' + n - 10 };
    [b'%', hex(c >> 4), hex(c & 15)]
}

fn push_escaped(out: &mut Vec<u8>, c: u8, mode: Mode) {
    if should_escape(c, mode) {
        out.extend_from_slice(&pct(c));
    } else {
        out.push(c);
    }
}

/// `escape(unescape(s))`.
fn write_reescaped(out: &mut Vec<u8>, s: &[u8], mode: Mode) {
    for c in decoded(s) {
        push_escaped(out, c, mode);
    }
}

/// Whether `escape(unescape(s)) == s`.
fn reescape_is_same(s: &[u8], mode: Mode) -> bool {
    let mut j = 0;
    let mut buf = [0u8; 3];
    for c in decoded(s) {
        let e: &[u8] = if should_escape(c, mode) {
            buf = pct(c);
            &buf
        } else {
            buf[0] = c;
            buf.get(..1).unwrap_or_default()
        };
        if s.get(j..j + e.len()) != Some(e) {
            return false;
        }
        j += e.len();
    }
    j == s.len()
}

/// Go's `validEncoded`.
fn valid_encoded(s: &[u8], mode: Mode) -> bool {
    s.iter().all(|&c| {
        matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'['
                | b']'
                | b'%'
        ) || !should_escape(c, mode)
    })
}

fn valid_optional_port(port: &[u8]) -> bool {
    match port.split_first() {
        None => true,
        Some((b':', digits)) => digits.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    }
}

fn valid_userinfo(s: &[u8]) -> bool {
    s.iter().all(|&c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b':'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'@'
            )
    })
}

/// Go's `getScheme`: the scheme and the rest.
fn split_scheme(raw: &str) -> Result<(&str, &str), Error> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i != 0 => {}
            b':' if i == 0 => return Err(Error::MissingScheme),
            b':' => return Ok((raw.get(..i).unwrap_or(""), raw.get(i + 1..).unwrap_or(""))),
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

/// `netip.ParseAddr` accepting an IPv6 address (`s` is the part before any
/// zone, which is all ASCII; `zone` says whether a non-empty zone follows).
fn valid_ipv6(s: &[u8], has_zone: bool, zone_empty: bool) -> bool {
    // ParseAddr dispatches on the first '.', ':' or '%'.
    match s.iter().position(|&c| c == b'.' || c == b':') {
        Some(i) if s.get(i) == Some(&b':') => {}
        _ => return false,
    }
    if has_zone && zone_empty {
        return false;
    }
    let mut s = s;
    let mut ellipsis = false;
    if s.starts_with(b"::") {
        ellipsis = true;
        s = s.get(2..).unwrap_or_default();
        if s.is_empty() {
            return true;
        }
    }
    let mut i = 0;
    while i < 16 {
        let mut off = 0;
        let mut acc: u32 = 0;
        while let Some(d) = s.get(off).copied().and_then(unhex) {
            acc = (acc << 4) + u32::from(d);
            if off > 3 || acc > 0xffff {
                return false;
            }
            off += 1;
        }
        if off == 0 {
            return false;
        }
        if s.get(off) == Some(&b'.') {
            if !ellipsis && i != 12 || i + 4 > 16 {
                return false;
            }
            if !valid_ipv4(s) {
                return false;
            }
            s = &[];
            i += 4;
            break;
        }
        i += 2;
        s = s.get(off..).unwrap_or_default();
        if s.is_empty() {
            break;
        }
        if s.first() != Some(&b':') || s.len() == 1 {
            return false;
        }
        s = s.get(1..).unwrap_or_default();
        if s.first() == Some(&b':') {
            if ellipsis {
                return false;
            }
            ellipsis = true;
            s = s.get(1..).unwrap_or_default();
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return false;
    }
    if i < 16 { ellipsis } else { !ellipsis }
}

/// `parseIPv4Fields` on a whole string.
fn valid_ipv4(s: &[u8]) -> bool {
    let (mut val, mut pos, mut dig) = (0u32, 0, 0);
    for (i, &c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig == 1 && val == 0 {
                return false;
            }
            val = val * 10 + u32::from(c - b'0');
            dig += 1;
            if val > 255 {
                return false;
            }
        } else if c == b'.' {
            if i == 0 || i + 1 == s.len() || s.get(i - 1) == Some(&b'.') || pos == 3 {
                return false;
            }
            pos += 1;
            val = 0;
            dig = 0;
        } else {
            return false;
        }
    }
    pos == 3
}

/// Go's `parseHost`, checks only (the host is kept encoded).
fn check_host(scheme: &str, host: &str) -> Result<(), Error> {
    let h = host.as_bytes();
    match h.iter().rposition(|&c| c == b'[') {
        Some(0) => {
            let close = h.iter().rposition(|&c| c == b']').ok_or(Error::MissingBracket)?;
            let colon_port = h.get(close + 1..).unwrap_or_default();
            if !valid_optional_port(colon_port) {
                return Err(Error::BadPort);
            }
            let name = h.get(1..close).unwrap_or_default();
            let zone = name.windows(3).position(|w| w == b"%25");
            let part = zone.and_then(|z| name.get(..z)).unwrap_or(name);
            check_unescape(part, Mode::Host)?;
            if let Some(z) = zone {
                check_unescape(name.get(z..).unwrap_or_default(), Mode::Zone)?;
            }
            // An escape before the zone decodes to a byte >= 0x80, which no
            // address has.
            if part.contains(&b'%') {
                return Err(Error::BadIpv6);
            }
            // An IPv4 literal (or anything ParseAddr reads as one) is refused
            // either way; only IPv6 passes.
            let zone_empty = zone.is_some_and(|z| z + 3 == name.len());
            if !valid_ipv6(part, zone.is_some(), zone_empty) {
                return Err(
                    if part.iter().position(|&c| c == b'.' || c == b':').and_then(|i| part.get(i)) == Some(&b'.') {
                        Error::BadIpLiteral
                    } else {
                        Error::BadIpv6
                    },
                );
            }
            Ok(())
        }
        Some(_) => Err(Error::BadIpLiteral),
        None => {
            if let Some(first) = h.iter().position(|&c| c == b':') {
                let last = h.iter().rposition(|&c| c == b':').unwrap_or(first);
                // GODEBUG urlstrictcolons=1 (the default) keeps the first
                // colon for http and https.
                let i = if last != first && scheme != "http" && scheme != "https" { last } else { first };
                if !valid_optional_port(h.get(i..).unwrap_or_default()) {
                    return Err(Error::BadPort);
                }
            }
            check_unescape(h, Mode::Host)
        }
    }
}

impl<'a> Url<'a> {
    /// Go's `url.Parse`.
    pub fn parse(raw: &'a str) -> Result<Url<'a>, Error> {
        let (u, frag) = raw.split_once('#').unwrap_or((raw, ""));
        let mut url = Url::default();
        if u.bytes().any(|b| b < b' ' || b == 0x7f) {
            return Err(Error::ControlCharacter);
        }
        let (scheme, mut rest) = split_scheme(u)?;
        url.scheme = scheme;
        let scheme_is = |name: &str| scheme.eq_ignore_ascii_case(name);
        if rest.ends_with('?') && rest.bytes().filter(|&b| b == b'?').count() == 1 {
            url.force_query = true;
            rest = rest.get(..rest.len() - 1).unwrap_or("");
        } else if let Some((r, q)) = rest.split_once('?') {
            rest = r;
            url.query = q;
        }
        if !rest.starts_with('/') {
            if !scheme.is_empty() {
                url.opaque = rest;
                return url.with_fragment(frag);
            }
            if rest.split('/').next().unwrap_or("").contains(':') {
                return Err(Error::ColonInFirstSegment);
            }
        }
        if (!scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
            let mut authority = rest.get(2..).unwrap_or("");
            rest = "";
            if let Some(i) = authority.find('/') {
                rest = authority.get(i..).unwrap_or("");
                authority = authority.get(..i).unwrap_or("");
            }
            let (user, host) = match authority.rfind('@') {
                Some(i) => (Some(authority.get(..i).unwrap_or("")), authority.get(i + 1..).unwrap_or("")),
                None => (None, authority),
            };
            let http = if scheme_is("http") {
                "http"
            } else if scheme_is("https") {
                "https"
            } else {
                ""
            };
            check_host(http, host)?;
            url.host = host;
            if let Some(info) = user {
                if !valid_userinfo(info.as_bytes()) {
                    return Err(Error::BadUserinfo);
                }
                url.user = Some(match info.split_once(':') {
                    Some((name, pass)) => {
                        check_unescape(name.as_bytes(), Mode::UserPassword)?;
                        check_unescape(pass.as_bytes(), Mode::UserPassword)?;
                        (name, Some(pass))
                    }
                    None => {
                        check_unescape(info.as_bytes(), Mode::UserPassword)?;
                        (info, None)
                    }
                });
            }
        } else if !scheme.is_empty() && rest.starts_with('/') {
            url.omit_host = true;
        }
        check_unescape(rest.as_bytes(), Mode::Path)?;
        url.path = rest;
        url.with_fragment(frag)
    }

    fn with_fragment(mut self, frag: &'a str) -> Result<Url<'a>, Error> {
        check_unescape(frag.as_bytes(), Mode::Fragment)?;
        self.fragment = frag;
        Ok(self)
    }

    /// The scheme as written (Go lowercases it; compare without case).
    pub fn scheme(&self) -> &'a str {
        self.scheme
    }

    /// The host (with any port) as written, still escaped.
    pub fn host(&self) -> &'a str {
        self.host
    }

    /// Append what Go's `URL.String` prints.
    pub fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        for b in self.scheme.bytes() {
            out.push(b.to_ascii_lowercase());
        }
        if !self.scheme.is_empty() {
            out.push(b':');
        }
        if !self.opaque.is_empty() {
            out.extend_from_slice(self.opaque.as_bytes());
        } else {
            if (!self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some())
                && !(self.omit_host && self.host.is_empty() && self.user.is_none())
            {
                if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                    out.extend_from_slice(b"//");
                }
                if let Some((name, pass)) = self.user {
                    write_reescaped(out, name.as_bytes(), Mode::UserPassword);
                    if let Some(p) = pass {
                        out.push(b':');
                        write_reescaped(out, p.as_bytes(), Mode::UserPassword);
                    }
                    out.push(b'@');
                }
                write_reescaped(out, self.host.as_bytes(), Mode::Host);
            }
            let path_at = out.len();
            self.write_path(out);
            if self.omit_host
                && self.host.is_empty()
                && self.user.is_none()
                && out.get(path_at..path_at + 2) == Some(b"//")
            {
                out.splice(path_at..path_at + 1, *b"%2F");
            }
            if path_at < out.len() && out.get(path_at) != Some(&b'/') && !self.host.is_empty() {
                out.insert(path_at, b'/');
            }
            if path_at == start {
                let path = out.get(path_at..).unwrap_or_default();
                let seg = path.split(|&c| c == b'/').next().unwrap_or_default();
                if seg.contains(&b':') {
                    out.splice(path_at..path_at, *b"./");
                }
            }
        }
        if self.force_query || !self.query.is_empty() {
            out.push(b'?');
            out.extend_from_slice(self.query.as_bytes());
        }
        if !self.fragment.is_empty() {
            out.push(b'#');
            let f = self.fragment.as_bytes();
            if reescape_is_same(f, Mode::Fragment) || valid_encoded(f, Mode::Fragment) {
                out.extend_from_slice(f);
            } else {
                write_reescaped(out, f, Mode::Fragment);
            }
        }
    }

    /// Go's `EscapedPath`.
    fn write_path(&self, out: &mut Vec<u8>) {
        let p = self.path.as_bytes();
        let star = || decoded(p).eq(*b"*");
        if reescape_is_same(p, Mode::Path) {
            // RawPath is empty: Go prints escape(Path), which is p, but "*"
            // stays unescaped.
            out.extend_from_slice(if star() { b"*" } else { p });
        } else if valid_encoded(p, Mode::Path) {
            out.extend_from_slice(p);
        } else if star() {
            out.push(b'*');
        } else {
            write_reescaped(out, p, Mode::Path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(raw: &str) -> Option<String> {
        let u = Url::parse(raw).ok()?;
        let mut out = Vec::new();
        u.write(&mut out);
        String::from_utf8(out).ok()
    }

    #[test]
    fn round_trips() {
        assert_eq!(s("https://Example.com/a b?x=1#f g").as_deref(), Some("https://Example.com/a%20b?x=1#f%20g"));
        assert_eq!(s("HTTP://u:p@h:80/%2A").as_deref(), Some("http://u:p@h:80/%2A"));
        assert_eq!(s("%2A").as_deref(), Some("*"));
        assert_eq!(s("mailto:a@b").as_deref(), Some("mailto:a@b"));
        assert_eq!(s("http://[::1%25eth0]:8/").as_deref(), Some("http://[::1%25eth0]:8/"));
        assert_eq!(s(":x"), None);
        assert_eq!(s("a:b/c").as_deref(), Some("a:b/c"));
        assert_eq!(s("x:y"), Some("x:y".into()));
        assert_eq!(s("ab/c:d").as_deref(), Some("ab/c:d"));
        assert_eq!(s("http://a:1:2/"), None);
        assert_eq!(s("ftp://a:1:2/").as_deref(), Some("ftp://a:1:2/"));
        assert_eq!(s("http://[1.2.3.4]/"), None);
    }
}
