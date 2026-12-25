//! Checking and normalising URLs, for vetting the links in a message.
//!
//! [`Url::parse`] splits a URL reference into the parts RFC 3986 names and
//! refuses text that is not one. [`Url::write`] prints it back with a
//! lowercase scheme and everything that needs a percent-escape escaped. What
//! is accepted and what is printed agree with Go 1.27's `url.Parse` and
//! `URL.String` (gsmail vets links with those), which the tests check on
//! 20,000 recorded inputs.
//!
//! Every byte's role comes from one 256-entry table, so parsing is a single
//! pass per part. A [`Url`] borrows the text and nothing allocates, except
//! the output buffer when it has to grow.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// Why a URL did not parse.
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
    /// `[` anywhere in a host but its start.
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
            Error::ControlCharacter => "control character in URL",
            Error::MissingScheme => "URL starts with a colon",
            Error::ColonInFirstSegment => "colon in the first segment of a relative URL",
            Error::BadEscape => "bad percent-escape in URL",
            Error::BadHostCharacter => "character not allowed in a URL host",
            Error::BadIpLiteral => "misplaced '[' in URL host",
            Error::MissingBracket => "no ']' after '[' in URL host",
            Error::BadPort => "URL port is not a number",
            Error::BadIpv6 => "bad IPv6 address in URL host",
            Error::BadUserinfo => "character not allowed in URL userinfo",
        })
    }
}

impl core::error::Error for Error {}

// What a byte may do, one bit per question.
/// May stand in a path as written.
const PATH_OK: u8 = 1;
/// Stays bare when a path has to be re-escaped.
const PATH_BARE: u8 = 1 << 1;
/// May stand in a fragment as written.
const FRAG_OK: u8 = 1 << 2;
/// Stays bare when a fragment has to be re-escaped.
const FRAG_BARE: u8 = 1 << 3;
/// May stand in the userinfo.
const USER_OK: u8 = 1 << 4;
/// Stays bare when the userinfo is printed.
const USER_BARE: u8 = 1 << 5;
/// May stand in a host or an IPv6 zone.
const HOST_OK: u8 = 1 << 6;
/// May follow the first letter of a scheme.
const SCHEME: u8 = 1 << 7;

static ROLE: [u8; 256] = roles();

const fn listed(set: &[u8], c: u8) -> bool {
    let mut rest = set;
    while let [first, tail @ ..] = rest {
        if *first == c {
            return true;
        }
        rest = tail;
    }
    false
}

#[allow(clippy::indexing_slicing)] // Runs at compile time; the index is below 256.
const fn roles() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let c = i as u8;
        let mut role = 0;
        if c.is_ascii_alphanumeric() {
            role = 0xff;
        }
        if listed(b"-._~!$&'()*+,;=:@/[]", c) {
            role |= PATH_OK | FRAG_OK;
        }
        if listed(b"-._~$&+,;=:@/", c) {
            role |= PATH_BARE;
        }
        if c == b'?' {
            role |= FRAG_OK;
        }
        if listed(b"-._~!$&()*+,;=:@/?", c) {
            role |= FRAG_BARE;
        }
        if listed(b"-._~!$&'()*+,;=:@", c) {
            role |= USER_OK;
        }
        if listed(b"-._~$&+,;=", c) {
            role |= USER_BARE;
        }
        if c >= 0x80 || listed(b"-._~!\"$&'()*+,;<=>:]", c) {
            role |= HOST_OK;
        }
        if listed(b"+-.", c) {
            role |= SCHEME;
        }
        table[i] = role;
        i += 1;
    }
    table
}

#[inline]
fn has(c: u8, role: u8) -> bool {
    ROLE.get(usize::from(c)).is_some_and(|r| r & role != 0)
}

#[inline]
fn hex(c: Option<&u8>) -> Option<u8> {
    match c? {
        c @ b'0'..=b'9' => Some(c - b'0'),
        c @ b'a'..=b'f' => Some(c - b'a' + 10),
        c @ b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The next byte of percent-escaped text: its value, and whether it was
/// written as an escape. `Err` when a `%` lacks its two digits.
struct Bytes<'a>(core::slice::Iter<'a, u8>);

impl Iterator for Bytes<'_> {
    type Item = Result<(u8, bool), Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let c = *self.0.next()?;
        if c != b'%' {
            return Some(Ok((c, false)));
        }
        Some(match (hex(self.0.next()), hex(self.0.next())) {
            (Some(hi), Some(lo)) => Ok((hi << 4 | lo, true)),
            _ => Err(Error::BadEscape),
        })
    }
}

fn bytes(s: &str) -> Bytes<'_> {
    Bytes(s.as_bytes().iter())
}

/// Whether every byte outside an escape has `role`; `Err` on a bad escape.
fn all_have(s: &str, role: u8) -> Result<bool, Error> {
    let mut all = true;
    for b in bytes(s) {
        let (c, escaped) = b?;
        all &= escaped || has(c, role);
    }
    Ok(all)
}

/// Escaped text printed afresh: bytes with `role` bare, the rest as `%XX`.
fn respell(s: &str, role: u8, out: &mut Vec<u8>) {
    // `parse` has checked the escapes, so nothing is dropped here.
    for (c, _) in bytes(s).flatten() {
        put(c, has(c, role), out);
    }
}

fn put(c: u8, bare: bool, out: &mut Vec<u8>) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let digit = |n: u8| DIGITS.get(usize::from(n)).copied().unwrap_or(b'0');
    if bare {
        out.push(c);
    } else {
        out.extend_from_slice(&[b'%', digit(c >> 4), digit(c & 15)]);
    }
}

/// `s` cut at the first `at`: before it, and after it if it is there.
fn cut(s: &str, at: char) -> (&str, Option<&str>) {
    match s.split_once(at) {
        Some((before, after)) => (before, Some(after)),
        None => (s, None),
    }
}

/// `user[:password]@host[:port]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Authority<'a> {
    user: Option<(&'a str, Option<&'a str>)>,
    host: &'a str,
}

impl<'a> Authority<'a> {
    fn parse(text: &'a str, web: bool) -> Result<Authority<'a>, Error> {
        let (user, host) = match text.rsplit_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, text),
        };
        check_host(host, web)?;
        let user = match user {
            Some(u) if !all_have(u, USER_OK)? => return Err(Error::BadUserinfo),
            Some(u) => Some(cut(u, ':')),
            None => None,
        };
        Ok(Authority { user, host })
    }

    fn write(&self, out: &mut Vec<u8>) {
        if let Some((name, password)) = self.user {
            respell(name, USER_BARE, out);
            if let Some(p) = password {
                out.push(b':');
                respell(p, USER_BARE, out);
            }
            out.push(b'@');
        }
        // An escaped space can only be in a zone, and stays escaped, as does
        // `%25`. Any other ASCII byte that got past `check_host` prints bare.
        for (c, _) in bytes(self.host).flatten() {
            put(c, c.is_ascii() && c != b'%' && c != b' ', out);
        }
    }
}

/// A host, with its port. `web` is for http and https, where the port starts
/// at the first colon; other schemes may have more colons in the host.
fn check_host(host: &str, web: bool) -> Result<(), Error> {
    match host.rfind('[') {
        None => {
            let colon = if web { host.find(':') } else { host.rfind(':') };
            if let Some(port) = colon.and_then(|at| host.get(at..)) {
                check_port(port)?;
            }
            for b in bytes(host) {
                check_host_byte(b?)?;
            }
            Ok(())
        }
        Some(0) => {
            let (inside, port) =
                host.strip_prefix('[').and_then(|h| h.rsplit_once(']')).ok_or(Error::MissingBracket)?;
            check_port(port)?;
            let (address, zone) = match inside.split_once("%25") {
                Some((address, zone)) => (address, Some(zone)),
                None => (inside, None),
            };
            // The address itself has nothing to escape.
            if address.contains('%') {
                return Err(Error::BadEscape);
            }
            if zone == Some("") || address.parse::<core::net::Ipv6Addr>().is_err() {
                return Err(Error::BadIpv6);
            }
            for b in bytes(zone.unwrap_or("")) {
                match b? {
                    // In a zone an escape may hide any byte a host could show,
                    // and the few that would otherwise end or break it.
                    (b' ' | b'%' | b'[', true) => {}
                    (c, true) if !c.is_ascii() || !has(c, HOST_OK) => return Err(Error::BadEscape),
                    (_, true) => {}
                    raw => check_host_byte(raw)?,
                }
            }
            Ok(())
        }
        Some(_) => Err(Error::BadIpLiteral),
    }
}

fn check_host_byte(b: (u8, bool)) -> Result<(), Error> {
    match b {
        // Outside a zone, escapes are for `%` itself and non-ASCII names.
        (c, true) if c == b'%' || !c.is_ascii() => Ok(()),
        (_, true) => Err(Error::BadEscape),
        (c, false) if has(c, HOST_OK) => Ok(()),
        _ => Err(Error::BadHostCharacter),
    }
}

/// Nothing, or a colon and any number of digits.
fn check_port(port: &str) -> Result<(), Error> {
    match port.as_bytes() {
        [] => Ok(()),
        [b':', digits @ ..] if digits.iter().all(u8::is_ascii_digit) => Ok(()),
        _ => Err(Error::BadPort),
    }
}

/// What follows the scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body<'a> {
    /// `mailto:this`: kept as written.
    Opaque(&'a str),
    /// An authority, if there is a `//`, and a path.
    Path { authority: Option<Authority<'a>>, path: &'a str, clean: bool },
}

/// A parsed URL: slices of the text it came from, still encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url<'a> {
    scheme: &'a str,
    body: Body<'a>,
    /// Without its `?`.
    query: Option<&'a str>,
    /// Without its `#`.
    fragment: &'a str,
    fragment_clean: bool,
}

/// The scheme in front of a colon, if the text starts with one.
fn scheme_of(s: &str) -> Option<(&str, &str)> {
    let end = s.bytes().position(|c| !has(c, SCHEME))?;
    let (scheme, rest) = s.split_at_checked(end)?;
    let rest = rest.strip_prefix(':')?;
    scheme.starts_with(|c: char| c.is_ascii_alphabetic()).then_some((scheme, rest))
}

impl<'a> Url<'a> {
    /// Parse an absolute or relative URL.
    pub fn parse(raw: &'a str) -> Result<Url<'a>, Error> {
        let (main, fragment) = cut(raw, '#');
        if main.bytes().any(|c| c.is_ascii_control()) {
            return Err(Error::ControlCharacter);
        }
        let fragment = fragment.unwrap_or("");
        let fragment_clean = all_have(fragment, FRAG_OK)?;
        if main.starts_with(':') {
            return Err(Error::MissingScheme);
        }
        let (scheme, rest) = scheme_of(main).unwrap_or(("", main));
        let (rest, query) = cut(rest, '?');
        let body =
            if !scheme.is_empty() && !rest.starts_with('/') { Body::Opaque(rest) } else { Body::parse(scheme, rest)? };
        Ok(Url { scheme, body, query, fragment, fragment_clean })
    }

    /// The scheme as written; compare it without regard to case.
    pub fn scheme(&self) -> &'a str {
        self.scheme
    }

    /// The host (with any port) as written, still escaped.
    pub fn host(&self) -> &'a str {
        match self.body {
            Body::Path { authority: Some(a), .. } => a.host,
            _ => "",
        }
    }

    /// Append the URL, normalised.
    pub fn write(&self, out: &mut Vec<u8>) {
        if !self.scheme.is_empty() {
            out.extend(self.scheme.bytes().map(|c| c.to_ascii_lowercase()));
            out.push(b':');
        }
        match self.body {
            Body::Opaque(text) => out.extend_from_slice(text.as_bytes()),
            Body::Path { authority, path, clean } => write_path(self.scheme, authority, path, clean, out),
        }
        if let Some(q) = self.query {
            out.push(b'?');
            out.extend_from_slice(q.as_bytes());
        }
        if !self.fragment.is_empty() {
            out.push(b'#');
            if self.fragment_clean {
                out.extend_from_slice(self.fragment.as_bytes());
            } else {
                respell(self.fragment, FRAG_BARE, out);
            }
        }
    }
}

impl<'a> Body<'a> {
    fn parse(scheme: &str, rest: &'a str) -> Result<Body<'a>, Error> {
        // Without a scheme, three slashes are a path and not an empty host.
        let after = rest.strip_prefix("//").filter(|r| !scheme.is_empty() || !r.starts_with('/'));
        let (authority, path) = match after {
            Some(r) => {
                let (text, path) = r.split_at_checked(r.find('/').unwrap_or(r.len())).unwrap_or((r, ""));
                let web = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
                (Some(Authority::parse(text, web)?), path)
            }
            None => (None, rest),
        };
        if scheme.is_empty() && authority.is_none() && cut(path, '/').0.contains(':') {
            return Err(Error::ColonInFirstSegment);
        }
        Ok(Body::Path { authority, path, clean: all_have(path, PATH_OK)? })
    }
}

fn write_path(scheme: &str, authority: Option<Authority<'_>>, path: &str, clean: bool, out: &mut Vec<u8>) {
    match authority {
        // `x://` says no more than `x:`.
        Some(Authority { user: None, host: "" }) if path.is_empty() => {}
        Some(a) => {
            out.extend_from_slice(b"//");
            a.write(out);
        }
        None => {}
    }
    if path == "%2A" {
        // The one path spelled back to a bare byte: `*`, as in `OPTIONS *`.
        out.push(b'*');
    } else if clean {
        out.extend_from_slice(path.as_bytes());
    } else {
        // An escaped colon comes out bare, and must not read as a scheme's.
        if scheme.is_empty()
            && authority.is_none()
            && bytes(path).flatten().take_while(|&(c, _)| c != b'/').any(|(c, _)| c == b':')
        {
            out.extend_from_slice(b"./");
        }
        respell(path, PATH_BARE, out);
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
    fn prints_normalised() {
        for (raw, want) in [
            ("https://Example.com/a b?x=1#f g", "https://Example.com/a%20b?x=1#f%20g"),
            ("HTTP://u:p@h:80/%2A", "http://u:p@h:80/%2A"),
            ("%2A", "*"),
            ("mailto:a@b", "mailto:a@b"),
            ("x://", "x:"),
            ("x:////a", "x:////a"),
            ("a%3Ab/c d", "./a:b/c%20d"),
            ("//u%3a:p%3a@h", "//u%3A:p%3A@h"),
            ("//[::1%25en%200]:8", "//[::1%25en%200]:8"),
            ("//[::1%25%41%5b]", "//[::1%25A[]"),
            ("ftp://a:1:2/", "ftp://a:1:2/"),
            ("//é", "//%C3%A9"),
        ] {
            assert_eq!(s(raw).as_deref(), Some(want), "{raw}");
        }
    }

    #[test]
    fn says_what_is_wrong() {
        for (raw, want) in [
            ("a\u{1}", Error::ControlCharacter),
            (":x", Error::MissingScheme),
            ("1:x", Error::ColonInFirstSegment),
            ("/%4", Error::BadEscape),
            ("//%41", Error::BadEscape),
            ("//a b", Error::BadHostCharacter),
            ("//a[", Error::BadIpLiteral),
            ("//[::1", Error::MissingBracket),
            ("http://a:1:2/", Error::BadPort),
            ("http://[1.2.3.4]/", Error::BadIpv6),
            ("//[::1%25]", Error::BadIpv6),
            ("//a b@h", Error::BadUserinfo),
        ] {
            assert_eq!(Url::parse(raw), Err(want), "{raw}");
        }
    }
}
