//! SASL for mail: the PLAIN, LOGIN, XOAUTH2 and OAUTHBEARER mechanisms,
//! from both ends, and the rule that credentials only travel over TLS.
//!
//! Clients build the response a mechanism sends ([`plain`], [`xoauth2`],
//! [`oauth_bearer`]); servers take it apart ([`parse_plain`],
//! [`parse_login`], [`parse_xoauth2`], [`parse_oauth_bearer`]). The bytes
//! here are the raw messages: SMTP, IMAP and POP3 each base64 them into
//! their own command, which this crate leaves to them.
//!
//! When a bearer token is refused, the server's challenge is a small JSON
//! object; [`parse_oauth_error`] reads its `status` and `scope`.
//!
//! ```
//! let mut msg = Vec::new();
//! mailo_sasl::plain("", "alice", "secret", &mut msg).unwrap();
//! let got = mailo_sasl::parse_plain(&msg).unwrap();
//! assert_eq!((got.user, got.pass), ("alice", "secret"));
//! mailo_sasl::wipe(&mut msg);
//! ```
//!
//! Nothing allocates beyond the caller's buffer, and parsing borrows from
//! its input. `no_std`, with `alloc` for `Vec`.
#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// A SASL mechanism mailo speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mechanism {
    /// `PLAIN` (RFC 4616): user name and password in one message.
    Plain,
    /// `LOGIN`: user name, then password, each answering a prompt.
    Login,
    /// `XOAUTH2`: an OAuth 2 bearer token (Google, Microsoft).
    XOAuth2,
    /// `OAUTHBEARER` (RFC 7628): an OAuth 2 bearer token.
    OAuthBearer,
}

impl Mechanism {
    /// Every mechanism, in the order [`Mechanisms::best_for_password`]
    /// and [`Mechanisms::best_for_token`] prefer within their kind.
    pub const ALL: [Mechanism; 4] = [Mechanism::Plain, Mechanism::Login, Mechanism::XOAuth2, Mechanism::OAuthBearer];

    /// The name as it is written on the wire, in upper case.
    pub const fn name(self) -> &'static str {
        match self {
            Mechanism::Plain => "PLAIN",
            Mechanism::Login => "LOGIN",
            Mechanism::XOAuth2 => "XOAUTH2",
            Mechanism::OAuthBearer => "OAUTHBEARER",
        }
    }

    /// The mechanism with this name, in any case.
    pub fn from_name(name: &[u8]) -> Option<Mechanism> {
        Mechanism::ALL.into_iter().find(|m| m.name().as_bytes().eq_ignore_ascii_case(name))
    }

    /// Whether the mechanism carries a bearer token rather than a password.
    pub const fn is_token(self) -> bool {
        matches!(self, Mechanism::XOAuth2 | Mechanism::OAuthBearer)
    }

    const fn bit(self) -> u8 {
        match self {
            Mechanism::Plain => 1,
            Mechanism::Login => 2,
            Mechanism::XOAuth2 => 4,
            Mechanism::OAuthBearer => 8,
        }
    }
}

impl fmt::Display for Mechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of mechanisms, such as those a server offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Mechanisms(u8);

impl Mechanisms {
    /// No mechanism.
    pub const NONE: Mechanisms = Mechanisms(0);

    /// Read a list of names separated by spaces, as in SMTP's
    /// `250-AUTH PLAIN LOGIN` or POP3's `SASL PLAIN XOAUTH2`. Names this
    /// crate does not know are skipped.
    pub fn parse(list: &[u8]) -> Mechanisms {
        let mut set = Mechanisms::NONE;
        for name in list.split(|b| b.is_ascii_whitespace()) {
            set.add_name(name);
        }
        set
    }

    /// Add the mechanism named `name`, if it is one this crate knows.
    pub fn add_name(&mut self, name: &[u8]) {
        if let Some(m) = Mechanism::from_name(name) {
            self.insert(m);
        }
    }

    /// Add `m`.
    pub fn insert(&mut self, m: Mechanism) {
        self.0 |= m.bit();
    }

    /// Whether `m` is in the set.
    pub const fn contains(self, m: Mechanism) -> bool {
        self.0 & m.bit() != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The mechanism to send a password with: `PLAIN`, else `LOGIN`.
    pub const fn best_for_password(self) -> Option<Mechanism> {
        if self.contains(Mechanism::Plain) {
            Some(Mechanism::Plain)
        } else if self.contains(Mechanism::Login) {
            Some(Mechanism::Login)
        } else {
            None
        }
    }

    /// The mechanism to send a bearer token with: `XOAUTH2`, which every
    /// large provider takes, else `OAUTHBEARER`.
    pub const fn best_for_token(self) -> Option<Mechanism> {
        if self.contains(Mechanism::XOAuth2) {
            Some(Mechanism::XOAuth2)
        } else if self.contains(Mechanism::OAuthBearer) {
            Some(Mechanism::OAuthBearer)
        } else {
            None
        }
    }

    /// The mechanisms in the set, in [`Mechanism::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = Mechanism> {
        Mechanism::ALL.into_iter().filter(move |m| self.contains(*m))
    }
}

impl FromIterator<Mechanism> for Mechanisms {
    fn from_iter<I: IntoIterator<Item = Mechanism>>(iter: I) -> Mechanisms {
        let mut set = Mechanisms::NONE;
        for m in iter {
            set.insert(m);
        }
        set
    }
}

/// Why credentials could not be sent or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The connection is not encrypted, and plain-text authentication was
    /// not allowed.
    InsecureTransport,
    /// A field holds a byte the mechanism uses as a separator (NUL for
    /// PLAIN and LOGIN, control characters for the OAuth mechanisms), so
    /// the message would be read differently from what was meant.
    BadCharacter,
    /// The user name is empty (refused when reading a message only).
    EmptyUser,
    /// The message is not shaped as the mechanism requires.
    Malformed,
    /// A field is not UTF-8.
    NotUtf8,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InsecureTransport => "refusing to send credentials over a connection without TLS",
            Error::BadCharacter => "a separator character in the credentials",
            Error::EmptyUser => "an empty user name",
            Error::Malformed => "a malformed SASL message",
            Error::NotUtf8 => "credentials that are not UTF-8",
        })
    }
}

impl core::error::Error for Error {}

/// Allow credentials onto a connection only if it is encrypted, or if
/// the caller chose to allow plain text (a local relay, a test).
///
/// Without this a man in the middle who strips `STARTTLS` would collect
/// the password or token.
pub const fn require_tls(tls: bool, allow_plaintext: bool) -> Result<(), Error> {
    if tls || allow_plaintext { Ok(()) } else { Err(Error::InsecureTransport) }
}

/// Whether `host` names the loopback interface (`localhost`, `127.x.x.x`,
/// `::1`, with or without brackets), where plain text cannot be read from
/// the network. Go's `net/smtp` lets PLAIN through to such hosts; callers
/// can do the same by passing this to [`require_tls`].
pub fn is_loopback(host: &str) -> bool {
    let h = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if h.eq_ignore_ascii_case("localhost") || h == "::1" || h.eq_ignore_ascii_case("0:0:0:0:0:0:0:1") {
        return true;
    }
    let mut parts = h.split('.');
    if parts.next() != Some("127") {
        return false;
    }
    let mut n = 1;
    for p in parts {
        n += 1;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u8>().is_err() {
            return false;
        }
    }
    n == 4
}

/// Overwrite `buf` with zeros and empty it, so that a password or token
/// does not linger in a buffer that is used again.
pub fn wipe(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(&mut *buf);
    buf.clear();
}

fn has_nul(s: &str) -> bool {
    s.as_bytes().contains(&0)
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// The `PLAIN` message (RFC 4616): `authzid NUL user NUL pass`, appended
/// to `out`. `authzid` is usually empty: act as `user` itself.
pub fn plain(authzid: &str, user: &str, pass: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    if has_nul(authzid) || has_nul(user) || has_nul(pass) {
        return Err(Error::BadCharacter);
    }
    out.reserve(authzid.len() + user.len() + pass.len() + 2);
    out.extend_from_slice(authzid.as_bytes());
    out.push(0);
    out.extend_from_slice(user.as_bytes());
    out.push(0);
    out.extend_from_slice(pass.as_bytes());
    Ok(())
}

/// Check a user name and password before sending them by any means:
/// `LOGIN`, which sends each alone in answer to a prompt, or a protocol's
/// own command (IMAP `LOGIN`, POP3 `USER`/`PASS`). A NUL in either is
/// refused, as for PLAIN, since servers commonly join them with one.
///
/// The builders here do not refuse an empty user name, as Go's `net/smtp`
/// does not: whether it is valid is the server's call. The parsers do.
pub fn check_password(user: &str, pass: &str) -> Result<(), Error> {
    if has_nul(user) || has_nul(pass) { Err(Error::BadCharacter) } else { Ok(()) }
}

/// Check a user name and bearer token for `XOAUTH2` or `OAUTHBEARER`: no
/// control characters, which separate their fields.
pub fn check_token(user: &str, token: &str) -> Result<(), Error> {
    if has_control(user) || has_control(token) { Err(Error::BadCharacter) } else { Ok(()) }
}

/// The `XOAUTH2` message: `user=U ^A auth=Bearer T ^A ^A`, appended to
/// `out`.
pub fn xoauth2(user: &str, token: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    check_token(user, token)?;
    out.reserve(user.len() + token.len() + 22);
    out.extend_from_slice(b"user=");
    out.extend_from_slice(user.as_bytes());
    out.extend_from_slice(b"\x01auth=Bearer ");
    out.extend_from_slice(token.as_bytes());
    out.extend_from_slice(b"\x01\x01");
    Ok(())
}

/// The `OAUTHBEARER` message (RFC 7628): `n,a=U, ^A auth=Bearer T ^A ^A`,
/// appended to `out`. `,` and `=` in the user name are escaped as
/// `=2C` and `=3D` (RFC 5801).
pub fn oauth_bearer(user: &str, token: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    check_token(user, token)?;
    out.reserve(user.len() + token.len() + 22);
    out.extend_from_slice(b"n,a=");
    for b in user.bytes() {
        match b {
            b',' => out.extend_from_slice(b"=2C"),
            b'=' => out.extend_from_slice(b"=3D"),
            b => out.push(b),
        }
    }
    out.extend_from_slice(b",\x01auth=Bearer ");
    out.extend_from_slice(token.as_bytes());
    out.extend_from_slice(b"\x01\x01");
    Ok(())
}

/// The message to answer an OAuth error challenge with: one `^A`
/// (RFC 7628 §3.2.3). XOAUTH2 servers take it or an empty line.
pub const OAUTH_ABORT: &[u8] = b"\x01";

/// A user name and password read from a `PLAIN` or `LOGIN` exchange.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Password<'a> {
    /// Whom to act as; empty when the user acts as itself.
    pub authzid: &'a str,
    /// The user name. Never empty.
    pub user: &'a str,
    /// The password.
    pub pass: &'a str,
}

impl fmt::Debug for Password<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Password").field("authzid", &self.authzid).field("user", &self.user).finish_non_exhaustive()
    }
}

fn utf8(b: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(b).map_err(|_| Error::NotUtf8)
}

/// Read a `PLAIN` message: exactly two NULs, a user name that is not
/// empty.
pub fn parse_plain(msg: &[u8]) -> Result<Password<'_>, Error> {
    let mut parts = msg.splitn(3, |b| *b == 0);
    let (Some(authzid), Some(user), Some(pass)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::Malformed);
    };
    if pass.contains(&0) {
        return Err(Error::Malformed);
    }
    if user.is_empty() {
        return Err(Error::EmptyUser);
    }
    Ok(Password { authzid: utf8(authzid)?, user: utf8(user)?, pass: utf8(pass)? })
}

/// Read the two answers of a `LOGIN` exchange, already base64-decoded.
pub fn parse_login<'a>(user: &'a [u8], pass: &'a [u8]) -> Result<Password<'a>, Error> {
    if user.is_empty() {
        return Err(Error::EmptyUser);
    }
    if user.contains(&0) || pass.contains(&0) {
        return Err(Error::BadCharacter);
    }
    Ok(Password { authzid: "", user: utf8(user)?, pass: utf8(pass)? })
}

/// A bearer token read from an `XOAUTH2` or `OAUTHBEARER` message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bearer<'a> {
    /// The user name, as sent. In `OAUTHBEARER` it may still hold `=2C`
    /// and `=3D`; [`Bearer::user_eq`] and [`unescape_saslname`] read
    /// them. Empty if an `OAUTHBEARER` client named no one.
    pub user: &'a str,
    /// The access token.
    pub token: &'a str,
    /// The `host=` field of an `OAUTHBEARER` message, if any.
    pub host: Option<&'a str>,
    /// The `port=` field of an `OAUTHBEARER` message, if any.
    pub port: Option<u16>,
    /// Whether `user` is in `OAUTHBEARER`'s escaped form.
    escaped: bool,
}

impl fmt::Debug for Bearer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bearer")
            .field("user", &self.user)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Bearer<'_> {
    /// Whether the user name, unescaped, is `name`.
    pub fn user_eq(&self, name: &str) -> bool {
        if !self.escaped {
            return self.user == name;
        }
        let mut want = name.bytes();
        let mut got = Unescape(self.user.as_bytes());
        loop {
            match (got.next(), want.next()) {
                (None, None) => return true,
                (Some(Ok(a)), Some(b)) if a == b => {}
                _ => return false,
            }
        }
    }
}

/// Bytes of a saslname with `=2C` and `=3D` turned back into `,` and `=`.
struct Unescape<'a>(&'a [u8]);

impl Iterator for Unescape<'_> {
    type Item = Result<u8, Error>;
    fn next(&mut self) -> Option<Result<u8, Error>> {
        let (&b, rest) = self.0.split_first()?;
        if b != b'=' {
            self.0 = rest;
            return Some(Ok(b));
        }
        let r = match rest {
            [b'2', c, tail @ ..] if c.eq_ignore_ascii_case(&b'c') => {
                self.0 = tail;
                Ok(b',')
            }
            [b'3', d, tail @ ..] if d.eq_ignore_ascii_case(&b'd') => {
                self.0 = tail;
                Ok(b'=')
            }
            _ => {
                self.0 = &[];
                Err(Error::Malformed)
            }
        };
        Some(r)
    }
}

/// Append an `OAUTHBEARER` user name to `out` with `=2C` and `=3D`
/// turned back into `,` and `=`.
pub fn unescape_saslname(name: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    for b in Unescape(name.as_bytes()) {
        out.push(b?);
    }
    Ok(())
}

/// Read an `XOAUTH2` message.
pub fn parse_xoauth2(msg: &[u8]) -> Result<Bearer<'_>, Error> {
    let body = msg.strip_suffix(b"\x01\x01").ok_or(Error::Malformed)?;
    let mut user = None;
    let mut token = None;
    for field in body.split(|b| *b == 1) {
        if let Some(u) = field.strip_prefix(b"user=") {
            if user.replace(u).is_some() {
                return Err(Error::Malformed);
            }
        } else if let Some(t) = strip_bearer(field) {
            if token.replace(t).is_some() {
                return Err(Error::Malformed);
            }
        }
    }
    let (Some(user), Some(token)) = (user, token) else {
        return Err(Error::Malformed);
    };
    if user.is_empty() {
        return Err(Error::EmptyUser);
    }
    Ok(Bearer { user: utf8(user)?, token: utf8(token)?, host: None, port: None, escaped: false })
}

/// `auth=Bearer <token>`, the scheme in any case (RFC 6750 §2.1).
fn strip_bearer(field: &[u8]) -> Option<&[u8]> {
    let v = field.strip_prefix(b"auth=")?;
    let (scheme, rest) = v.split_at_checked(7)?;
    if !scheme.eq_ignore_ascii_case(b"bearer ") {
        return None;
    }
    let t = rest.trim_ascii();
    if t.is_empty() { None } else { Some(t) }
}

/// Read an `OAUTHBEARER` message (RFC 7628 §3.1).
pub fn parse_oauth_bearer(msg: &[u8]) -> Result<Bearer<'_>, Error> {
    // gs2-header: cbind-flag "," [authzid] ","
    let rest = match msg {
        [b'n' | b'y', b',', rest @ ..] => rest,
        _ => return Err(Error::Malformed),
    };
    let comma = rest.iter().position(|b| *b == b',').ok_or(Error::Malformed)?;
    let (authz, rest) = rest.split_at(comma);
    let user: &[u8] = match authz {
        [] => b"",
        [b'a', b'=', name @ ..] => name,
        _ => return Err(Error::Malformed),
    };
    let rest = rest.get(1..).ok_or(Error::Malformed)?;
    let body = rest.strip_prefix(b"\x01").ok_or(Error::Malformed)?;
    let body = body.strip_suffix(b"\x01\x01").ok_or(Error::Malformed)?;
    let mut token = None;
    let mut host = None;
    let mut port = None;
    for field in body.split(|b| *b == 1) {
        if let Some(t) = strip_bearer(field) {
            if token.replace(t).is_some() {
                return Err(Error::Malformed);
            }
        } else if let Some(h) = field.strip_prefix(b"host=") {
            host = Some(utf8(h)?);
        } else if let Some(p) = field.strip_prefix(b"port=") {
            port = Some(utf8(p)?.parse().map_err(|_| Error::Malformed)?);
        } else if field.is_empty() || !field.contains(&b'=') {
            return Err(Error::Malformed);
        }
    }
    let token = token.ok_or(Error::Malformed)?;
    let user = utf8(user)?;
    for b in Unescape(user.as_bytes()) {
        b?;
    }
    Ok(Bearer { user, token: utf8(token)?, host, port, escaped: true })
}

/// The JSON a server sends when it refuses a bearer token, as in
/// `{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OAuthError<'a> {
    /// The HTTP-style status, such as `401` (bad token) or `400`.
    pub status: Option<&'a str>,
    /// The scope the token needs.
    pub scope: Option<&'a str>,
    /// The schemes the server takes.
    pub schemes: Option<&'a str>,
}

impl OAuthError<'_> {
    /// Whether the token was refused as invalid or expired (`401`), so a
    /// fresh one may work.
    pub fn is_expired(&self) -> bool {
        self.status == Some("401")
    }
}

/// Read the error a server sends in answer to a bearer token, already
/// base64-decoded. Only flat string and number members are read; a value
/// with an escape is left out rather than copied.
pub fn parse_oauth_error(json: &[u8]) -> Result<OAuthError<'_>, Error> {
    let mut p = json.trim_ascii();
    p = p.strip_prefix(b"{").ok_or(Error::Malformed)?;
    p = p.strip_suffix(b"}").ok_or(Error::Malformed)?;
    let mut e = OAuthError::default();
    let mut s = p.trim_ascii();
    while !s.is_empty() {
        let (key, rest) = json_string(s).ok_or(Error::Malformed)?;
        let rest = rest.trim_ascii_start().strip_prefix(b":").ok_or(Error::Malformed)?.trim_ascii_start();
        let (value, rest) = match rest.first() {
            Some(b'"') => {
                let (v, r) = json_string(rest).ok_or(Error::Malformed)?;
                (v, r)
            }
            Some(_) => {
                let end = rest.iter().position(|b| *b == b',' || b.is_ascii_whitespace()).unwrap_or(rest.len());
                let (v, r) = rest.split_at(end);
                if !v.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')) {
                    return Err(Error::Malformed);
                }
                (Some(v), r)
            }
            None => return Err(Error::Malformed),
        };
        if let (Some(k), Some(v)) = (key, value) {
            let v = utf8(v)?;
            match k {
                b"status" => e.status = Some(v),
                b"scope" => e.scope = Some(v),
                b"schemes" => e.schemes = Some(v),
                _ => {}
            }
        }
        s = rest.trim_ascii_start();
        if let Some(r) = s.strip_prefix(b",") {
            s = r.trim_ascii_start();
            if s.is_empty() {
                return Err(Error::Malformed);
            }
        } else if !s.is_empty() {
            return Err(Error::Malformed);
        }
    }
    Ok(e)
}

/// A JSON string at the start of `s`: its bytes (`None` if it holds an
/// escape, which this reader does not decode) and what follows it.
fn json_string(s: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    let body = s.strip_prefix(b"\"")?;
    let mut escaped = false;
    let mut i = 0;
    while let Some(&b) = body.get(i) {
        match b {
            b'\\' => {
                escaped = true;
                i += 2;
                continue;
            }
            b'"' => {
                let (v, rest) = body.split_at(i);
                let rest = rest.get(1..)?;
                return Some(((!escaped).then_some(v), rest));
            }
            0..=0x1f => return None,
            _ => i += 1,
        }
    }
    None
}
