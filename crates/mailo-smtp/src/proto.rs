//! The SMTP protocol without I/O: reply parsing, EHLO extensions, command
//! formatting, envelope checks and DATA dot-stuffing (RFC 5321, RFC 3463,
//! RFC 1870, RFC 6152, RFC 6531, RFC 2920, RFC 4954).
//!
//! Every function appends to or reads from caller-owned buffers, so a
//! client that reuses them allocates nothing per message.

use core::fmt;
use core::ops::Range;

/// Longest reply line accepted, CRLF included. RFC 5321 §4.5.3.1.5 sets
/// 512; servers are generous with text, so allow more but stay bounded.
pub const MAX_REPLY_LINE: usize = 4096;
/// Most lines accepted in one multi-line reply.
pub const MAX_REPLY_LINES: usize = 256;

/// An enhanced status code (RFC 3463), such as `5.1.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Enhanced {
    /// 2, 4 or 5.
    pub class: u8,
    /// Subject.
    pub subject: u16,
    /// Detail.
    pub detail: u16,
}

impl fmt::Display for Enhanced {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

/// Why a reply could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplyError {
    /// A line did not start with a three-digit code and a separator.
    Malformed,
    /// A continuation line carried a different code than the first.
    CodeChanged,
    /// Too many lines, or a line too long.
    TooLong,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReplyError::Malformed => "malformed SMTP reply line",
            ReplyError::CodeChanged => "SMTP reply code changed between lines",
            ReplyError::TooLong => "SMTP reply too long",
        })
    }
}

impl core::error::Error for ReplyError {}

/// One complete reply, borrowed from the reader's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply<'a> {
    /// The three-digit code.
    pub code: u16,
    /// The enhanced status code at the start of the first line, if any.
    pub enhanced: Option<Enhanced>,
    /// The text of every line, each without its code, separator and CRLF,
    /// joined with `\n`.
    pub text: &'a str,
}

impl Reply<'_> {
    /// 2xx.
    pub fn is_positive(&self) -> bool {
        (200..300).contains(&self.code)
    }
    /// 3xx (more input wanted: DATA, AUTH challenges).
    pub fn is_intermediate(&self) -> bool {
        (300..400).contains(&self.code)
    }
    /// 4xx: try again later.
    pub fn is_transient(&self) -> bool {
        (400..500).contains(&self.code)
    }
    /// 5xx: do not retry as is.
    pub fn is_permanent(&self) -> bool {
        (500..600).contains(&self.code)
    }
    /// The text of each line.
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.text.split('\n')
    }
}

/// Assembles a reply from lines as they arrive.
#[derive(Debug, Default)]
pub struct ReplyReader {
    text: Vec<u8>,
    code: Option<u16>,
    lines: usize,
}

/// What [`ReplyReader::line`] made of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// A continuation line: more follow.
    More,
    /// The last line: the reply is complete.
    Done,
}

impl ReplyReader {
    /// An empty reader.
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget any partial reply.
    pub fn clear(&mut self) {
        self.text.clear();
        self.code = None;
        self.lines = 0;
    }

    /// Feed one line, with or without its CRLF.
    pub fn line(&mut self, raw: &[u8]) -> Result<Line, ReplyError> {
        if raw.len() > MAX_REPLY_LINE {
            return Err(ReplyError::TooLong);
        }
        self.lines += 1;
        if self.lines > MAX_REPLY_LINES {
            return Err(ReplyError::TooLong);
        }
        let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let (code, sep, rest) = match raw {
            [a, b, c, rest @ ..] if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() => {
                let code = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
                match rest {
                    [] => (code, b' ', &[][..]),
                    [s @ (b' ' | b'-'), text @ ..] => (code, *s, text),
                    _ => return Err(ReplyError::Malformed),
                }
            }
            _ => return Err(ReplyError::Malformed),
        };
        if !(200..600).contains(&code) {
            return Err(ReplyError::Malformed);
        }
        match self.code {
            Some(c) if c != code => return Err(ReplyError::CodeChanged),
            Some(_) => self.text.push(b'\n'),
            None => self.code = Some(code),
        }
        // Keep the text printable so it is safe to log and to show.
        self.text
            .extend(rest.iter().map(|&c| if c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80 { c } else { b'?' }));
        Ok(if sep == b'-' { Line::More } else { Line::Done })
    }

    /// The complete reply, after [`line`](Self::line) returned
    /// [`Line::Done`].
    pub fn reply(&self) -> Reply<'_> {
        let text = core::str::from_utf8(&self.text).unwrap_or("(reply text is not UTF-8)");
        let code = self.code.unwrap_or(0);
        Reply { code, enhanced: parse_enhanced(text, code), text }
    }
}

fn parse_enhanced(text: &str, code: u16) -> Option<Enhanced> {
    let word = text.split([' ', '\n']).next()?;
    let mut it = word.split('.');
    let class: u8 = it.next()?.parse().ok()?;
    let subject: u16 = it.next()?.parse().ok()?;
    let detail: u16 = it.next()?.parse().ok()?;
    if it.next().is_some()
        || !matches!(class, 2 | 4 | 5)
        || u16::from(class) != code / 100
        || subject > 999
        || detail > 999
    {
        return None;
    }
    Some(Enhanced { class, subject, detail })
}

/// SASL mechanisms this client can use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthMechanisms {
    /// `PLAIN` (RFC 4616).
    pub plain: bool,
    /// `LOGIN` (de facto).
    pub login: bool,
    /// `XOAUTH2` (Google, Microsoft).
    pub xoauth2: bool,
    /// `OAUTHBEARER` (RFC 7628).
    pub oauth_bearer: bool,
}

/// What a server offered in its EHLO reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extensions {
    /// `STARTTLS` (RFC 3207).
    pub starttls: bool,
    /// `PIPELINING` (RFC 2920).
    pub pipelining: bool,
    /// `8BITMIME` (RFC 6152).
    pub eight_bit_mime: bool,
    /// `SMTPUTF8` (RFC 6531).
    pub smtputf8: bool,
    /// `ENHANCEDSTATUSCODES` (RFC 2034).
    pub enhanced_status_codes: bool,
    /// `CHUNKING` (RFC 3030).
    pub chunking: bool,
    /// `SIZE` (RFC 1870): `Some(0)` means no fixed limit.
    pub size: Option<u64>,
    /// `AUTH` mechanisms.
    pub auth: AuthMechanisms,
}

impl Extensions {
    /// Read the extensions from an EHLO reply (the first line is the
    /// greeting and is skipped).
    pub fn parse(reply: &Reply<'_>) -> Extensions {
        let mut e = Extensions::default();
        for line in reply.lines().skip(1) {
            let mut words = line.split_ascii_whitespace();
            let Some(kw) = words.next() else { continue };
            // Some servers advertise `AUTH=LOGIN PLAIN` (an old form).
            let (kw, inline) = match kw.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (kw, None),
            };
            match kw.to_ascii_uppercase().as_str() {
                "STARTTLS" => e.starttls = true,
                "PIPELINING" => e.pipelining = true,
                "8BITMIME" => e.eight_bit_mime = true,
                "SMTPUTF8" => e.smtputf8 = true,
                "ENHANCEDSTATUSCODES" => e.enhanced_status_codes = true,
                "CHUNKING" => e.chunking = true,
                "SIZE" => e.size = Some(words.next().and_then(|n| n.parse().ok()).unwrap_or(0)),
                "AUTH" => {
                    for m in inline.into_iter().chain(words) {
                        match m.to_ascii_uppercase().as_str() {
                            "PLAIN" => e.auth.plain = true,
                            "LOGIN" => e.auth.login = true,
                            "XOAUTH2" => e.auth.xoauth2 = true,
                            "OAUTHBEARER" => e.auth.oauth_bearer = true,
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        e
    }
}

/// Why an envelope address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// Empty (only the null sender `<>` may be empty, via
    /// [`mail_from`] with `""`).
    Empty,
    /// Longer than 254 bytes.
    TooLong,
    /// Contains CR, LF, NUL, a space, `<` or `>`: could inject commands.
    Forbidden,
    /// No `@`, or nothing on one side of it.
    NoDomain,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AddressError::Empty => "empty envelope address",
            AddressError::TooLong => "envelope address longer than 254 bytes",
            AddressError::Forbidden => "envelope address contains a forbidden character",
            AddressError::NoDomain => "envelope address has no local part or domain",
        })
    }
}

impl core::error::Error for AddressError {}

/// Check an envelope address (a bare `local@domain`). Returns whether it
/// needs SMTPUTF8 (non-ASCII).
pub fn check_address(addr: &str) -> Result<bool, AddressError> {
    let b = addr.as_bytes();
    if b.is_empty() {
        return Err(AddressError::Empty);
    }
    if b.len() > 254 {
        return Err(AddressError::TooLong);
    }
    if b.iter().any(|&c| c < 0x21 || c == 0x7f || c == b'<' || c == b'>') {
        return Err(AddressError::Forbidden);
    }
    match addr.rsplit_once('@') {
        Some((l, d)) if !l.is_empty() && !d.is_empty() => Ok(!addr.is_ascii()),
        _ => Err(AddressError::NoDomain),
    }
}

/// Parameters of `MAIL FROM`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MailParams {
    /// `SIZE=` (only when the server offers SIZE).
    pub size: Option<u64>,
    /// `BODY=8BITMIME`.
    pub eight_bit: bool,
    /// `SMTPUTF8`.
    pub smtputf8: bool,
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    let mut n = v;
    loop {
        i -= 1;
        if let Some(d) = buf.get_mut(i) {
            *d = b'0' + (n % 10) as u8;
        }
        n /= 10;
        if n == 0 || i == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(i..).unwrap_or_default());
}

/// `EHLO name` or `HELO name`.
pub fn hello(out: &mut Vec<u8>, extended: bool, name: &str) {
    out.extend_from_slice(if extended { b"EHLO " } else { b"HELO " });
    // The name comes from configuration; keep it on one line regardless.
    out.extend(name.bytes().filter(|&c| c > 0x20 && c != 0x7f));
    out.extend_from_slice(b"\r\n");
}

/// `MAIL FROM:<addr>` with parameters. `addr` must have passed
/// [`check_address`], or be empty for the null sender.
pub fn mail_from(out: &mut Vec<u8>, addr: &str, p: MailParams) {
    out.extend_from_slice(b"MAIL FROM:<");
    out.extend_from_slice(addr.as_bytes());
    out.push(b'>');
    if let Some(n) = p.size {
        out.extend_from_slice(b" SIZE=");
        push_u64(out, n);
    }
    if p.eight_bit {
        out.extend_from_slice(b" BODY=8BITMIME");
    }
    if p.smtputf8 {
        out.extend_from_slice(b" SMTPUTF8");
    }
    out.extend_from_slice(b"\r\n");
}

/// `RCPT TO:<addr>`.
pub fn rcpt_to(out: &mut Vec<u8>, addr: &str) {
    out.extend_from_slice(b"RCPT TO:<");
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(b">\r\n");
}

/// `AUTH <mech> <base64(msg)>`, where `build` writes the mechanism's
/// message into `scratch`, which is wiped after.
fn auth_line(
    out: &mut Vec<u8>,
    mech: &[u8],
    scratch: &mut Vec<u8>,
    build: impl FnOnce(&mut Vec<u8>) -> Result<(), mailo_sasl::Error>,
) -> Result<(), mailo_sasl::Error> {
    scratch.clear();
    let r = build(scratch);
    if r.is_ok() {
        out.extend_from_slice(b"AUTH ");
        out.extend_from_slice(mech);
        out.push(b' ');
        mailo_codec::base64_encode(scratch, out);
        out.extend_from_slice(b"\r\n");
    }
    wipe(scratch);
    r
}

/// `AUTH PLAIN <base64(\0user\0pass)>`, built in `scratch`.
/// Writes nothing if a field holds a separator; [`try_auth_plain`] says so.
pub fn auth_plain(out: &mut Vec<u8>, user: &str, pass: &str, scratch: &mut Vec<u8>) {
    let _ = try_auth_plain(out, user, pass, scratch);
}

/// [`auth_plain`], refusing a field that holds a separator.
pub fn try_auth_plain(
    out: &mut Vec<u8>,
    user: &str,
    pass: &str,
    scratch: &mut Vec<u8>,
) -> Result<(), mailo_sasl::Error> {
    auth_line(out, b"PLAIN", scratch, |m| mailo_sasl::plain("", user, pass, m))
}

/// `AUTH XOAUTH2 <base64(user=..^Aauth=Bearer ..^A^A)>`.
/// Writes nothing if a field holds a separator; [`try_auth_xoauth2`] says so.
pub fn auth_xoauth2(out: &mut Vec<u8>, user: &str, token: &str, scratch: &mut Vec<u8>) {
    let _ = try_auth_xoauth2(out, user, token, scratch);
}

/// [`auth_xoauth2`], refusing a field that holds a separator.
pub fn try_auth_xoauth2(
    out: &mut Vec<u8>,
    user: &str,
    token: &str,
    scratch: &mut Vec<u8>,
) -> Result<(), mailo_sasl::Error> {
    auth_line(out, b"XOAUTH2", scratch, |m| mailo_sasl::xoauth2(user, token, m))
}

/// `AUTH OAUTHBEARER <base64(n,a=..,^Aauth=Bearer ..^A^A)>` (RFC 7628).
/// Writes nothing if a field holds a separator; [`try_auth_oauth_bearer`] says so.
pub fn auth_oauth_bearer(out: &mut Vec<u8>, user: &str, token: &str, scratch: &mut Vec<u8>) {
    let _ = try_auth_oauth_bearer(out, user, token, scratch);
}

/// [`auth_oauth_bearer`], refusing a field that holds a separator.
pub fn try_auth_oauth_bearer(
    out: &mut Vec<u8>,
    user: &str,
    token: &str,
    scratch: &mut Vec<u8>,
) -> Result<(), mailo_sasl::Error> {
    auth_line(out, b"OAUTHBEARER", scratch, |m| mailo_sasl::oauth_bearer(user, token, m))
}

/// One base64 line (for AUTH LOGIN's answers).
pub fn base64_line(out: &mut Vec<u8>, data: &[u8]) {
    mailo_codec::base64_encode(data, out);
    out.extend_from_slice(b"\r\n");
}

/// Zero a buffer that held a secret and empty it.
pub use mailo_sasl::wipe;

/// Append `msg` as DATA content: line endings normalised to CRLF, lines
/// that start with `.` doubled (RFC 5321 §4.5.2), and the `CRLF.CRLF`
/// terminator. Returns whether the message has 8-bit bytes.
pub fn dot_stuff(msg: &[u8], out: &mut Vec<u8>) -> bool {
    let eight = lines(msg, out, true);
    out.extend_from_slice(b".\r\n");
    eight
}

/// Append `msg` as a BDAT chunk (RFC 3030): line endings normalised to
/// CRLF as for [`dot_stuff`], but no stuffing and no terminator, since
/// BDAT carries its length. Returns whether the message has 8-bit bytes.
pub fn crlf_normalize(msg: &[u8], out: &mut Vec<u8>) -> bool {
    lines(msg, out, false)
}

/// `BDAT len [LAST]`.
pub fn bdat(out: &mut Vec<u8>, len: u64, last: bool) {
    out.extend_from_slice(b"BDAT ");
    push_u64(out, len);
    if last {
        out.extend_from_slice(b" LAST");
    }
    out.extend_from_slice(b"\r\n");
}

fn lines(msg: &[u8], out: &mut Vec<u8>, stuff: bool) -> bool {
    out.reserve(msg.len() + msg.len() / 64 + 5);
    let mut eight = false;
    let mut rest = msg;
    while !rest.is_empty() {
        // One line, without its LF; the rest after it.
        let (line, next) = match mailo_codec::find_byte(b'\n', rest) {
            Some(i) => (rest.get(..i).unwrap_or_default(), rest.get(i + 1..).unwrap_or_default()),
            None => (rest, &[][..]),
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        eight |= !line.is_ascii();
        // A bare CR inside a line also ends a line: some servers treat it
        // as one, so normalise it rather than let the two views differ.
        for seg in line.split(|&c| c == b'\r') {
            if stuff && seg.first() == Some(&b'.') {
                out.push(b'.');
            }
            out.extend_from_slice(seg);
            out.extend_from_slice(b"\r\n");
        }
        rest = next;
    }
    eight
}

/// The ranges of `buf` that hold each complete reply line, for callers
/// that read many replies from one buffer (pipelining).
pub fn split_lines(buf: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0usize;
    core::iter::from_fn(move || {
        let rest = buf.get(at..)?;
        let i = mailo_codec::find_byte(b'\n', rest)?;
        let r = at..at + i + 1;
        at += i + 1;
        Some(r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(lines: &[&str]) -> Result<(u16, Option<Enhanced>, String), ReplyError> {
        let mut r = ReplyReader::new();
        for (i, l) in lines.iter().enumerate() {
            let s = r.line(l.as_bytes())?;
            assert_eq!(s == Line::Done, i + 1 == lines.len(), "{l}");
        }
        let rep = r.reply();
        Ok((rep.code, rep.enhanced, rep.text.into()))
    }

    #[test]
    fn replies() {
        assert_eq!(read(&["220 mx.example ESMTP\r\n"]).unwrap(), (220, None, "mx.example ESMTP".into()));
        let (c, e, t) = read(&["250-mx.example\r\n", "250-PIPELINING\r\n", "250 SIZE 1000\r\n"]).unwrap();
        assert_eq!((c, e), (250, None));
        assert_eq!(t, "mx.example\nPIPELINING\nSIZE 1000");
        let (c, e, _) = read(&["550 5.1.1 <x@y>: user unknown"]).unwrap();
        assert_eq!((c, e), (550, Some(Enhanced { class: 5, subject: 1, detail: 1 })));
        assert_eq!(read(&["250"]).unwrap().0, 250);
        let mut r = ReplyReader::new();
        assert_eq!(r.line(b"25x ok"), Err(ReplyError::Malformed));
        let mut r = ReplyReader::new();
        assert_eq!(r.line(b"250-a"), Ok(Line::More));
        assert_eq!(r.line(b"251 b"), Err(ReplyError::CodeChanged));
        let mut r = ReplyReader::new();
        assert_eq!(r.line(b"250\x00x"), Err(ReplyError::Malformed));
        let mut r = ReplyReader::new();
        assert_eq!(r.line(b"250 a\x07b"), Ok(Line::Done));
        assert_eq!(r.reply().text, "a?b");
        // Enhanced code class must agree with the reply code.
        assert_eq!(read(&["250 5.0.0 odd"]).unwrap().1, None);
    }

    #[test]
    fn extensions() {
        let mut r = ReplyReader::new();
        for l in [
            "250-mx",
            "250-PIPELINING",
            "250-SIZE 35882577",
            "250-AUTH LOGIN PLAIN XOAUTH2",
            "250-AUTH=LOGIN",
            "250-8BITMIME",
            "250-STARTTLS",
            "250 SMTPUTF8",
        ] {
            r.line(l.as_bytes()).unwrap();
        }
        let e = Extensions::parse(&r.reply());
        assert!(e.pipelining && e.eight_bit_mime && e.starttls && e.smtputf8 && !e.chunking);
        assert_eq!(e.size, Some(35_882_577));
        assert_eq!(e.auth, AuthMechanisms { plain: true, login: true, xoauth2: true, oauth_bearer: false });
    }

    #[test]
    fn addresses_and_commands() {
        assert_eq!(check_address("a@b.c"), Ok(false));
        assert_eq!(check_address("ü@b.c"), Ok(true));
        assert_eq!(check_address("a@b.c>\r\nRCPT TO:<evil@x"), Err(AddressError::Forbidden));
        assert_eq!(check_address("a b@c"), Err(AddressError::Forbidden));
        assert_eq!(check_address("nodomain"), Err(AddressError::NoDomain));
        assert_eq!(check_address("@x"), Err(AddressError::NoDomain));

        let mut out = Vec::new();
        mail_from(&mut out, "a@b.c", MailParams { size: Some(1234), eight_bit: true, smtputf8: true });
        rcpt_to(&mut out, "d@e.f");
        hello(&mut out, true, "client.example\r\nQUIT");
        assert_eq!(
            out,
            b"MAIL FROM:<a@b.c> SIZE=1234 BODY=8BITMIME SMTPUTF8\r\nRCPT TO:<d@e.f>\r\nEHLO client.exampleQUIT\r\n"
        );

        let (mut out, mut s) = (Vec::new(), Vec::new());
        auth_plain(&mut out, "user", "pass", &mut s);
        assert_eq!(out, b"AUTH PLAIN AHVzZXIAcGFzcw==\r\n");
        assert!(s.is_empty());
    }

    fn stuffed(m: &str) -> String {
        let mut out = Vec::new();
        dot_stuff(m.as_bytes(), &mut out);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn dot_stuffing() {
        assert_eq!(stuffed("a\r\nb\r\n"), "a\r\nb\r\n.\r\n");
        assert_eq!(stuffed("a\nb"), "a\r\nb\r\n.\r\n");
        assert_eq!(stuffed(".x\r\n..y\r\nz.\r\n."), "..x\r\n...y\r\nz.\r\n..\r\n.\r\n");
        assert_eq!(stuffed("a\r\n.\r\nb"), "a\r\n..\r\nb\r\n.\r\n", "a lone dot cannot end the message early");
        assert_eq!(stuffed("a\rb"), "a\r\nb\r\n.\r\n");
        assert_eq!(stuffed("a\r.b"), "a\r\n..b\r\n.\r\n");
        assert_eq!(stuffed(""), ".\r\n");
        let mut out = Vec::new();
        assert!(dot_stuff("é".as_bytes(), &mut out));
        // Nothing in the output can be read as the terminator except the end.
        let s = stuffed("x\r\n.\r\n.\r\n\r\n.\r\n");
        assert_eq!(s.matches("\r\n.\r\n").count(), 1, "{s:?}");
        assert!(s.ends_with("\r\n.\r\n"));
    }
}
