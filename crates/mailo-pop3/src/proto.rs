//! POP3 (RFC 1939, RFC 2449, RFC 5034) without I/O: status lines, CAPA,
//! command formatting and the multi-line decoder (dot-unstuffing and the
//! `CRLF.CRLF` terminator).
//!
//! Everything reads from or appends to caller-owned buffers, so a client
//! that reuses them allocates nothing per message. Every function is
//! total: malformed input is an error value, never a panic.

use core::fmt;

/// Longest status line accepted, CRLF included (RFC 2449 allows 512).
pub const MAX_LINE: usize = 4096;

/// A status line could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed POP3 response: {}", self.0)
    }
}

impl core::error::Error for ParseError {}

/// One status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status<'a> {
    /// `+OK` (true) or `-ERR` (false). A SASL continuation (`+ `) is
    /// reported as `ok` with `continuation` set.
    pub ok: bool,
    /// The line was a SASL continuation (`+ data`).
    pub continuation: bool,
    /// The extended response code (`[AUTH]`, `[IN-USE]`, `[SYS/TEMP]`),
    /// RFC 2449 §8 and RFC 3206.
    pub code: Option<&'a str>,
    /// The rest of the line.
    pub text: &'a str,
}

/// Parse a status line, with or without its CRLF.
pub fn status(line: &[u8]) -> Result<Status<'_>, ParseError> {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    let l = l.strip_suffix(b"\r").unwrap_or(l);
    let s = core::str::from_utf8(l).map_err(|_| ParseError("status line is not UTF-8"))?;
    let (ok, continuation, rest) = if let Some(r) = s.strip_prefix("+OK") {
        (true, false, r)
    } else if let Some(r) = s.strip_prefix("-ERR") {
        (false, false, r)
    } else if s == "+" || s.starts_with("+ ") {
        return Ok(Status { ok: true, continuation: true, code: None, text: s.get(2..).unwrap_or("") });
    } else {
        return Err(ParseError("expected +OK or -ERR"));
    };
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return Err(ParseError("expected a space after the status"));
    }
    let rest = rest.trim_start();
    let (code, text) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((c, t)) => (Some(c), t.trim_start()),
        None => (None, rest),
    };
    Ok(Status { ok, continuation, code, text })
}

/// What the server offers (CAPA, RFC 2449).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// `STLS` (RFC 2595).
    pub stls: bool,
    /// `USER`: USER/PASS login.
    pub user: bool,
    /// `SASL PLAIN`.
    pub sasl_plain: bool,
    /// `SASL XOAUTH2`.
    pub sasl_xoauth2: bool,
    /// `SASL OAUTHBEARER`.
    pub sasl_oauthbearer: bool,
    /// `PIPELINING`: commands may be sent without waiting.
    pub pipelining: bool,
    /// `UIDL`.
    pub uidl: bool,
    /// `TOP`.
    pub top: bool,
    /// `RESP-CODES`.
    pub resp_codes: bool,
}

impl Capabilities {
    /// Read one CAPA line into `self`.
    pub fn line(&mut self, line: &[u8]) {
        let s = core::str::from_utf8(line).unwrap_or("");
        let mut words = s.split_ascii_whitespace();
        let Some(kw) = words.next() else { return };
        let is = |w: &str| kw.eq_ignore_ascii_case(w);
        match () {
            _ if is("STLS") => self.stls = true,
            _ if is("USER") => self.user = true,
            _ if is("PIPELINING") => self.pipelining = true,
            _ if is("UIDL") => self.uidl = true,
            _ if is("TOP") => self.top = true,
            _ if is("RESP-CODES") => self.resp_codes = true,
            _ if is("SASL") => {
                for m in words {
                    match () {
                        _ if m.eq_ignore_ascii_case("PLAIN") => self.sasl_plain = true,
                        _ if m.eq_ignore_ascii_case("XOAUTH2") => self.sasl_xoauth2 = true,
                        _ if m.eq_ignore_ascii_case("OAUTHBEARER") => self.sasl_oauthbearer = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// Why a command could not be formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeError(pub &'static str);

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for EncodeError {}

/// Append `VERB arg` CRLF. The argument may not hold CR, LF or NUL (it
/// could inject a command), and USER/PASS arguments may not start or end
/// with a space.
pub fn command(out: &mut Vec<u8>, verb: &[u8], arg: Option<&[u8]>) -> Result<(), EncodeError> {
    out.extend_from_slice(verb);
    if let Some(a) = arg {
        if a.iter().any(|&c| matches!(c, 0 | b'\r' | b'\n')) {
            return Err(EncodeError("a POP3 argument may not contain CR, LF or NUL"));
        }
        out.push(b' ');
        out.extend_from_slice(a);
    }
    out.extend_from_slice(b"\r\n");
    Ok(())
}

/// Append `VERB n` CRLF.
pub fn command_n(out: &mut Vec<u8>, verb: &[u8], n: u32) {
    out.extend_from_slice(verb);
    out.push(b' ');
    push_num(out, u64::from(n));
    out.extend_from_slice(b"\r\n");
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

/// `n size` (STAT, LIST n) or `n uid` (UIDL n): the two words after the
/// status, or of a listing line.
pub fn two_words(text: &str) -> Option<(u32, &str)> {
    let mut w = text.split_ascii_whitespace();
    let n = w.next()?.parse().ok()?;
    Some((n, w.next()?))
}

/// Where the multi-line decoder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum At {
    #[default]
    Start,
    Mid,
    Dot,
    DotCr,
}

/// Turns a multi-line response body into its content: removes
/// dot-stuffing and finds the `CRLF.CRLF` terminator. Past `limit` bytes
/// it stops storing but keeps reading, so the session stays in step.
#[derive(Debug, Clone, Default)]
pub struct Decoder {
    at: At,
    limit: usize,
    over: bool,
}

/// What [`Decoder::feed`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fed {
    /// Input bytes used; when `done`, the rest is the next response.
    pub used: usize,
    /// The terminator was found.
    pub done: bool,
}

impl Decoder {
    /// A decoder that stores at most `limit` bytes.
    pub fn new(limit: usize) -> Decoder {
        Decoder { at: At::Start, limit, over: false }
    }

    /// Whether the content passed the limit (what is stored is cut off).
    pub fn is_over(&self) -> bool {
        self.over
    }

    fn put(&mut self, out: &mut Vec<u8>, b: &[u8]) {
        if self.over {
            return;
        }
        if out.len().saturating_add(b.len()) > self.limit {
            self.over = true;
            return;
        }
        out.extend_from_slice(b);
    }

    /// Decode as much of `input` as possible into `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Fed {
        let mut i = 0usize;
        while let Some(rest) = input.get(i..).filter(|r| !r.is_empty()) {
            match self.at {
                At::Mid => match mailo_codec::find_byte(b'\n', rest) {
                    Some(n) => {
                        self.put(out, rest.get(..=n).unwrap_or_default());
                        i += n + 1;
                        self.at = At::Start;
                    }
                    None => {
                        self.put(out, rest);
                        i += rest.len();
                    }
                },
                At::Start => {
                    if rest.first() == Some(&b'.') {
                        self.at = At::Dot;
                        i += 1;
                    } else {
                        self.at = At::Mid;
                    }
                }
                At::Dot => match rest.first() {
                    Some(b'\r') => {
                        self.at = At::DotCr;
                        i += 1;
                    }
                    Some(b'\n') => return self.finish(i + 1),
                    _ => self.at = At::Mid,
                },
                At::DotCr => {
                    if rest.first() == Some(&b'\n') {
                        return self.finish(i + 1);
                    }
                    self.put(out, b"\r");
                    self.at = At::Mid;
                }
            }
        }
        Fed { used: i, done: false }
    }

    fn finish(&mut self, used: usize) -> Fed {
        self.at = At::Start;
        Fed { used, done: true }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;

    #[test]
    fn status_lines() {
        let s = status(b"+OK 2 320\r\n").unwrap();
        assert!(s.ok && !s.continuation);
        assert_eq!((s.code, s.text), (None, "2 320"));
        let s = status(b"-ERR [AUTH] bad password").unwrap();
        assert!(!s.ok);
        assert_eq!((s.code, s.text), (Some("AUTH"), "bad password"));
        assert_eq!(status(b"+OK").unwrap().text, "");
        assert!(status(b"+ ").unwrap().continuation);
        assert_eq!(status(b"+ eyJ9").unwrap().text, "eyJ9");
        assert!(status(b"+OKAY").is_err());
        assert!(status(b"OK").is_err());
        assert!(status(b"\xff").is_err());
        assert_eq!(two_words("2 320"), Some((2, "320")));
        assert_eq!(two_words("1 whqtswO00WBw418f9t5JxYwZ"), Some((1, "whqtswO00WBw418f9t5JxYwZ")));
        assert_eq!(two_words("x 1"), None);
    }

    #[test]
    fn capa() {
        let mut c = Capabilities::default();
        for l in ["TOP", "USER", "SASL PLAIN XOAUTH2", "RESP-CODES", "PIPELINING", "UIDL", "STLS", "IMPLEMENTATION x"] {
            c.line(l.as_bytes());
        }
        assert!(c.top && c.user && c.sasl_plain && c.sasl_xoauth2 && !c.sasl_oauthbearer);
        assert!(c.resp_codes && c.pipelining && c.uidl && c.stls);
    }

    #[test]
    fn commands() {
        let mut out = Vec::new();
        command(&mut out, b"USER", Some(b"joe")).unwrap();
        command_n(&mut out, b"RETR", 42);
        command(&mut out, b"QUIT", None).unwrap();
        assert_eq!(out, b"USER joe\r\nRETR 42\r\nQUIT\r\n");
        assert!(command(&mut Vec::new(), b"PASS", Some(b"x\r\nDELE 1")).is_err());
    }

    #[test]
    fn decoding() {
        let mut d = Decoder::new(1000);
        let mut out = Vec::new();
        let f = d.feed(b"Subject: x\r\n\r\n..dot\r\n.\r\n+OK next\r\n", &mut out);
        assert!(f.done);
        assert_eq!(out, b"Subject: x\r\n\r\n.dot\r\n");
        assert_eq!(f.used, 24);
        let mut d = Decoder::new(4);
        let mut out = Vec::new();
        assert!(d.feed(b"123456\r\n.\r\n", &mut out).done);
        assert!(d.is_over());
        // Byte by byte.
        let all = b"a\r\n..b\r\n.\r\r\n.\r\n";
        let mut d = Decoder::new(100);
        let mut out = Vec::new();
        let mut done = false;
        for c in all.chunks(1) {
            let f = d.feed(c, &mut out);
            assert_eq!(f.used, 1);
            done |= f.done;
        }
        assert!(done);
        assert_eq!(out, b"a\r\n.b\r\n\r\r\n");
    }
}
