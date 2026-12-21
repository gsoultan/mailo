//! The server side of SMTP without I/O: command parsing, reply formatting
//! and the DATA decoder (dot-unstuffing and end-of-message detection).
//!
//! Everything reads from or appends to caller-owned buffers, so a session
//! that reuses them allocates nothing per message. Every function is total:
//! malformed input is an error value, never a panic.

use core::fmt;

use crate::proto::{AddressError, Enhanced, check_address};

/// Longest command line accepted, CRLF included. RFC 5321 §4.5.3.1.4 sets
/// 512, plus room for extension parameters; AUTH initial responses
/// (XOAUTH2 tokens) and SMTPUTF8 addresses need more, so allow 8 KiB.
pub const MAX_COMMAND_LINE: usize = 8 * 1024;

/// A parsed client command, borrowing from the line it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command<'a> {
    /// `HELO domain`.
    Helo(&'a str),
    /// `EHLO domain`.
    Ehlo(&'a str),
    /// `MAIL FROM:<path> [params]`. `from` is empty for the null sender.
    Mail {
        /// The reverse path, without angle brackets.
        from: &'a str,
        /// Parameters the server understood.
        params: MailArgs,
    },
    /// `RCPT TO:<path>`.
    Rcpt {
        /// The forward path, without angle brackets.
        to: &'a str,
    },
    /// `DATA`.
    Data,
    /// `BDAT size [LAST]` (RFC 3030): `size` raw bytes follow the line.
    Bdat {
        /// Bytes in this chunk.
        size: u64,
        /// The last chunk of the message.
        last: bool,
    },
    /// `RSET`.
    Rset,
    /// `NOOP`.
    Noop,
    /// `QUIT`.
    Quit,
    /// `STARTTLS` (RFC 3207).
    StartTls,
    /// `AUTH mechanism [initial-response]` (RFC 4954).
    Auth {
        /// The mechanism name, as sent (compare case-insensitively).
        mechanism: &'a str,
        /// The initial response: base64, or `=` for an empty one.
        initial: Option<&'a str>,
    },
    /// `VRFY` (answered with 252, never with a lookup).
    Vrfy,
    /// `EXPN` (refused).
    Expn,
    /// `HELP`.
    Help,
}

/// `MAIL FROM` parameters the server acts on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MailArgs {
    /// `SIZE=n` (RFC 1870): the client's estimate.
    pub size: Option<u64>,
    /// `BODY=8BITMIME` (RFC 6152).
    pub eight_bit: bool,
    /// `SMTPUTF8` (RFC 6531).
    pub smtputf8: bool,
}

/// Why a command line could not be used. Each maps to the reply RFC 5321
/// asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommandError {
    /// Not a command this server knows: 500 5.5.1.
    Unknown,
    /// A known command with bad arguments: 501 5.5.4.
    Syntax(&'static str),
    /// A parameter this server does not support: 555 5.5.4.
    Parameter,
    /// An address that cannot be used: 553 5.1.3.
    Address(AddressError),
    /// The line was not UTF-8: 500 5.5.2.
    Encoding,
}

impl CommandError {
    /// The reply for this error.
    pub fn reply(&self) -> (u16, Enhanced, &'static str) {
        match self {
            CommandError::Unknown => (500, enh(5, 5, 1), "Command not recognised"),
            CommandError::Syntax(why) => (501, enh(5, 5, 4), why),
            CommandError::Parameter => (555, enh(5, 5, 4), "Parameter not recognised or not implemented"),
            CommandError::Address(_) => (553, enh(5, 1, 3), "Bad address syntax"),
            CommandError::Encoding => (500, enh(5, 5, 2), "Command is not valid UTF-8"),
        }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reply().2)
    }
}

impl core::error::Error for CommandError {}

/// An enhanced status code, in a `const` context.
pub const fn enh(class: u8, subject: u16, detail: u16) -> Enhanced {
    Enhanced { class, subject, detail }
}

/// Whether `line` starts with `word` (ASCII, any case) followed by the end
/// or a space; returns what follows the space.
fn verb<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    let head = line.get(..word.len())?;
    if !head.eq_ignore_ascii_case(word) {
        return None;
    }
    let rest = line.get(word.len()..)?;
    if rest.is_empty() { Some("") } else { rest.strip_prefix(' ') }
}

/// Parse one command line, with or without its CRLF.
pub fn parse_command(raw: &[u8]) -> Result<Command<'_>, CommandError> {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let line = core::str::from_utf8(raw).map_err(|_| CommandError::Encoding)?;
    if line.bytes().any(|c| c < 0x20 && c != b'\t' || c == 0x7f) {
        return Err(CommandError::Syntax("Control characters are not allowed"));
    }
    // Four-letter verbs, except STARTTLS; match on a cheap prefix first.
    let Some(head) = line.get(..4) else {
        return Err(CommandError::Unknown);
    };
    let mut up = [0u8; 4];
    for (d, s) in up.iter_mut().zip(head.bytes()) {
        *d = s.to_ascii_uppercase();
    }
    let arg = |w: &str| verb(line, w).map(str::trim);
    match &up {
        b"EHLO" | b"HELO" => {
            let a = arg(if &up == b"EHLO" { "EHLO" } else { "HELO" }).ok_or(CommandError::Unknown)?;
            let name = a.split_ascii_whitespace().next().unwrap_or("");
            if name.is_empty() {
                return Err(CommandError::Syntax("A domain name or address literal is required"));
            }
            Ok(if &up == b"EHLO" { Command::Ehlo(name) } else { Command::Helo(name) })
        }
        b"MAIL" => {
            let a = arg("MAIL").ok_or(CommandError::Unknown)?;
            let rest = strip_keyword(a, "FROM:").ok_or(CommandError::Syntax("Syntax: MAIL FROM:<address>"))?;
            let (from, params) = path(rest)?;
            if !from.is_empty() {
                check_address(from).map_err(CommandError::Address)?;
            }
            Ok(Command::Mail { from, params: mail_params(params)? })
        }
        b"RCPT" => {
            let a = arg("RCPT").ok_or(CommandError::Unknown)?;
            let rest = strip_keyword(a, "TO:").ok_or(CommandError::Syntax("Syntax: RCPT TO:<address>"))?;
            let (to, params) = path(rest)?;
            // `postmaster` alone (no domain) is the one bare local part
            // RFC 5321 §4.5.1 requires a server to accept.
            if !to.eq_ignore_ascii_case("postmaster") {
                check_address(to).map_err(CommandError::Address)?;
            }
            if !params.trim().is_empty() {
                return Err(CommandError::Parameter);
            }
            Ok(Command::Rcpt { to })
        }
        b"DATA" => no_arg(line, "DATA", Command::Data),
        b"BDAT" => {
            let a = arg("BDAT").ok_or(CommandError::Unknown)?;
            let mut words = a.split_ascii_whitespace();
            let size = words
                .next()
                .filter(|w| w.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|w| w.parse::<u64>().ok())
                .ok_or(CommandError::Syntax("Syntax: BDAT size [LAST]"))?;
            let last = match words.next() {
                None => false,
                Some(w) if w.eq_ignore_ascii_case("LAST") => true,
                Some(_) => return Err(CommandError::Syntax("Syntax: BDAT size [LAST]")),
            };
            if words.next().is_some() {
                return Err(CommandError::Syntax("Syntax: BDAT size [LAST]"));
            }
            Ok(Command::Bdat { size, last })
        }
        b"RSET" => no_arg(line, "RSET", Command::Rset),
        b"QUIT" => no_arg(line, "QUIT", Command::Quit),
        // NOOP, VRFY, EXPN and HELP may carry an argument that is ignored.
        b"NOOP" => arg("NOOP").map(|_| Command::Noop).ok_or(CommandError::Unknown),
        b"VRFY" => arg("VRFY").map(|_| Command::Vrfy).ok_or(CommandError::Unknown),
        b"EXPN" => arg("EXPN").map(|_| Command::Expn).ok_or(CommandError::Unknown),
        b"HELP" => arg("HELP").map(|_| Command::Help).ok_or(CommandError::Unknown),
        b"STAR" => no_arg(line, "STARTTLS", Command::StartTls),
        b"AUTH" => {
            let a = arg("AUTH").ok_or(CommandError::Unknown)?;
            let mut words = a.split_ascii_whitespace();
            let mechanism = words.next().ok_or(CommandError::Syntax("Syntax: AUTH mechanism [initial-response]"))?;
            let initial = words.next();
            if words.next().is_some() {
                return Err(CommandError::Syntax("Syntax: AUTH mechanism [initial-response]"));
            }
            Ok(Command::Auth { mechanism, initial })
        }
        _ => Err(CommandError::Unknown),
    }
}

fn no_arg<'a>(line: &str, word: &str, cmd: Command<'a>) -> Result<Command<'a>, CommandError> {
    match verb(line, word) {
        Some(rest) if rest.trim().is_empty() => Ok(cmd),
        Some(_) => Err(CommandError::Syntax("This command takes no arguments")),
        None => Err(CommandError::Unknown),
    }
}

/// `FROM:` or `TO:` in any case, allowing the common `FROM: <x>` space.
fn strip_keyword<'a>(a: &'a str, kw: &str) -> Option<&'a str> {
    let head = a.get(..kw.len())?;
    head.eq_ignore_ascii_case(kw).then(|| a.get(kw.len()..).unwrap_or("").trim_start())
}

/// Split `<path> params` into the bare address and the parameter text.
/// Accepts a source route (`<@a,@b:x@y>`, RFC 5321 §4.1.2, ignored), and a
/// bare address without brackets, which many clients still send.
fn path(s: &str) -> Result<(&str, &str), CommandError> {
    let (inner, rest) = if let Some(r) = s.strip_prefix('<') {
        let end = r.find('>').ok_or(CommandError::Syntax("Missing '>' after the address"))?;
        (r.get(..end).unwrap_or(""), r.get(end + 1..).unwrap_or(""))
    } else {
        match s.split_once(' ') {
            Some((a, p)) => (a, p),
            None => (s, ""),
        }
    };
    let inner = match inner.strip_prefix('@') {
        Some(r) => r.split_once(':').map(|(_, a)| a).ok_or(CommandError::Syntax("Bad source route"))?,
        None => inner,
    };
    if !rest.is_empty() && !rest.starts_with(' ') {
        return Err(CommandError::Syntax("A space must follow the address"));
    }
    Ok((inner, rest))
}

fn mail_params(s: &str) -> Result<MailArgs, CommandError> {
    let mut p = MailArgs::default();
    for word in s.split_ascii_whitespace() {
        let (k, v) = match word.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (word, None),
        };
        if k.eq_ignore_ascii_case("SIZE") {
            let n = v.and_then(|v| v.parse::<u64>().ok()).ok_or(CommandError::Syntax("SIZE needs a number"))?;
            p.size = Some(n);
        } else if k.eq_ignore_ascii_case("BODY") {
            match v {
                Some(v) if v.eq_ignore_ascii_case("8BITMIME") => p.eight_bit = true,
                Some(v) if v.eq_ignore_ascii_case("7BIT") => p.eight_bit = false,
                _ => return Err(CommandError::Parameter),
            }
        } else if k.eq_ignore_ascii_case("SMTPUTF8") && v.is_none() {
            p.smtputf8 = true;
        } else if k.eq_ignore_ascii_case("AUTH") && v.is_some() {
            // RFC 4954 §5: a server that does not trust the client may
            // ignore AUTH=; this one does.
        } else {
            return Err(CommandError::Parameter);
        }
    }
    Ok(p)
}

/// Append one reply. `text` may hold several lines separated by `\n`; each
/// becomes a line of a multi-line reply. Control characters in `text` are
/// replaced, so a reply can never be split or forged by its content.
pub fn reply(out: &mut Vec<u8>, code: u16, enhanced: Option<Enhanced>, text: &str) {
    let code = if (200..600).contains(&code) { code } else { 451 };
    let mut lines = text.split('\n').peekable();
    loop {
        let line = lines.next().unwrap_or("");
        let last = lines.peek().is_none();
        push_code(out, code);
        out.push(if last { b' ' } else { b'-' });
        if let Some(e) = enhanced {
            push_enhanced(out, e);
            out.push(b' ');
        }
        out.extend(line.bytes().map(|c| if c < 0x20 || c == 0x7f { b' ' } else { c }));
        out.extend_from_slice(b"\r\n");
        if last {
            return;
        }
    }
}

fn push_code(out: &mut Vec<u8>, code: u16) {
    // Callers keep `code` in 200..600, so three digits.
    out.push(b'0' + (code / 100 % 10) as u8);
    out.push(b'0' + (code / 10 % 10) as u8);
    out.push(b'0' + (code % 10) as u8);
}

fn push_small(out: &mut Vec<u8>, n: u16) {
    let n = n.min(999);
    if n >= 100 {
        out.push(b'0' + (n / 100) as u8);
    }
    if n >= 10 {
        out.push(b'0' + (n / 10 % 10) as u8);
    }
    out.push(b'0' + (n % 10) as u8);
}

fn push_enhanced(out: &mut Vec<u8>, e: Enhanced) {
    out.push(b'0' + e.class.min(9));
    out.push(b'.');
    push_small(out, e.subject);
    out.push(b'.');
    push_small(out, e.detail);
}

/// What the server offers, for [`ehlo_reply`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Offer {
    /// `SIZE n`; 0 is sent as no fixed limit.
    pub size: u64,
    /// `STARTTLS`.
    pub starttls: bool,
    /// `AUTH PLAIN LOGIN`.
    pub auth: bool,
}

/// The EHLO reply: greeting line, then the extensions.
pub fn ehlo_reply(out: &mut Vec<u8>, hostname: &str, offer: Offer) {
    let host = |out: &mut Vec<u8>| out.extend(hostname.bytes().filter(|&c| c > 0x20 && c != 0x7f));
    out.extend_from_slice(b"250-");
    host(out);
    out.extend_from_slice(
        b"\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250-SMTPUTF8\r\n250-CHUNKING\r\n",
    );
    if offer.starttls {
        out.extend_from_slice(b"250-STARTTLS\r\n");
    }
    if offer.auth {
        out.extend_from_slice(b"250-AUTH PLAIN LOGIN\r\n");
    }
    out.extend_from_slice(b"250 SIZE");
    if offer.size > 0 {
        out.push(b' ');
        let mut digits = [0u8; 20];
        let mut i = digits.len();
        let mut n = offer.size;
        while let Some(d) = i.checked_sub(1).and_then(|j| digits.get_mut(j)) {
            *d = b'0' + (n % 10) as u8;
            i -= 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        out.extend_from_slice(digits.get(i..).unwrap_or_default());
    }
    out.extend_from_slice(b"\r\n");
}

/// Where the DATA decoder is in the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum At {
    /// At the start of a line.
    #[default]
    Start,
    /// Inside a line.
    Mid,
    /// A `.` began the line.
    Dot,
    /// `.` then CR began the line.
    DotCr,
}

/// Turns the DATA stream into the message: removes dot-stuffing, finds the
/// `CRLF.CRLF` terminator, and stops storing (but keeps reading) once the
/// message passes its size limit, so the session stays in step with the
/// client and can refuse the message with 552 afterwards.
///
/// A lone LF ends a line too (`LF.LF` ends the message), as every widely
/// used server accepts. Line endings are otherwise kept as sent.
#[derive(Debug, Clone, Default)]
pub struct DataDecoder {
    at: At,
    limit: usize,
    seen: u64,
    over: bool,
}

/// What [`DataDecoder::feed`] did with its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fed {
    /// Bytes of input used. When `done`, the rest belongs to the next
    /// command (pipelining).
    pub used: usize,
    /// The terminator was found: the message is complete.
    pub done: bool,
}

impl DataDecoder {
    /// A decoder for one message of at most `limit` bytes.
    pub fn new(limit: usize) -> DataDecoder {
        DataDecoder { at: At::Start, limit, seen: 0, over: false }
    }

    /// Whether the message passed the limit (its stored bytes are cut off).
    pub fn is_over(&self) -> bool {
        self.over
    }

    /// Message bytes seen, including any past the limit.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    fn put(&mut self, out: &mut Vec<u8>, bytes: &[u8]) {
        self.seen = self.seen.saturating_add(bytes.len() as u64);
        if self.over {
            return;
        }
        if out.len().saturating_add(bytes.len()) > self.limit {
            self.over = true;
            return;
        }
        out.extend_from_slice(bytes);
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
                    // A stuffed dot: drop it, keep the rest of the line.
                    _ => self.at = At::Mid,
                },
                At::DotCr => {
                    if rest.first() == Some(&b'\n') {
                        return self.finish(i + 1);
                    }
                    // `.` CR then something else: the dot was stuffing and
                    // the CR is content.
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
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn commands() {
        assert_eq!(parse_command(b"EHLO client.example\r\n"), Ok(Command::Ehlo("client.example")));
        assert_eq!(parse_command(b"helo [127.0.0.1]"), Ok(Command::Helo("[127.0.0.1]")));
        assert!(matches!(parse_command(b"EHLO"), Err(CommandError::Syntax(_))));
        assert_eq!(
            parse_command(b"MAIL FROM:<a@b.c> SIZE=100 BODY=8BITMIME SMTPUTF8\r\n"),
            Ok(Command::Mail { from: "a@b.c", params: MailArgs { size: Some(100), eight_bit: true, smtputf8: true } })
        );
        assert_eq!(
            parse_command(b"mail from: <> AUTH=<>"),
            Ok(Command::Mail { from: "", params: MailArgs::default() })
        );
        assert_eq!(parse_command(b"MAIL FROM:a@b.c"), Ok(Command::Mail { from: "a@b.c", params: MailArgs::default() }));
        assert_eq!(parse_command(b"MAIL FROM:<a@b.c> RET=FULL"), Err(CommandError::Parameter));
        assert_eq!(parse_command(b"MAIL FROM:<a@b.c> BODY=BINARYMIME"), Err(CommandError::Parameter));
        assert!(matches!(parse_command(b"MAIL FROM:<a@b.c"), Err(CommandError::Syntax(_))));
        assert!(matches!(parse_command(b"MAIL FROM:<nodomain>"), Err(CommandError::Address(_))));
        assert_eq!(parse_command(b"RCPT TO:<@relay.example:x@y.z>"), Ok(Command::Rcpt { to: "x@y.z" }));
        assert_eq!(parse_command(b"RCPT TO:<Postmaster>"), Ok(Command::Rcpt { to: "Postmaster" }));
        assert!(matches!(parse_command(b"RCPT TO:<>"), Err(CommandError::Address(_))));
        assert!(matches!(parse_command(b"RCPT <a@b.c>"), Err(CommandError::Syntax(_))));
        assert_eq!(parse_command(b"data\r\n"), Ok(Command::Data));
        assert_eq!(parse_command(b"BDAT 100 LAST"), Ok(Command::Bdat { size: 100, last: true }));
        assert_eq!(parse_command(b"bdat 0"), Ok(Command::Bdat { size: 0, last: false }));
        assert!(matches!(parse_command(b"BDAT -1"), Err(CommandError::Syntax(_))));
        assert!(matches!(parse_command(b"BDAT 1 FIRST"), Err(CommandError::Syntax(_))));
        assert!(matches!(parse_command(b"DATA x"), Err(CommandError::Syntax(_))));
        assert_eq!(parse_command(b"DATAX"), Err(CommandError::Unknown));
        assert_eq!(parse_command(b"NOOP hello"), Ok(Command::Noop));
        assert_eq!(parse_command(b"STARTTLS"), Ok(Command::StartTls));
        assert_eq!(parse_command(b"STARTTLSX"), Err(CommandError::Unknown));
        assert_eq!(
            parse_command(b"AUTH PLAIN AGEAYg=="),
            Ok(Command::Auth { mechanism: "PLAIN", initial: Some("AGEAYg==") })
        );
        assert_eq!(parse_command(b"AUTH LOGIN"), Ok(Command::Auth { mechanism: "LOGIN", initial: None }));
        assert_eq!(parse_command(b"XYZ"), Err(CommandError::Unknown));
        assert_eq!(parse_command(b""), Err(CommandError::Unknown));
        assert_eq!(parse_command(b"\xff\xfe"), Err(CommandError::Encoding));
        assert!(matches!(parse_command(b"MAIL FROM:<a@b.c>\x00"), Err(CommandError::Syntax(_))));
        assert_eq!(parse_command("EHLO ü".as_bytes()), Ok(Command::Ehlo("ü")));
    }

    fn rep(code: u16, e: Option<Enhanced>, t: &str) -> String {
        let mut out = Vec::new();
        reply(&mut out, code, e, t);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn replies() {
        assert_eq!(rep(250, Some(enh(2, 0, 0)), "OK"), "250 2.0.0 OK\r\n");
        assert_eq!(rep(550, None, "a\nb"), "550-a\r\n550 b\r\n");
        assert_eq!(
            rep(554, Some(enh(5, 123, 45)), "x\ry\r\n354 forged"),
            "554-5.123.45 x y \r\n554 5.123.45 354 forged\r\n"
        );
        assert_eq!(rep(9999, None, "x"), "451 x\r\n");
        let mut out = Vec::new();
        ehlo_reply(&mut out, "mx.example", Offer { size: 1024, starttls: true, auth: true });
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("250-mx.example\r\n250-PIPELINING\r\n"));
        assert!(s.contains("250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n"));
        assert!(s.ends_with("250 SIZE 1024\r\n"));
        let mut out = Vec::new();
        ehlo_reply(&mut out, "mx", Offer::default());
        assert!(String::from_utf8(out).unwrap().ends_with("250-CHUNKING\r\n250 SIZE\r\n"));
    }

    fn decode(chunks: &[&[u8]], limit: usize) -> (Vec<u8>, bool, Vec<u8>) {
        let mut d = DataDecoder::new(limit);
        let mut out = Vec::new();
        for (k, c) in chunks.iter().enumerate() {
            let f = d.feed(c, &mut out);
            if f.done {
                let mut rest = c[f.used..].to_vec();
                for c in &chunks[k + 1..] {
                    rest.extend_from_slice(c);
                }
                return (out, d.is_over(), rest);
            }
            assert_eq!(f.used, c.len());
        }
        panic!("no terminator in {chunks:?}");
    }

    #[test]
    fn data_decoding() {
        let (m, over, rest) = decode(&[b"Subject: x\r\n\r\n..dot\r\nend\r\n.\r\nQUIT\r\n"], 1000);
        assert_eq!(m, b"Subject: x\r\n\r\n.dot\r\nend\r\n");
        assert!(!over);
        assert_eq!(rest, b"QUIT\r\n");
        // The same, one byte at a time.
        let all = b"a\r\n..b\r\n.\r\r\n.\r\n";
        let bytes: Vec<&[u8]> = all.chunks(1).collect();
        let (m, _, rest) = decode(&bytes, 1000);
        assert_eq!(m, b"a\r\n.b\r\n\r\r\n");
        assert!(rest.is_empty());
        // Empty message; bare LF endings.
        assert_eq!(decode(&[b".\r\n"], 10).0, b"");
        assert_eq!(decode(&[b"a\n.\n"], 10).0, b"a\n");
        // A dot mid-line is content.
        assert_eq!(decode(&[b"a.\r\n", b".\r\n"], 10).0, b"a.\r\n");
        // Over the limit: stored bytes stop, the terminator is still found.
        let (m, over, rest) = decode(&[b"0123456789\r\n", b"abc\r\n.\r\nNOOP\r\n"], 8);
        assert!(over);
        assert!(m.len() <= 8);
        assert_eq!(rest, b"NOOP\r\n");
    }
}
