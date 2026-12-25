//! An IMAP server over mailboxes in memory.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::rc::Rc;

use kinetio::future::{Either, select};
use kinetio::sync::Notify;
use mailo_imap::proto::{decode_mailbox, encode_mailbox, push_date};

use crate::net::{HOST, Listening, Stream, listen, read_line, write};

const CAPS: &str = "IMAP4rev1 IDLE MOVE UIDPLUS LITERAL+";
/// Largest command read, literals included.
const MAX_COMMAND: usize = 256 * 1024 * 1024;

struct Msg {
    uid: u32,
    flags: Vec<String>,
    date: i64,
    raw: Vec<u8>,
}

impl Msg {
    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
    }

    fn header(&self) -> &[u8] {
        let end = self.raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(self.raw.len(), |i| i + 4);
        self.raw.get(..end).unwrap_or_default()
    }

    /// Whether header `name`, decoded, holds `what`, in any letter case.
    fn holds(&self, name: &str, what: &str) -> bool {
        let Ok(m) = mailo_mime::parse(&self.raw) else { return false };
        let mut x = mailo_mime::Extracted::new();
        let value = match name.to_ascii_lowercase().as_str() {
            "subject" if x.read(&self.raw).is_ok() => x.subject().to_owned(),
            _ => String::from_utf8_lossy(m.header(name).unwrap_or_default()).into_owned(),
        };
        value.to_lowercase().contains(&what.to_lowercase())
    }
}

struct Mailbox {
    validity: u32,
    next: u32,
    msgs: Vec<Msg>,
}

impl Mailbox {
    fn add(&mut self, flags: Vec<String>, date: i64, raw: Vec<u8>) -> u32 {
        let uid = self.next;
        self.next += 1;
        self.msgs.push(Msg { uid, flags, date, raw });
        uid
    }
}

struct State {
    user: String,
    pass: String,
    boxes: RefCell<BTreeMap<String, Mailbox>>,
    made: Cell<u32>,
    changed: Notify,
}

impl State {
    fn create(&self, name: &str) {
        self.boxes.borrow_mut().entry(name.to_owned()).or_insert_with(|| {
            self.made.set(self.made.get() + 1);
            Mailbox { validity: self.made.get(), next: 1, msgs: Vec::new() }
        });
    }
}

/// An IMAP server on loopback, without TLS (clients need
/// `allow_plaintext_auth`). It starts with an empty `INBOX` and offers
/// IDLE, MOVE, UIDPLUS and `LITERAL+`.
///
/// It understands what a mail reader sends: LOGIN, SELECT, EXAMINE, LIST,
/// (UID) SEARCH, FETCH, STORE, COPY, MOVE, EXPUNGE, APPEND, NOOP, IDLE and
/// LOGOUT, with SEARCH keys joined by "and" only. Sessions hear about new
/// messages, but not about messages other sessions remove.
pub struct FakeImap {
    state: Rc<State>,
    net: Listening,
}

impl fmt::Debug for FakeImap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeImap").field("port", &self.port()).finish_non_exhaustive()
    }
}

impl FakeImap {
    /// Start a server with this login.
    pub fn start(user: &str, pass: &str) -> io::Result<FakeImap> {
        let state = Rc::new(State {
            user: user.to_owned(),
            pass: pass.to_owned(),
            boxes: RefCell::default(),
            made: Cell::new(0),
            changed: Notify::new(),
        });
        state.create("INBOX");
        let shared = Rc::clone(&state);
        let net = listen(move |s, _| Session::serve(Rc::clone(&shared), s))?;
        Ok(FakeImap { state, net })
    }

    /// The host to connect to.
    pub fn host(&self) -> &'static str {
        HOST
    }

    /// The port to connect to.
    pub fn port(&self) -> u16 {
        self.net.addr.port()
    }

    /// Connections opened so far.
    pub fn connections(&self) -> usize {
        self.net.connections.get()
    }

    /// Add an empty mailbox, unless it exists.
    pub fn create(&self, mailbox: &str) {
        self.state.create(mailbox);
    }

    /// Put an unread message (header, blank line, body, lines ending in
    /// CRLF) in `mailbox`, creating it if needed, and tell the sessions
    /// that have it open. Returns its UID.
    pub fn deliver(&self, mailbox: &str, message: impl Into<Vec<u8>>) -> u32 {
        self.deliver_at(mailbox, message, mailo_time::now())
    }

    /// [`deliver`](Self::deliver) with an arrival date (Unix time), which
    /// is what SINCE and BEFORE look at.
    pub fn deliver_at(&self, mailbox: &str, message: impl Into<Vec<u8>>, date: i64) -> u32 {
        self.state.create(mailbox);
        let uid = self.state.boxes.borrow_mut().get_mut(mailbox).map_or(0, |b| b.add(vec![], date, message.into()));
        self.state.changed.notify_waiters();
        uid
    }

    /// The messages in `mailbox`, oldest first.
    pub fn messages(&self, mailbox: &str) -> Vec<Vec<u8>> {
        self.state.boxes.borrow().get(mailbox).map_or(Vec::new(), |b| b.msgs.iter().map(|m| m.raw.clone()).collect())
    }

    /// The flags of a message, such as `\Seen`, or `None` if there is no
    /// such message.
    pub fn flags(&self, mailbox: &str, uid: u32) -> Option<Vec<String>> {
        self.state.boxes.borrow().get(mailbox)?.msgs.iter().find(|m| m.uid == uid).map(|m| m.flags.clone())
    }
}

/// A command's words: atoms, strings, and `(` and `)` on their own.
fn words(mut s: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((&c, rest)) = s.split_first() {
        match c {
            b' ' => s = rest,
            b'(' | b')' => {
                out.push(vec![c]);
                s = rest;
            }
            b'"' => {
                let mut w = Vec::new();
                let mut it = rest.iter();
                while let Some(&c) = it.next() {
                    match c {
                        b'"' => break,
                        b'\\' => w.extend(it.next()),
                        _ => w.push(c),
                    }
                }
                s = it.as_slice();
                out.push(w);
            }
            b'{' => {
                let end = rest.iter().position(|&c| c == b'\n').map_or(rest.len(), |i| i + 1);
                let n = literal(s.get(..end.saturating_sub(1)).unwrap_or_default()).map_or(0, |l| l.0);
                let data = rest.get(end..).unwrap_or_default();
                let n = n.min(data.len());
                out.push(data.get(..n).unwrap_or_default().to_vec());
                s = data.get(n..).unwrap_or_default();
            }
            _ => {
                // A section such as BODY.PEEK[HEADER.FIELDS (A)] is one word.
                let mut depth = 0usize;
                let end = s
                    .iter()
                    .position(|&c| {
                        match c {
                            b'[' => depth += 1,
                            b']' => depth = depth.saturating_sub(1),
                            _ => {}
                        }
                        depth == 0 && matches!(c, b' ' | b'(' | b')')
                    })
                    .unwrap_or(s.len());
                out.push(s.get(..end).unwrap_or_default().to_vec());
                s = s.get(end..).unwrap_or_default();
            }
        }
    }
    out
}

/// The length in a `{n}` or `{n+}` at the end of `line`, and whether the
/// client waits for a go-ahead.
fn literal(line: &[u8]) -> Option<(usize, bool)> {
    let line = line.strip_suffix(b"\r").unwrap_or(line).strip_suffix(b"}")?;
    let open = line.iter().rposition(|&c| c == b'{')?;
    let n = std::str::from_utf8(line.get(open + 1..)?).ok()?;
    let (n, wait) = n.strip_suffix('+').map_or((n, true), |n| (n, false));
    Some((n.parse().ok()?, wait))
}

/// Whether `n` is in a set such as `1,4:7,9:*`, where `*` is `max`.
fn in_set(set: &str, n: u32, max: u32) -> bool {
    let num = |s: &str| if s == "*" { max } else { s.parse().unwrap_or(0) };
    set.split(',').any(|r| {
        let (a, b) = r.split_once(':').map_or((num(r), num(r)), |(a, b)| (num(a), num(b)));
        (a.min(b)..=a.max(b)).contains(&n)
    })
}

/// The start (Unix time) of a day such as `1-Feb-2024`.
fn day(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (d, m, y) = (it.next()?, it.next()?, it.next()?);
    let m = "janfebmaraprmayjunjulaugsepoctnovdec".find(&m.to_ascii_lowercase())? / 3 + 1;
    Some(mailo_time::days_from_civil(y.parse().ok()?, u8::try_from(m).ok()?, d.parse().ok()?) * 86_400)
}

fn internal_date(t: i64) -> String {
    let mut d = Vec::new();
    push_date(&mut d, t);
    let dt = mailo_time::from_unix(t);
    format!("{:0>11} {:02}:{:02}:{:02} +0000", String::from_utf8_lossy(&d), dt.hour, dt.minute, dt.second)
}

fn quote(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &c in s {
        if matches!(c, b'"' | b'\\') {
            out.push(b'\\');
        }
        out.push(c);
    }
    out.push(b'"');
}

type Words = std::vec::IntoIter<Vec<u8>>;

fn text(w: Option<Vec<u8>>) -> String {
    String::from_utf8_lossy(&w.unwrap_or_default()).into_owned()
}

fn mailbox(w: Option<Vec<u8>>) -> String {
    let mut name = String::new();
    decode_mailbox(&w.unwrap_or_default(), &mut name);
    if name.eq_ignore_ascii_case("inbox") { "INBOX".to_owned() } else { name }
}

/// The words of a parenthesised list (or the one word there is).
fn list(w: &mut Words) -> Vec<String> {
    let first = text(w.next());
    if first == "(" { w.by_ref().take_while(|x| x != b")").map(|x| text(Some(x))).collect() } else { vec![first] }
}

/// The end of a command: the text after `OK`, or a refusal.
type Done = Result<String, &'static str>;

const BAD: &str = "BAD not understood";
const NO_MAILBOX: &str = "NO [TRYCREATE] no such mailbox";

struct Session {
    state: Rc<State>,
    s: Stream,
    logged_in: bool,
    open: Option<String>,
    read_only: bool,
    /// The message count the client knows.
    exists: usize,
    out: Vec<u8>,
}

impl Session {
    async fn serve(state: Rc<State>, s: Stream) -> io::Result<()> {
        let mut c = Session { state, s, logged_in: false, open: None, read_only: false, exists: 0, out: Vec::new() };
        write(&mut c.s, format!("* OK [CAPABILITY {CAPS}] ready\r\n").as_bytes()).await?;
        while let Some(cmd) = c.read_command().await? {
            let mut w = words(&cmd).into_iter();
            let tag = text(w.next());
            let mut verb = text(w.next()).to_ascii_uppercase();
            if verb == "LOGOUT" {
                return write(&mut c.s, format!("* BYE\r\n{tag} OK bye\r\n").as_bytes()).await;
            }
            c.out.clear();
            let done = if verb == "IDLE" {
                c.idle().await?
            } else {
                let uid = verb == "UID";
                if uid {
                    verb = text(w.next()).to_ascii_uppercase();
                }
                c.run(&verb, uid, &mut w)
            };
            c.news();
            let end = match done {
                Ok(t) => format!("{tag} OK {t}\r\n"),
                Err(t) => format!("{tag} {t}\r\n"),
            };
            c.out.extend_from_slice(end.as_bytes());
            write(&mut c.s, &c.out).await?;
        }
        Ok(())
    }

    /// A whole command, literals in place.
    async fn read_command(&mut self) -> io::Result<Option<Vec<u8>>> {
        let (mut cmd, mut line) = (Vec::new(), Vec::new());
        loop {
            if read_line(&mut self.s, &mut line).await?.is_none() {
                return Ok(None);
            }
            cmd.extend_from_slice(&line);
            let Some((n, wait)) = literal(&line) else { return Ok(Some(cmd)) };
            if cmd.len().saturating_add(n) > MAX_COMMAND {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if wait {
                write(&mut self.s, b"+ go ahead\r\n").await?;
            }
            cmd.extend_from_slice(b"\r\n");
            let at = cmd.len();
            cmd.resize(at + n, 0);
            self.s.read_exact(cmd.get_mut(at..).unwrap_or_default()).await?;
        }
    }

    /// Mention messages that arrived since the client last heard.
    fn news(&mut self) {
        let boxes = self.state.boxes.borrow();
        if let Some(b) = self.open.as_ref().and_then(|o| boxes.get(o)) {
            if b.msgs.len() > self.exists {
                self.out.extend_from_slice(format!("* {} EXISTS\r\n", b.msgs.len()).as_bytes());
            }
            self.exists = b.msgs.len();
        }
    }

    async fn idle(&mut self) -> io::Result<Done> {
        if !self.logged_in {
            return Ok(Err("NO log in first"));
        }
        write(&mut self.s, b"+ idling\r\n").await?;
        let state = Rc::clone(&self.state);
        loop {
            self.news();
            write(&mut self.s, &self.out).await?;
            self.out.clear();
            // Only wait for data here, so that news never cuts a line in half.
            let s = &mut self.s;
            let data = pin!(poll_fn(|cx| s.poll_fill_buf(cx).map(|r| r.map(<[u8]>::len))));
            if let Either::Right(n) = select(state.changed.notified(), data).await {
                n?;
                break;
            }
        }
        let mut line = Vec::new();
        read_line(&mut self.s, &mut line).await?;
        Ok(if line.eq_ignore_ascii_case(b"DONE") { Ok("done".into()) } else { Err(BAD) })
    }

    fn run(&mut self, verb: &str, uid: bool, w: &mut Words) -> Done {
        let state = Rc::clone(&self.state);
        match verb {
            "CAPABILITY" => {
                self.out.extend_from_slice(format!("* CAPABILITY {CAPS}\r\n").as_bytes());
                return Ok("done".into());
            }
            "NOOP" => return Ok("done".into()),
            "LOGIN" => {
                let (u, p) = (text(w.next()), text(w.next()));
                self.logged_in = u == state.user && p == state.pass;
                return if self.logged_in {
                    Ok(format!("[CAPABILITY {CAPS}] welcome"))
                } else {
                    Err("NO [AUTHENTICATIONFAILED] wrong user or password")
                };
            }
            _ if !self.logged_in => return Err("NO log in first"),
            _ => {}
        }
        let mut boxes = state.boxes.borrow_mut();
        match verb {
            "SELECT" | "EXAMINE" => {
                self.open = None;
                let name = mailbox(w.next());
                let b = boxes.get(&name).ok_or("NO no such mailbox")?;
                self.exists = b.msgs.len();
                self.read_only = verb == "EXAMINE";
                let t = format!(
                    "* {} EXISTS\r\n* 0 RECENT\r\n* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                     * OK [UIDVALIDITY {}] ok\r\n* OK [UIDNEXT {}] ok\r\n",
                    b.msgs.len(),
                    b.validity,
                    b.next
                );
                self.out.extend_from_slice(t.as_bytes());
                self.open = Some(name);
                return Ok(if self.read_only { "[READ-ONLY] done" } else { "[READ-WRITE] done" }.into());
            }
            "LIST" => {
                let (_, pattern) = (w.next(), mailbox(w.next()));
                for name in boxes.keys().filter(|n| glob(pattern.as_bytes(), n.as_bytes())) {
                    self.out.extend_from_slice(b"* LIST () \"/\" ");
                    let mut wire = Vec::new();
                    encode_mailbox(name, &mut wire);
                    quote(&mut self.out, &wire);
                    self.out.extend_from_slice(b"\r\n");
                }
                return Ok("done".into());
            }
            "APPEND" => {
                let b = boxes.get_mut(&mailbox(w.next())).ok_or(NO_MAILBOX)?;
                let flags = if w.as_slice().first().is_some_and(|x| x == b"(") { list(w) } else { Vec::new() };
                // The message is last; an optional date comes before it.
                let raw = w.next_back().ok_or(BAD)?;
                let uid = b.add(flags, mailo_time::now(), raw);
                state.changed.notify_waiters();
                return Ok(format!("[APPENDUID {} {uid}] done", b.validity));
            }
            _ => {}
        }

        // The rest work on the open mailbox.
        let name = self.open.clone().ok_or("BAD open a mailbox first")?;
        if self.read_only && matches!(verb, "STORE" | "MOVE" | "EXPUNGE") {
            return Err("NO the mailbox is open read-only");
        }
        let b = boxes.get_mut(&name).ok_or("NO the mailbox is gone")?;
        let (last_uid, count) = (b.msgs.last().map_or(0, |m| m.uid), b.msgs.len());
        let named = |set: &str, i: usize, m: &Msg| {
            if uid { in_set(set, m.uid, last_uid) } else { in_set(set, seq(i), seq(count.saturating_sub(1))) }
        };
        match verb {
            "SEARCH" => {
                let keys: Vec<String> = w.map(|x| text(Some(x))).collect();
                let mut hits = String::new();
                for (i, m) in b.msgs.iter().enumerate() {
                    if matches(m, i, count, last_uid, &keys)? {
                        let _ = write!(hits, " {}", if uid { m.uid } else { seq(i) });
                    }
                }
                self.out.extend_from_slice(format!("* SEARCH{hits}\r\n").as_bytes());
            }
            "FETCH" => {
                let set = text(w.next());
                let items = list(w);
                for (i, m) in b.msgs.iter_mut().enumerate().filter(|(i, m)| named(&set, *i, m)) {
                    fetch(&mut self.out, seq(i), m, &items, uid, self.read_only)?;
                }
            }
            "STORE" => {
                let (set, how) = (text(w.next()), text(w.next()).to_ascii_uppercase());
                let flags = list(w);
                for (i, m) in b.msgs.iter_mut().enumerate().filter(|(i, m)| named(&set, *i, m)) {
                    if !how.starts_with('+') {
                        m.flags.retain(|f| how.starts_with('-') && !flags.iter().any(|x| x.eq_ignore_ascii_case(f)));
                    }
                    if !how.starts_with('-') {
                        for f in &flags {
                            if !m.has(f) {
                                m.flags.push(f.clone());
                            }
                        }
                    }
                    if !how.ends_with(".SILENT") {
                        fetch(&mut self.out, seq(i), m, &["FLAGS".into()], uid, true)?;
                    }
                }
            }
            "COPY" | "MOVE" => {
                let (set, dest) = (text(w.next()), mailbox(w.next()));
                let mut picked = Vec::new();
                for (_, m) in b.msgs.iter().enumerate().filter(|(i, m)| named(&set, *i, m)) {
                    picked.push((m.uid, m.flags.clone(), m.date, m.raw.clone()));
                }
                let to = boxes.get_mut(&dest).ok_or(NO_MAILBOX)?;
                let uids: Vec<u32> = picked.iter().map(|p| p.0).collect();
                for (_, flags, date, raw) in picked {
                    to.add(flags, date, raw);
                }
                state.changed.notify_waiters();
                if verb == "MOVE" {
                    if let Some(b) = boxes.get_mut(&name) {
                        self.remove(b, |m| uids.contains(&m.uid));
                    }
                }
            }
            "EXPUNGE" => {
                let set = if uid { text(w.next()) } else { "1:*".into() };
                self.remove(b, |m| m.has("\\Deleted") && in_set(&set, m.uid, last_uid));
            }
            _ => return Err(BAD),
        }
        Ok("done".into())
    }

    /// Remove messages and say so.
    fn remove(&mut self, b: &mut Mailbox, gone: impl Fn(&Msg) -> bool) {
        let mut at = 1;
        b.msgs.retain(|m| {
            let gone = gone(m);
            if gone {
                self.out.extend_from_slice(format!("* {at} EXPUNGE\r\n").as_bytes());
                self.exists = self.exists.saturating_sub(1);
            } else {
                at += 1;
            }
            !gone
        });
    }
}

/// The sequence number of the message at `i`.
fn seq(i: usize) -> u32 {
    u32::try_from(i).map_or(u32::MAX, |i| i.saturating_add(1))
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((&c @ (b'*' | b'%'), rest)) => (0..=s.len())
            .take_while(|&i| c == b'*' || !s.get(..i).unwrap_or_default().contains(&b'/'))
            .any(|i| glob(rest, s.get(i..).unwrap_or_default())),
        Some((c, rest)) => s.split_first().is_some_and(|(x, s)| x == c && glob(rest, s)),
    }
}

/// Whether a message meets every SEARCH key.
fn matches(m: &Msg, i: usize, count: usize, last_uid: u32, keys: &[String]) -> Result<bool, &'static str> {
    let mut k = keys.iter().map(String::as_str);
    let mut all = true;
    while let Some(key) = k.next() {
        let mut arg = || k.next().ok_or(BAD);
        all &= match key.to_ascii_uppercase().as_str() {
            "CHARSET" => arg().map(|_| true)?,
            "ALL" => true,
            "SEEN" => m.has("\\Seen"),
            "UNSEEN" => !m.has("\\Seen"),
            "FLAGGED" => m.has("\\Flagged"),
            "DELETED" => m.has("\\Deleted"),
            "FROM" => m.holds("From", arg()?),
            "TO" => m.holds("To", arg()?),
            "CC" => m.holds("Cc", arg()?),
            "SUBJECT" => m.holds("Subject", arg()?),
            "HEADER" => {
                let name = arg()?;
                m.holds(name, arg()?)
            }
            "SINCE" => m.date >= day(arg()?).ok_or(BAD)?,
            "BEFORE" => m.date < day(arg()?).ok_or(BAD)?,
            "UID" => in_set(arg()?, m.uid, last_uid),
            s if s.starts_with(|c: char| c.is_ascii_digit() || c == '*') => {
                in_set(s, seq(i), seq(count.saturating_sub(1)))
            }
            _ => return Err("BAD a SEARCH key this server does not know"),
        };
    }
    Ok(all)
}

/// Write one FETCH response. A plain `BODY[]` marks the message read.
fn fetch(out: &mut Vec<u8>, n: u32, m: &mut Msg, items: &[String], uid: bool, peek: bool) -> Result<(), &'static str> {
    let items: Vec<String> = items.iter().map(|i| i.to_ascii_uppercase()).collect();
    if !peek && items.iter().any(|i| i.starts_with("BODY[")) && !m.has("\\Seen") {
        m.flags.push("\\Seen".into());
    }
    out.extend_from_slice(format!("* {n} FETCH (").as_bytes());
    if uid && !items.iter().any(|i| i == "UID") {
        out.extend_from_slice(format!("UID {} ", m.uid).as_bytes());
    }
    for item in &items {
        let part = match item.as_str() {
            "UID" => format!("UID {}", m.uid),
            "FLAGS" => format!("FLAGS ({})", m.flags.join(" ")),
            "RFC822.SIZE" => format!("RFC822.SIZE {}", m.raw.len()),
            "INTERNALDATE" => format!("INTERNALDATE \"{}\"", internal_date(m.date)),
            "BODY[]" | "BODY.PEEK[]" | "BODY[HEADER]" | "BODY.PEEK[HEADER]" => {
                let (name, data) =
                    if item.ends_with("[]") { ("BODY[]", m.raw.as_slice()) } else { ("BODY[HEADER]", m.header()) };
                out.extend_from_slice(format!("{name} {{{}}}\r\n", data.len()).as_bytes());
                out.extend_from_slice(data);
                String::new()
            }
            _ => return Err("BAD a FETCH item this server does not know"),
        };
        out.extend_from_slice(part.as_bytes());
        out.push(b' ');
    }
    if out.last() == Some(&b' ') {
        out.pop();
    }
    out.extend_from_slice(b")\r\n");
    Ok(())
}
