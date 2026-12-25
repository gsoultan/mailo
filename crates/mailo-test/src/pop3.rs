//! A POP3 server over a list of messages.

use std::cell::RefCell;
use std::fmt::{self, Write as _};
use std::io;
use std::rc::Rc;

use crate::net::{HOST, Listening, Stream, listen, read_line, write};

/// Unique id and message; `None` where there is none any more.
type Slot = Option<(usize, Vec<u8>)>;

struct State {
    user: String,
    pass: String,
    /// Unique id and message.
    inbox: RefCell<Vec<(usize, Vec<u8>)>>,
    next: RefCell<usize>,
}

/// A POP3 server on loopback, without TLS (clients need
/// `allow_plaintext_auth`). It offers USER, UIDL, TOP and PIPELINING.
///
/// As in the protocol, a session works on the messages that were there at
/// login, and its deletions happen at QUIT.
pub struct FakePop3 {
    state: Rc<State>,
    net: Listening,
}

impl fmt::Debug for FakePop3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakePop3").field("port", &self.port()).finish_non_exhaustive()
    }
}

impl FakePop3 {
    /// Start a server with an empty mailbox and this login.
    pub fn start(user: &str, pass: &str) -> io::Result<FakePop3> {
        let state = Rc::new(State {
            user: user.to_owned(),
            pass: pass.to_owned(),
            inbox: RefCell::default(),
            next: RefCell::new(1),
        });
        let shared = Rc::clone(&state);
        let net = listen(move |s, _| serve(Rc::clone(&shared), s))?;
        Ok(FakePop3 { state, net })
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

    /// Put a message (header, blank line, body) in the mailbox.
    pub fn deliver(&self, message: impl Into<Vec<u8>>) {
        let mut n = self.state.next.borrow_mut();
        self.state.inbox.borrow_mut().push((*n, message.into()));
        *n += 1;
    }

    /// The messages in the mailbox, oldest first.
    pub fn messages(&self) -> Vec<Vec<u8>> {
        self.state.inbox.borrow().iter().map(|m| m.1.clone()).collect()
    }
}

/// Append `m` as a multi-line response body: CRLF lines, dots stuffed.
/// `lines` limits the lines after the header.
fn body(out: &mut Vec<u8>, m: &[u8], lines: Option<usize>) {
    let mut left = lines;
    let mut in_body = false;
    for l in m.strip_suffix(b"\n").unwrap_or(m).split(|&c| c == b'\n') {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        if in_body {
            match &mut left {
                Some(0) => break,
                Some(n) => *n -= 1,
                None => {}
            }
        }
        in_body |= l.is_empty();
        if l.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(l);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
}

async fn serve(state: Rc<State>, mut s: Stream) -> io::Result<()> {
    write(&mut s, b"+OK ready\r\n").await?;
    let mut line = Vec::new();
    let mut user = None;
    // The maildrop as of login, and what was deleted from it.
    let mut drop: Option<Vec<Slot>> = None;
    let mut deleted: Vec<Slot> = Vec::new();
    while read_line(&mut s, &mut line).await?.is_some() {
        let text = String::from_utf8_lossy(&line).into_owned();
        let (verb, args) = text.split_once(' ').unwrap_or((&text, ""));
        let verb = verb.to_ascii_uppercase();
        let mut nums = args.split_ascii_whitespace().map(|a| a.parse::<usize>().unwrap_or(0));
        let (n, lines) = (nums.next(), nums.next());
        let mut out: Vec<u8> = Vec::new();
        let ok = b"+OK\r\n".as_slice();
        match (verb.as_str(), &mut drop) {
            ("CAPA", _) => out.extend_from_slice(b"+OK\r\nUSER\r\nUIDL\r\nTOP\r\nPIPELINING\r\n.\r\n"),
            ("QUIT", d) => {
                if d.is_some() {
                    let gone: Vec<usize> = deleted.iter().flatten().map(|m| m.0).collect();
                    state.inbox.borrow_mut().retain(|m| !gone.contains(&m.0));
                }
                return write(&mut s, b"+OK bye\r\n").await;
            }
            ("USER", None) => {
                user = Some(args.to_owned());
                out.extend_from_slice(ok);
            }
            ("PASS", None) => {
                if user.take().as_ref() == Some(&state.user) && args == state.pass {
                    let now: Vec<_> = state.inbox.borrow().iter().cloned().map(Some).collect();
                    deleted = vec![None; now.len()];
                    drop = Some(now);
                    out.extend_from_slice(ok);
                } else {
                    out.extend_from_slice(b"-ERR [AUTH] wrong user or password\r\n");
                }
            }
            ("NOOP", Some(_)) => out.extend_from_slice(ok),
            ("RSET", Some(d)) => {
                for (m, x) in d.iter_mut().zip(&mut deleted) {
                    if x.is_some() {
                        *m = x.take();
                    }
                }
                out.extend_from_slice(ok);
            }
            ("STAT", Some(d)) => {
                let size: usize = d.iter().flatten().map(|m| m.1.len()).sum();
                out.extend_from_slice(format!("+OK {} {size}\r\n", d.iter().flatten().count()).as_bytes());
            }
            ("LIST" | "UIDL", Some(d)) if n.is_none() => {
                let mut t = "+OK\r\n".to_owned();
                for (i, (id, m)) in d.iter().enumerate().filter_map(|(i, m)| Some((i, m.as_ref()?))) {
                    let _ = match verb.as_str() {
                        "LIST" => write!(t, "{} {}\r\n", i + 1, m.len()),
                        _ => write!(t, "{} fake-{id}\r\n", i + 1),
                    };
                }
                out.extend_from_slice(t.as_bytes());
                out.extend_from_slice(b".\r\n");
            }
            ("RETR" | "TOP" | "DELE" | "LIST" | "UIDL", Some(d)) => {
                let i = n.unwrap_or(0).wrapping_sub(1);
                match (d.get_mut(i), verb.as_str()) {
                    (Some(m @ Some(_)), "DELE") => {
                        if let Some(x) = deleted.get_mut(i) {
                            *x = m.take();
                        }
                        out.extend_from_slice(ok);
                    }
                    (Some(Some((_, m))), "LIST") => {
                        out.extend_from_slice(format!("+OK {} {}\r\n", i + 1, m.len()).as_bytes());
                    }
                    (Some(Some((id, _))), "UIDL") => {
                        out.extend_from_slice(format!("+OK {} fake-{id}\r\n", i + 1).as_bytes());
                    }
                    (Some(Some((_, m))), v) => {
                        out.extend_from_slice(ok);
                        body(&mut out, m, if v == "TOP" { Some(lines.unwrap_or(0)) } else { None });
                    }
                    _ => out.extend_from_slice(b"-ERR no such message\r\n"),
                }
            }
            _ => out.extend_from_slice(b"-ERR not understood here\r\n"),
        }
        write(&mut s, &out).await?;
    }
    Ok(())
}
