//! The client against a scripted IMAP server on loopback.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kinetio::sync::CancellationToken;
use kinetio_http_tls::rustls;
use kinetio_http_tls::{ClientConfig, ServerConfig};
use mailo_imap::{Client, Config, Credentials, Error, FlagOp, IdleEvent, Items, Search, Security, Set};

const CERT: &str = include_str!("fixtures/cert.pem");
const KEY: &str = include_str!("fixtures/key.pem");

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

struct S {
    io: BufReader<Box<dyn Stream>>,
}

impl S {
    fn send(&mut self, s: &str) {
        let w = self.io.get_mut();
        w.write_all(s.as_bytes()).unwrap();
        w.flush().unwrap();
    }
    fn send_bytes(&mut self, b: &[u8]) {
        let w = self.io.get_mut();
        w.write_all(b).unwrap();
        w.flush().unwrap();
    }
    fn line(&mut self) -> String {
        let mut l = String::new();
        self.io.read_line(&mut l).unwrap();
        l.trim_end_matches("\r\n").to_owned()
    }
    /// Read a command; returns (tag, rest).
    fn cmd(&mut self, want: &str) -> (String, String) {
        let l = self.line();
        let (tag, rest) = l.split_once(' ').unwrap_or((&l, ""));
        assert!(rest.starts_with(want), "expected {want:?}, got {l:?}");
        (tag.to_owned(), rest.to_owned())
    }
    /// Read `n` bytes (a literal) then the rest of the line.
    fn literal(&mut self, n: usize) -> (Vec<u8>, String) {
        let mut b = vec![0u8; n];
        self.io.read_exact(&mut b).unwrap();
        (b, self.line())
    }
    fn starttls(self) -> S {
        let cfg = ServerConfig::from_pem(CERT, KEY).unwrap();
        let conn = rustls::ServerConnection::new(Arc::clone(cfg.rustls())).unwrap();
        assert!(self.io.buffer().is_empty());
        let tls = rustls::StreamOwned::new(conn, self.io.into_inner());
        S { io: BufReader::new(Box::new(tls)) }
    }
}

fn server(script: impl FnOnce(S) + Send + 'static) -> (u16, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        script(S { io: BufReader::new(Box::new(s)) });
    });
    (port, h)
}

fn config(port: u16, security: Security) -> Config {
    let mut c = Config::new("localhost", port);
    c.security = security;
    c.tls = Some(ClientConfig::with_roots_pem(CERT).unwrap());
    c.timeouts.connect = Duration::from_secs(10);
    c.timeouts.command = Duration::from_secs(10);
    c.credentials = Some(Credentials::Password { user: "joe".into(), pass: "p@ss \"x\"".into() });
    c.allow_plaintext_auth = true;
    c
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    kinetio::block_on(f)
}

#[test]
fn login_select_search_fetch_store_move_append_list() {
    let (port, h) = server(|mut s| {
        s.send("* OK [CAPABILITY IMAP4rev1 UIDPLUS] ready\r\n");
        let (t, rest) = s.cmd("LOGIN");
        assert_eq!(rest, "LOGIN joe \"p@ss \\\"x\\\"\"");
        s.send(&format!("{t} OK [CAPABILITY IMAP4rev1 UIDPLUS] done\r\n"));
        let (t, rest) = s.cmd("SELECT");
        assert_eq!(rest, "SELECT Entw&APw-rfe");
        s.send("* 3 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 77] v\r\n* OK [UIDNEXT 12] n\r\n* FLAGS (\\Seen)\r\n");
        s.send(&format!("{t} OK [READ-WRITE] selected\r\n"));
        let (t, rest) = s.cmd("UID SEARCH");
        assert_eq!(rest, "UID SEARCH FROM a@b.c UNSEEN");
        s.send(&format!("* SEARCH 4 9 11\r\n{t} OK\r\n"));
        let (t, rest) = s.cmd("UID FETCH");
        assert_eq!(rest, "UID FETCH 4,9,11 (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[])");
        s.send("* 1 FETCH (UID 4 FLAGS () RFC822.SIZE 9 BODY[] {9}\r\nSubject:\r)\r\n");
        s.send("* 2 FETCH (UID 9 FLAGS (\\Seen) BODY[] {0}\r\n)\r\n");
        s.send(&format!("{t} OK fetched\r\n"));
        let (t, rest) = s.cmd("UID STORE");
        assert_eq!(rest, "UID STORE 4,9 +FLAGS.SILENT (\\Seen $Done)");
        s.send(&format!("{t} OK\r\n"));
        // No MOVE: COPY, STORE \Deleted, UID EXPUNGE.
        let (t, rest) = s.cmd("UID COPY");
        assert_eq!(rest, "UID COPY 4 Archive");
        s.send(&format!("{t} OK [COPYUID 5 4 100]\r\n"));
        let (t, _) = s.cmd("UID STORE 4 +FLAGS.SILENT (\\Deleted)");
        s.send(&format!("{t} OK\r\n"));
        let (t, _) = s.cmd("UID EXPUNGE 4");
        s.send(&format!("* 1 EXPUNGE\r\n{t} OK\r\n"));
        // APPEND with a synchronising literal: wait for `+`.
        let (t, rest) = s.cmd("APPEND");
        assert_eq!(rest, "APPEND Sent (\\Seen) {7}");
        s.send("+ go\r\n");
        let (body, tail) = s.literal(7);
        assert_eq!(body, b"Hi\r\nyou");
        assert_eq!(tail, "");
        s.send(&format!("{t} OK [APPENDUID 5 101] appended\r\n"));
        let (t, rest) = s.cmd("LIST");
        assert_eq!(rest, "LIST \"\" \"*\"");
        s.send("* LIST (\\HasNoChildren) \"/\" INBOX\r\n* LIST (\\Drafts) \"/\" \"Entw&APw-rfe\"\r\n");
        s.send(&format!("{t} OK\r\n"));
        let (t, _) = s.cmd("LOGOUT");
        s.send(&format!("* BYE\r\n{t} OK\r\n"));
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        assert!(c.capabilities().uidplus && !c.capabilities().move_);
        let m = c.select("Entwürfe").await.unwrap();
        assert_eq!((m.exists, m.uid_validity, m.uid_next, m.read_only), (3, 77, 12, false));
        let mut uids = Vec::new();
        c.search(&Search { from: Some("a@b.c"), unseen: true, ..Search::default() }, &mut uids).await.unwrap();
        assert_eq!(uids, [4, 9, 11]);
        let mut got = Vec::new();
        let n = c
            .fetch(Set::Uids(&uids), Items::Full, |f| {
                got.push((f.uid.unwrap(), f.body.unwrap().to_vec()));
            })
            .await
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(got, [(4, b"Subject:\r".to_vec()), (9, Vec::new())]);
        c.store(&[4, 9], FlagOp::Add, &["\\Seen", "$Done"]).await.unwrap();
        c.move_to(&[4], "Archive").await.unwrap();
        assert_eq!(c.mailbox().exists, 2);
        assert!(c.take_changed());
        assert_eq!(c.append("Sent", &["\\Seen"], b"Hi\r\nyou").await.unwrap(), Some((5, 101)));
        let mut names = Vec::new();
        c.list("*", |n, d, _| names.push((n.to_owned(), d))).await.unwrap();
        assert_eq!(names, [("INBOX".to_owned(), Some(b'/')), ("Entwürfe".to_owned(), Some(b'/'))]);
        c.logout().await;
    });
    h.join().unwrap();
}

#[test]
fn starttls_then_sasl_ir_plain_and_literal_plus() {
    let (port, h) = server(|mut s| {
        s.send("* OK ready\r\n");
        let (t, _) = s.cmd("CAPABILITY");
        s.send(&format!("* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n{t} OK\r\n"));
        let (t, _) = s.cmd("STARTTLS");
        s.send(&format!("{t} OK begin\r\n"));
        let mut s = s.starttls();
        let (t, _) = s.cmd("CAPABILITY");
        s.send(&format!("* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ IDLE MOVE\r\n{t} OK\r\n"));
        let (t, rest) = s.cmd("AUTHENTICATE PLAIN");
        // \0joe\0p@ss "x"
        assert_eq!(rest, "AUTHENTICATE PLAIN AGpvZQBwQHNzICJ4Ig==");
        s.send(&format!("{t} OK [CAPABILITY IMAP4rev1 IDLE MOVE LITERAL+] in\r\n"));
        // LITERAL+: the search string goes inline without waiting.
        let (t, rest) = s.cmd("UID SEARCH CHARSET UTF-8 SUBJECT {5+}");
        assert!(rest.ends_with("{5+}"));
        let (b, tail) = s.literal(5);
        assert_eq!(b, "café".as_bytes());
        assert_eq!(tail, "");
        s.send(&format!("* SEARCH\r\n{t} OK\r\n"));
        let (t, rest) = s.cmd("UID MOVE");
        assert_eq!(rest, "UID MOVE 1:3 Trash");
        s.send(&format!("{t} OK\r\n"));
    });
    run(async {
        let c = Client::connect(&config(port, Security::StartTls)).await.unwrap();
        let mut c = c;
        assert!(c.is_tls());
        assert!(c.capabilities().idle);
        let mut uids = vec![7];
        c.search(&Search { subject: Some("café"), ..Search::default() }, &mut uids).await.unwrap();
        assert_eq!(uids, [7]);
        c.move_to(&[1, 2, 3], "Trash").await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn starttls_injection_is_refused() {
    let (port, h) = server(|mut s| {
        s.send("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n");
        let (t, _) = s.cmd("STARTTLS");
        s.send(&format!("{t} OK begin\r\n* OK injected\r\n"));
    });
    let e = run(Client::connect(&config(port, Security::StartTls))).unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e}");
    h.join().unwrap();
}

#[test]
fn starttls_missing_and_plaintext_login_refused() {
    let (port, h) = server(|mut s| {
        s.send("* OK [CAPABILITY IMAP4rev1] ready\r\n");
        let _ = s.line();
    });
    let e = run(Client::connect(&config(port, Security::StartTls))).unwrap_err();
    assert!(matches!(e, Error::Unsupported(_)), "{e}");
    h.join().unwrap();
    let (port, h) = server(|mut s| {
        s.send("* OK [CAPABILITY IMAP4rev1] ready\r\n");
        let _ = s.line();
    });
    let mut cfg = config(port, Security::None);
    cfg.allow_plaintext_auth = false;
    let e = run(Client::connect(&cfg)).unwrap_err();
    assert!(matches!(e, Error::Unsupported(_)), "{e}");
    h.join().unwrap();
}

#[test]
fn xoauth2_failure_challenge_and_rejection_detail() {
    let (port, h) = server(|mut s| {
        s.send("* OK [CAPABILITY IMAP4rev1 AUTH=XOAUTH2] ready\r\n");
        let (t, rest) = s.cmd("AUTHENTICATE XOAUTH2");
        assert_eq!(rest, "AUTHENTICATE XOAUTH2");
        s.send("+ \r\n");
        let b64 = s.line();
        assert!(!b64.is_empty());
        s.send("+ eyJzdGF0dXMiOiI0MDEifQ==\r\n");
        assert_eq!(s.line(), "");
        s.send(&format!("{t} NO [AUTHENTICATIONFAILED] bad token\r\n"));
    });
    let mut cfg = config(port, Security::None);
    cfg.credentials = Some(Credentials::XOAuth2 { user: "joe".into(), token: "t".into() });
    let e = run(Client::connect(&cfg)).unwrap_err();
    match e {
        Error::Rejected { code, text, .. } => {
            assert_eq!(code.as_deref(), Some("AUTHENTICATIONFAILED"));
            assert_eq!(text, "bad token");
        }
        e => panic!("{e}"),
    }
    h.join().unwrap();
}

#[test]
fn idle_change_cancel_and_refresh() {
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH [CAPABILITY IMAP4rev1 IDLE] hi\r\n");
        let (t, _) = s.cmd("SELECT INBOX");
        s.send(&format!("* 1 EXISTS\r\n{t} OK\r\n"));
        // 1: a new message arrives.
        let (t, _) = s.cmd("IDLE");
        s.send("+ idling\r\n");
        thread::sleep(Duration::from_millis(50));
        s.send("* 2 EXISTS\r\n");
        assert_eq!(s.line(), "DONE");
        s.send(&format!("{t} OK done\r\n"));
        // 2: cancelled while idle.
        let (t, _) = s.cmd("IDLE");
        s.send("+ idling\r\n");
        assert_eq!(s.line(), "DONE");
        s.send(&format!("{t} OK done\r\n"));
        // 3: the refresh time passes.
        let (t, _) = s.cmd("IDLE");
        s.send("+ idling\r\n");
        assert_eq!(s.line(), "DONE");
        s.send(&format!("{t} OK done\r\n"));
        let (t, _) = s.cmd("NOOP");
        s.send(&format!("{t} OK\r\n"));
    });
    let mut cfg = config(port, Security::None);
    cfg.timeouts.idle_refresh = Duration::from_millis(200);
    run(async {
        let mut c = Client::connect(&cfg).await.unwrap();
        c.select("INBOX").await.unwrap();
        let stop = CancellationToken::new();
        assert_eq!(c.idle(&stop, Duration::from_secs(1)).await.unwrap(), IdleEvent::Changed);
        assert_eq!(c.mailbox().exists, 2);
        let s2 = stop.clone();
        kinetio::spawn(async move {
            kinetio::time::sleep(Duration::from_millis(50)).await;
            s2.cancel();
        });
        assert_eq!(c.idle(&stop, Duration::from_secs(1)).await.unwrap(), IdleEvent::Cancelled);
        let fresh = CancellationToken::new();
        assert_eq!(c.idle(&fresh, Duration::from_secs(1)).await.unwrap(), IdleEvent::Timeout);
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn idle_fallback_polls_with_noop() {
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH [CAPABILITY IMAP4rev1] hi\r\n");
        let (t, _) = s.cmd("NOOP");
        s.send(&format!("* 4 EXISTS\r\n{t} OK\r\n"));
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        let stop = CancellationToken::new();
        assert_eq!(c.idle(&stop, Duration::from_millis(20)).await.unwrap(), IdleEvent::Changed);
    });
    h.join().unwrap();
}

#[test]
fn hostile_servers_fail_cleanly() {
    // Garbage.
    let (port, h) = server(|mut s| s.send("garbage without a tag\r\n"));
    assert!(run(Client::connect(&config(port, Security::None))).is_err());
    h.join().unwrap();
    // A literal over max_response.
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH hi\r\n");
        let (_, _) = s.cmd("CAPABILITY");
        s.send("* 1 FETCH (BODY[] {99999999}\r\n");
        let _ = s.line();
    });
    let mut cfg = config(port, Security::None);
    cfg.max_response = 1024;
    let e = run(Client::connect(&cfg)).unwrap_err();
    assert!(matches!(e, Error::TooLarge), "{e}");
    h.join().unwrap();
    // A server that goes silent.
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH [CAPABILITY IMAP4rev1] hi\r\n");
        let _ = s.line();
        thread::sleep(Duration::from_millis(500));
    });
    let mut cfg = config(port, Security::None);
    cfg.timeouts.command = Duration::from_millis(100);
    run(async {
        let mut c = Client::connect(&cfg).await.unwrap();
        let e = c.noop().await.unwrap_err();
        assert!(matches!(e, Error::Timeout(_)), "{e}");
        assert!(c.is_broken());
        assert!(matches!(c.noop().await.unwrap_err(), Error::Broken));
    });
    h.join().unwrap();
    // BYE mid-command.
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH [CAPABILITY IMAP4rev1] hi\r\n");
        let _ = s.line();
        s.send("* BYE shutting down\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        assert!(matches!(c.noop().await.unwrap_err(), Error::Bye(_)));
    });
    h.join().unwrap();
    // A wrong tag.
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH [CAPABILITY IMAP4rev1] hi\r\n");
        let _ = s.line();
        s.send("Z9 OK\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        assert!(matches!(c.noop().await.unwrap_err(), Error::Protocol(_)));
    });
    h.join().unwrap();
}

#[test]
fn no_keeps_the_session_and_bad_args_are_refused_locally() {
    let (port, h) = server(|mut s| {
        s.send("* PREAUTH [CAPABILITY IMAP4rev1] hi\r\n");
        let (t, _) = s.cmd("SELECT Nope");
        s.send(&format!("{t} NO [NONEXISTENT] no such mailbox\r\n"));
        let (t, _) = s.cmd("NOOP");
        s.send(&format!("{t} OK\r\n"));
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        let e = c.select("Nope").await.unwrap_err();
        assert!(matches!(&e, Error::Rejected { code: Some(c), .. } if c == "NONEXISTENT"), "{e}");
        assert!(!c.is_broken());
        assert!(matches!(c.select("a\r\nB LOGOUT").await.unwrap_err(), Error::Encode(_)));
        assert!(matches!(c.store(&[1], FlagOp::Add, &["\\Seen) (x"]).await.unwrap_err(), Error::Encode(_)));
        let e = c.search(&Search { from: Some("x\r\nA LOGOUT"), ..Search::default() }, &mut Vec::new()).await;
        assert!(matches!(e.unwrap_err(), Error::Encode(_)));
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn implicit_tls_and_sequence_fetch() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let cfg = ServerConfig::from_pem(CERT, KEY).unwrap();
        let conn = rustls::ServerConnection::new(Arc::clone(cfg.rustls())).unwrap();
        let mut s = S { io: BufReader::new(Box::new(rustls::StreamOwned::new(conn, tcp))) };
        s.send("* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] hi\r\n");
        let (t, rest) = s.cmd("AUTHENTICATE PLAIN");
        assert_eq!(rest, "AUTHENTICATE PLAIN");
        s.send("+\r\n");
        assert_eq!(s.line(), "AGpvZQBwQHNzICJ4Ig==");
        s.send(&format!("{t} OK\r\n"));
        let (t, _) = s.cmd("CAPABILITY");
        s.send(&format!("* CAPABILITY IMAP4rev1 UIDPLUS\r\n{t} OK\r\n"));
        let (t, rest) = s.cmd("FETCH");
        assert_eq!(rest, "FETCH 8:10 (UID FLAGS RFC822.SIZE)");
        s.send_bytes(format!("* 8 FETCH (UID 1 FLAGS (\\Seen))\r\n{t} OK\r\n").as_bytes());
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::Implicit)).await.unwrap();
        let mut uids = Vec::new();
        c.fetch(Set::Seq(8, 10), Items::Flags, |f| uids.push(f.uid.unwrap())).await.unwrap();
        assert_eq!(uids, [1]);
    });
    h.join().unwrap();
}
