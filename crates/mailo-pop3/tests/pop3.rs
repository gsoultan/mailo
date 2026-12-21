//! The client against a scripted POP3 server on loopback.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kinetio_http_tls::rustls;
use kinetio_http_tls::{ClientConfig, ServerConfig};
use mailo_pop3::{Client, Config, Credentials, Error, Message, Security};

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
    fn line(&mut self) -> String {
        let mut l = String::new();
        self.io.read_line(&mut l).unwrap();
        l.trim_end_matches("\r\n").to_owned()
    }
    fn expect(&mut self, want: &str) {
        let l = self.line();
        assert_eq!(l, want);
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
    let mut c =
        Config::new("localhost", port, Credentials::Password { user: "joe".into(), pass: "s3cret pass".into() });
    c.security = security;
    c.tls = Some(ClientConfig::with_roots_pem(CERT).unwrap());
    c.timeouts.connect = Duration::from_secs(10);
    c.timeouts.command = Duration::from_secs(10);
    c.allow_plaintext_auth = true;
    c
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    kinetio::block_on(f)
}

const CAPA: &str = "+OK\r\nUSER\r\nUIDL\r\nTOP\r\nRESP-CODES\r\n.\r\n";

#[test]
fn user_pass_stat_list_uidl_retr_top_dele_quit() {
    let (port, h) = server(|mut s| {
        s.send("+OK POP3 ready\r\n");
        s.expect("CAPA");
        s.send(CAPA);
        s.expect("USER joe");
        s.send("+OK\r\n");
        s.expect("PASS s3cret pass");
        s.send("+OK maildrop locked\r\n");
        s.expect("CAPA");
        s.send(CAPA);
        s.expect("STAT");
        s.send("+OK 2 320\r\n");
        s.expect("LIST");
        s.send("+OK 2 messages\r\n1 120\r\n2 200\r\n.\r\n");
        s.expect("UIDL");
        s.send("+OK\r\n1 whqtswO00WBw418f9t5JxYwZ\r\n2 QhdPYR:00WBw1Ph7x7\r\n.\r\n");
        s.expect("RETR 1");
        s.send("+OK 120 octets\r\nSubject: hi\r\n\r\n..leading dot\r\nbody\r\n.\r\n");
        s.expect("TOP 2 0");
        s.send("+OK\r\nSubject: two\r\n\r\n.\r\n");
        s.expect("RETR 9");
        s.send("-ERR no such message\r\n");
        s.expect("DELE 1");
        s.send("+OK deleted\r\n");
        s.expect("NOOP");
        s.send("+OK\r\n");
        s.expect("RSET");
        s.send("+OK\r\n");
        s.expect("QUIT");
        s.send("+OK bye\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        assert!(c.capabilities().uidl && c.capabilities().top && !c.capabilities().pipelining);
        assert_eq!(c.stat().await.unwrap(), (2, 320));
        let mut sizes = Vec::new();
        c.list(|n, s| sizes.push((n, s))).await.unwrap();
        assert_eq!(sizes, [(1, 120), (2, 200)]);
        let mut uids = Vec::new();
        c.uidl(|n, u| uids.push((n, u.to_owned()))).await.unwrap();
        assert_eq!(uids[1], (2, "QhdPYR:00WBw1Ph7x7".to_owned()));
        let body = c.retr(1, |m| match m {
            Message::Body(b) => b.to_vec(),
            other => panic!("{other:?}"),
        });
        assert_eq!(body.await.unwrap(), b"Subject: hi\r\n\r\n.leading dot\r\nbody\r\n");
        let top = c.top(2, 0, |m| matches!(m, Message::Body(b) if b == b"Subject: two\r\n\r\n")).await.unwrap();
        assert!(top);
        let refused = c.retr(9, |m| matches!(m, Message::Refused("no such message"))).await.unwrap();
        assert!(refused);
        assert!(!c.is_broken());
        c.dele(1).await.unwrap();
        c.noop().await.unwrap();
        c.rset().await.unwrap();
        c.quit().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn pipelined_retr_and_dele_go_out_in_one_write() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nSASL PLAIN\r\nPIPELINING\r\n.\r\n");
        // AUTH PLAIN with the initial response on the line.
        s.expect("AUTH PLAIN AGpvZQBzM2NyZXQgcGFzcw==");
        s.send("+OK logged in\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nPIPELINING\r\n.\r\n");
        // All three commands are already waiting before any reply.
        s.expect("RETR 1");
        s.expect("RETR 2");
        s.expect("RETR 3");
        s.send("+OK\r\na\r\n.\r\n-ERR [SYS/TEMP] gone\r\n+OK\r\nc\r\n.\r\n");
        s.expect("DELE 1");
        s.expect("DELE 3");
        s.send("+OK\r\n+OK\r\n");
        s.expect("QUIT");
        s.send("+OK\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        let mut got = Vec::new();
        c.retr_many(&[1, 2, 3], |n, m| {
            got.push(match m {
                Message::Body(b) => (n, String::from_utf8(b.to_vec()).unwrap()),
                Message::Refused(t) => (n, format!("refused: {t}")),
                Message::TooLarge => (n, "too large".into()),
            })
        })
        .await
        .unwrap();
        assert_eq!(got, [(1, "a\r\n".into()), (2, "refused: gone".into()), (3, "c\r\n".into())]);
        assert_eq!(c.dele_many(&[1, 3]).await.unwrap(), 2);
        c.quit().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn stls_then_login() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nSTLS\r\nUSER\r\n.\r\n");
        s.expect("STLS");
        s.send("+OK begin TLS\r\n");
        let mut s = s.starttls();
        s.expect("CAPA");
        s.send("+OK\r\nUSER\r\n.\r\n");
        s.expect("USER joe");
        s.send("+OK\r\n");
        s.expect("PASS s3cret pass");
        s.send("+OK\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nUSER\r\n.\r\n");
        s.expect("QUIT");
        s.send("+OK\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::StartTls);
        cfg.allow_plaintext_auth = false;
        let c = Client::connect(&cfg).await.unwrap();
        assert!(c.is_tls());
        c.quit().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn implicit_tls_and_xoauth2_with_long_token() {
    let token = "t".repeat(400);
    let expect = {
        let raw = format!("user=joe@x.com\x01auth=Bearer {token}\x01\x01");
        let mut b64 = Vec::new();
        mailo_codec::base64_encode(raw.as_bytes(), &mut b64);
        String::from_utf8(b64).unwrap()
    };
    let (port, h) = server(move |s| {
        let mut s = s.starttls();
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nSASL XOAUTH2\r\n.\r\n");
        // Too long for the AUTH line: sent after the `+`.
        s.expect("AUTH XOAUTH2");
        s.send("+ \r\n");
        s.expect(&expect);
        s.send("+OK\r\n");
        s.expect("CAPA");
        s.send("+OK\r\n.\r\n");
        s.expect("QUIT");
        s.send("+OK\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::Implicit);
        cfg.allow_plaintext_auth = false;
        cfg.credentials = Credentials::XOAuth2 { user: "joe@x.com".into(), token: token.clone() };
        let c = Client::connect(&cfg).await.unwrap();
        c.quit().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn oauth_error_challenge_is_cancelled() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nSASL OAUTHBEARER\r\n.\r\n");
        let l = s.line();
        assert!(l.starts_with("AUTH OAUTHBEARER "), "{l}");
        s.send("+ eyJzdGF0dXMiOiI0MDEifQ==\r\n");
        s.expect("*");
        s.send("-ERR [AUTH] invalid token\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.credentials = Credentials::OAuthBearer { user: "a,b".into(), token: "t".into() };
        match Client::connect(&cfg).await.unwrap_err() {
            Error::Rejected { step: "AUTH", code: Some(c), .. } => assert_eq!(c, "AUTH"),
            e => panic!("{e:?}"),
        }
    });
    h.join().unwrap();
}

#[test]
fn refuses_plaintext_login_and_missing_stls() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nUSER\r\n.\r\n");
        let _ = s.line();
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.allow_plaintext_auth = false;
        assert!(matches!(Client::connect(&cfg).await, Err(Error::Unsupported(_))));
    });
    h.join().unwrap();
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nUSER\r\n.\r\n");
        let _ = s.line();
    });
    run(async {
        assert!(matches!(Client::connect(&config(port, Security::StartTls)).await, Err(Error::Unsupported("STLS"))));
    });
    h.join().unwrap();
}

#[test]
fn stls_injection_is_refused() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nSTLS\r\n.\r\n");
        s.expect("STLS");
        // A reply smuggled in before the handshake.
        s.send("+OK begin\r\n+OK injected\r\n");
        let _ = s.line();
    });
    run(async {
        assert!(matches!(Client::connect(&config(port, Security::StartTls)).await, Err(Error::Protocol(_))));
    });
    h.join().unwrap();
}

#[test]
fn server_without_capa_uses_user_pass_and_bad_login_is_rejected() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("-ERR unknown command\r\n");
        s.expect("USER joe");
        s.send("+OK\r\n");
        s.expect("PASS s3cret pass");
        s.send("-ERR [IN-USE] mailbox locked\r\n");
    });
    run(async {
        let e = Client::connect(&config(port, Security::None)).await.unwrap_err();
        assert!(e.is_transient(), "{e:?}");
        assert!(matches!(e, Error::Rejected { step: "PASS", .. }));
    });
    h.join().unwrap();
}

#[test]
fn oversized_message_is_skipped_and_session_continues() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("-ERR\r\n");
        s.expect("USER joe");
        s.send("+OK\r\n");
        s.expect("PASS s3cret pass");
        s.send("+OK\r\n");
        s.expect("RETR 1");
        s.send(&format!("+OK\r\n{}.\r\n", "0123456789\r\n".repeat(100)));
        s.expect("NOOP");
        s.send("+OK\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.max_message = 100;
        let mut c = Client::connect(&cfg).await.unwrap();
        assert!(c.retr(1, |m| m == Message::TooLarge).await.unwrap());
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn silent_server_times_out_and_session_breaks() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("-ERR\r\n");
        s.expect("USER joe");
        s.send("+OK\r\n");
        s.expect("PASS s3cret pass");
        s.send("+OK\r\n");
        s.expect("RETR 1");
        s.send("+OK\r\npartial line");
        thread::sleep(Duration::from_millis(800));
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.timeouts.command = Duration::from_millis(200);
        let mut c = Client::connect(&cfg).await.unwrap();
        assert!(matches!(c.retr(1, |_| ()).await, Err(Error::Timeout(_))));
        assert!(c.is_broken());
        assert!(matches!(c.noop().await, Err(Error::Broken)));
    });
    h.join().unwrap();
}

#[test]
fn injection_in_user_name_is_refused() {
    let (port, h) = server(|mut s| {
        s.send("+OK ready\r\n");
        s.expect("CAPA");
        s.send("+OK\r\nUSER\r\n.\r\n");
        let _ = s.line();
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.credentials = Credentials::Password { user: "joe\r\nDELE 1".into(), pass: "x".into() };
        assert!(matches!(Client::connect(&cfg).await, Err(Error::Encode(_))));
    });
    h.join().unwrap();
}
