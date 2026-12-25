//! The client against a scripted SMTP server on loopback.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kinetio_http_tls::rustls;
use kinetio_http_tls::{ClientConfig, ServerConfig};
use mailo_smtp::{Client, Config, Credentials, Envelope, Error, Pool, PoolConfig, Security};

const CERT: &str = include_str!("fixtures/cert.pem");
const KEY: &str = include_str!("fixtures/key.pem");

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// One server-side session: read lines, write replies, record commands.
struct Session {
    io: BufReader<Box<dyn Stream>>,
    log: Vec<String>,
}

impl Session {
    fn new(s: TcpStream) -> Session {
        Session { io: BufReader::new(Box::new(s)), log: Vec::new() }
    }
    fn send(&mut self, s: &str) {
        let w = self.io.get_mut();
        w.write_all(s.as_bytes()).unwrap();
        w.flush().unwrap();
    }
    fn line(&mut self) -> String {
        let mut l = String::new();
        self.io.read_line(&mut l).unwrap();
        let l = l.trim_end_matches("\r\n").to_owned();
        self.log.push(l.clone());
        l
    }
    fn expect(&mut self, prefix: &str) -> String {
        let l = self.line();
        assert!(l.starts_with(prefix), "expected {prefix:?}, got {l:?}");
        l
    }
    /// Read DATA up to the terminating dot; returns the raw bytes.
    fn data(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut l = Vec::new();
            self.io.read_until(b'\n', &mut l).unwrap();
            if l == b".\r\n" || l.is_empty() {
                return out;
            }
            out.extend_from_slice(&l);
        }
    }
    fn starttls(self) -> Session {
        let cfg = ServerConfig::from_pem(CERT, KEY).unwrap().alpn(&[]).unwrap();
        let conn = rustls::ServerConnection::new(Arc::clone(cfg.rustls())).unwrap();
        // The client must not have sent anything after STARTTLS.
        assert!(self.io.buffer().is_empty());
        let inner = self.io.into_inner();
        let tls = rustls::StreamOwned::new(conn, inner);
        Session { io: BufReader::new(Box::new(tls)), log: self.log }
    }
}

/// Run `script` on the next connection to a fresh listener; returns the
/// port and a handle yielding the session log.
fn server(script: impl FnOnce(Session) + Send + 'static) -> (u16, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        script(Session::new(s));
    });
    (port, h)
}

fn config(port: u16, security: Security) -> Config {
    let mut c = Config::new("localhost", port);
    c.security = security;
    c.tls = Some(ClientConfig::with_roots_pem(CERT).unwrap());
    c.timeouts.connect = Duration::from_secs(10);
    c.timeouts.command = Duration::from_secs(10);
    c
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    kinetio::block_on(f)
}

const MSG: &[u8] = b"Subject: hi\r\n\r\n.leading dot\nbare lf\r\nend";

#[test]
fn pipelined_send_with_one_refused_recipient() {
    let (port, h) = server(|mut s| {
        s.send("220 test ESMTP\r\n");
        s.expect("EHLO localhost");
        s.send("250-test\r\n250-PIPELINING\r\n250-SIZE 1000000\r\n250 8BITMIME\r\n");
        // All three commands arrive before any reply.
        s.expect("MAIL FROM:<a@example.com> SIZE=");
        s.expect("RCPT TO:<b@example.com>");
        s.expect("RCPT TO:<nobody@example.com>");
        s.expect("DATA");
        s.send("250 ok\r\n250 ok\r\n550 5.1.1 no such user\r\n354 go\r\n");
        let body = s.data();
        assert_eq!(body, b"Subject: hi\r\n\r\n..leading dot\r\nbare lf\r\nend\r\n");
        s.send("250 2.0.0 queued as X1\r\n");
        s.expect("QUIT");
        s.send("221 bye\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        assert!(c.extensions().pipelining);
        let to = ["b@example.com", "nobody@example.com"];
        let sent = c.send(&Envelope { from: "a@example.com", to: &to }, MSG).await.unwrap();
        assert_eq!(sent.accepted, 1);
        assert_eq!(sent.rejected.len(), 1);
        assert_eq!(sent.rejected[0].code, 550);
        assert!(c.last_reply().text.contains("queued as X1"));
        c.quit().await;
    });
    h.join().unwrap();
}

#[test]
fn all_recipients_refused_resets_and_stays_usable() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250 test\r\n");
        s.expect("MAIL FROM:<>");
        s.send("250 ok\r\n");
        s.expect("RCPT TO:<x@example.com>");
        s.send("450 4.2.1 try later\r\n");
        s.expect("RSET");
        s.send("250 ok\r\n");
        s.expect("NOOP");
        s.send("250 ok\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        let e = c.send(&Envelope { from: "", to: &["x@example.com"] }, MSG).await.unwrap_err();
        assert!(matches!(&e, Error::NoRecipients(r) if r.len() == 1), "{e:?}");
        assert!(e.is_transient());
        assert!(!c.is_broken());
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn starttls_then_auth_plain() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250-AUTH PLAIN\r\n250 STARTTLS\r\n");
        s.expect("STARTTLS");
        s.send("220 go ahead\r\n");
        let mut t = s.starttls();
        t.expect("EHLO");
        t.send("250-test\r\n250 AUTH PLAIN LOGIN\r\n");
        let auth = t.expect("AUTH PLAIN ");
        // base64("\0user\0pass")
        assert_eq!(auth, "AUTH PLAIN AHVzZXIAcGFzcw==");
        t.send("235 2.7.0 ok\r\n");
        t.expect("NOOP");
        t.send("250 ok\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::StartTls);
        cfg.credentials = Some(Credentials::Password { user: "user".into(), pass: "pass".into() });
        let mut c = Client::connect(&cfg).await.unwrap();
        assert!(c.is_tls());
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn starttls_required_but_missing_fails() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250 test\r\n");
    });
    run(async {
        let e = Client::connect(&config(port, Security::StartTls)).await.unwrap_err();
        assert!(matches!(e, Error::Unsupported("STARTTLS")), "{e:?}");
    });
    h.join().unwrap();
}

#[test]
fn starttls_injection_is_refused() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250 STARTTLS\r\n");
        s.expect("STARTTLS");
        // A reply smuggled in the same packet as the STARTTLS reply.
        s.send("220 go\r\n250 injected\r\n");
    });
    run(async {
        let e = Client::connect(&config(port, Security::StartTls)).await.unwrap_err();
        assert!(matches!(e, Error::Protocol(_)), "{e:?}");
    });
    h.join().unwrap();
}

#[test]
fn auth_without_tls_is_refused() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250 AUTH PLAIN\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.credentials = Some(Credentials::Password { user: "u".into(), pass: "p".into() });
        let e = Client::connect(&cfg).await.unwrap_err();
        assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
    });
    h.join().unwrap();
}

#[test]
fn auth_login_and_xoauth2_fallbacks() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250 AUTH LOGIN\r\n");
        s.expect("AUTH LOGIN");
        s.send("334 VXNlcm5hbWU6\r\n");
        assert_eq!(s.line(), "dQ==");
        s.send("334 UGFzc3dvcmQ6\r\n");
        assert_eq!(s.line(), "cA==");
        s.send("235 ok\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.allow_plaintext_auth = true;
        cfg.credentials = Some(Credentials::Password { user: "u".into(), pass: "p".into() });
        Client::connect(&cfg).await.unwrap();
    });
    h.join().unwrap();

    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250 AUTH XOAUTH2\r\n");
        s.expect("AUTH XOAUTH2 ");
        s.send("334 eyJzdGF0dXMiOiI0MDEifQ==\r\n");
        assert_eq!(s.line(), "");
        s.send("535 5.7.8 bad token\r\n");
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.allow_plaintext_auth = true;
        cfg.credentials = Some(Credentials::OAuth2 { user: "u".into(), token: "t".into() });
        let e = Client::connect(&cfg).await.unwrap_err();
        assert!(matches!(e, Error::Rejected { code: 535, .. }), "{e:?}");
    });
    h.join().unwrap();
}

#[test]
fn implicit_tls_and_helo_fallback() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let sess = Session::new(s);
        let mut s = sess.starttls();
        s.send("220 old server\r\n");
        s.expect("EHLO");
        s.send("502 what\r\n");
        s.expect("HELO localhost");
        s.send("250 hi\r\n");
        s.expect("MAIL FROM:<a@example.com>\r\n".trim_end());
        s.send("250 ok\r\n");
        s.expect("RCPT");
        s.send("250 ok\r\n");
        s.expect("DATA");
        s.send("354 go\r\n");
        s.data();
        s.send("250 ok\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::Implicit)).await.unwrap();
        assert!(c.is_tls());
        assert!(!c.extensions().pipelining);
        c.send(&Envelope { from: "a@example.com", to: &["b@example.com"] }, MSG).await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn bad_input_is_refused_before_sending() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250 SIZE 10\r\n");
        s.expect("NOOP");
        s.send("250 ok\r\n");
    });
    run(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        let e = c.send(&Envelope { from: "a@example.com", to: &["b@x\r\nRCPT TO:<c@x>"] }, MSG).await.unwrap_err();
        assert!(matches!(e, Error::Address(_)), "{e:?}");
        let e = c.send(&Envelope { from: "a@example.com", to: &["ü@example.com"] }, MSG).await.unwrap_err();
        assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
        let e = c.send(&Envelope { from: "a@example.com", to: &["b@example.com"] }, MSG).await.unwrap_err();
        assert!(matches!(e, Error::Unsupported(_)), "over SIZE: {e:?}");
        assert!(!c.is_broken());
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}

#[test]
fn garbage_reply_is_an_error_not_a_hang() {
    let (port, h) = server(|mut s| {
        s.send("hello there\r\n");
    });
    run(async {
        let e = Client::connect(&config(port, Security::None)).await.unwrap_err();
        assert!(matches!(e, Error::Reply(_)), "{e:?}");
    });
    h.join().unwrap();

    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        // Never answer EHLO.
        s.expect("EHLO");
        thread::sleep(Duration::from_millis(600));
    });
    run(async {
        let mut cfg = config(port, Security::None);
        cfg.timeouts.command = Duration::from_millis(200);
        let e = Client::connect(&cfg).await.unwrap_err();
        assert!(matches!(e, Error::Timeout(_)), "{e:?}");
    });
    h.join().unwrap();
}

/// A send dropped before its replies arrive must not leave its connection
/// for the next message, which would take those replies for its own.
#[test]
fn a_cancelled_send_does_not_poison_the_pool() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let open = || {
            let (s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut s = Session::new(s);
            s.send("220 test\r\n");
            s.expect("EHLO");
            s.send("250-test\r\n250 PIPELINING\r\n");
            s.expect("MAIL");
            s
        };
        // Never answered; kept open until the second is done.
        let _first = open();
        let mut s = open();
        s.expect("RCPT");
        s.expect("DATA");
        s.send("250 ok\r\n250 ok\r\n354 go\r\n");
        s.data();
        s.send("250 ok\r\n");
    });
    run(async {
        let pool = Pool::new(config(port, Security::None), PoolConfig { max_open: 1, ..PoolConfig::default() });
        let env = Envelope { from: "a@example.com", to: &["b@example.com"] };
        let mut c = pool.get().await.unwrap();
        assert!(kinetio::time::timeout(Duration::from_millis(50), c.send(&env, MSG)).await.is_err());
        assert!(c.is_broken());
        assert!(c.noop().await.is_err());
        drop(c);
        pool.get().await.unwrap().send(&env, MSG).await.unwrap();
        assert_eq!((pool.stats().opened, pool.stats().reused), (2, 0));
    });
    h.join().unwrap();
}

#[test]
fn pool_reuses_a_connection() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250-test\r\n250 PIPELINING\r\n");
        for _ in 0..2 {
            s.expect("MAIL");
            s.expect("RCPT");
            s.expect("DATA");
            s.send("250 ok\r\n250 ok\r\n354 go\r\n");
            s.data();
            s.send("250 ok\r\n");
        }
    });
    run(async {
        let pool = Pool::new(config(port, Security::None), PoolConfig { max_open: 1, ..PoolConfig::default() });
        for _ in 0..2 {
            let mut c = pool.get().await.unwrap();
            c.send(&Envelope { from: "a@example.com", to: &["b@example.com"] }, MSG).await.unwrap();
        }
        let s = pool.stats();
        assert_eq!((s.opened, s.reused, s.idle, s.in_use), (1, 1, 1, 0));
    });
    h.join().unwrap();
}

#[test]
fn ring_stream_path() {
    let (port, h) = server(|mut s| {
        s.send("220 test\r\n");
        s.expect("EHLO");
        s.send("250 test\r\n");
        s.expect("NOOP");
        s.send("250 ok\r\n");
    });
    let rt = kinetio::Builder::new().buffer_ring(64, 4096).build().unwrap();
    rt.block_on(async {
        let mut c = Client::connect(&config(port, Security::None)).await.unwrap();
        c.noop().await.unwrap();
    });
    h.join().unwrap();
}
