//! The SMTP server against mailo's own client and against raw sockets.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use kinetio::net::TcpListener;
use kinetio::sync::CancellationToken;
use kinetio_http_tls::rustls;
use kinetio_http_tls::{ClientConfig, ServerConfig};
use mailo_smtp::server::proto::MailArgs;
use mailo_smtp::server::{self, Handler, Info, Login, Peer, Response, Session, Stats};
use mailo_smtp::{Client, Config, Credentials, Envelope, Error, Security};

const CERT: &str = include_str!("fixtures/cert.pem");
const KEY: &str = include_str!("fixtures/key.pem");

/// What a session saw, sent back to the test thread.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
    Auth(String, String),
    Message { from: String, to: Vec<String>, body: Vec<u8>, tls: bool },
}

struct Recorder {
    tx: mpsc::Sender<Got>,
}

struct Rec {
    tx: mpsc::Sender<Got>,
    from: String,
    to: Vec<String>,
}

impl Handler for Recorder {
    type Session = Rec;
    fn open(&self, _peer: &Peer) -> Result<Rec, Response> {
        Ok(Rec { tx: self.tx.clone(), from: String::new(), to: Vec::new() })
    }
}

impl Session for Rec {
    async fn auth(&mut self, _info: &Info<'_>, l: &Login<'_>) -> Result<(), Response> {
        self.tx.send(Got::Auth(l.user.into(), l.pass.into())).unwrap();
        if l.user == "u" && l.pass == "p" { Ok(()) } else { Err(Response::BAD_CREDENTIALS) }
    }
    async fn mail(&mut self, _info: &Info<'_>, from: &str, _a: &MailArgs) -> Result<(), Response> {
        self.from.clear();
        self.from.push_str(from);
        Ok(())
    }
    async fn rcpt(&mut self, _info: &Info<'_>, to: &str) -> Result<(), Response> {
        if to.starts_with("nobody@") {
            return Err(Response::NO_MAILBOX);
        }
        self.to.push(to.into());
        Ok(())
    }
    async fn data(&mut self, info: &Info<'_>, m: &[u8]) -> Result<Option<Response>, Response> {
        if m.starts_with(b"Subject: defer") {
            return Err(Response::TEMPORARY);
        }
        let to = std::mem::take(&mut self.to);
        self.tx.send(Got::Message { from: self.from.clone(), to, body: m.to_vec(), tls: info.tls }).unwrap();
        Ok(None)
    }
    fn reset(&mut self) {
        self.to.clear();
    }
}

struct Running {
    port: u16,
    rx: mpsc::Receiver<Got>,
    stop: Arc<AtomicBool>,
    join: thread::JoinHandle<Stats>,
}

impl Running {
    fn shutdown(self) -> Stats {
        self.stop.store(true, Ordering::SeqCst);
        self.join.join().unwrap()
    }
}

fn base(tls: bool) -> server::Config {
    let mut c = server::Config::new("mx.test");
    if tls {
        c.tls = Some(ServerConfig::from_pem(CERT, KEY).unwrap().alpn(&[]).unwrap());
    }
    c.timeouts.command = Duration::from_secs(10);
    c.timeouts.shutdown = Duration::from_secs(5);
    c
}

fn start(cfg: server::Config) -> Running {
    let (tx, rx) = mpsc::channel();
    let (ptx, prx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let join = thread::spawn(move || {
        kinetio::block_on(async move {
            let srv = server::Server::new(cfg, Recorder { tx }).unwrap();
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            ptx.send(l.local_addr().unwrap().port()).unwrap();
            let token = CancellationToken::new();
            let t = token.clone();
            kinetio::spawn(async move {
                while !flag.load(Ordering::SeqCst) {
                    kinetio::time::sleep(Duration::from_millis(5)).await;
                }
                t.cancel();
            });
            Rc::clone(&srv).serve(l, token).await.unwrap();
            srv.stats()
        })
    });
    let port = prx.recv().unwrap();
    Running { port, rx, stop, join }
}

fn client_config(port: u16, security: Security) -> Config {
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

/// A raw line-based client for protocol-level checks.
struct Raw {
    r: BufReader<TcpStream>,
}

impl Raw {
    fn connect(port: u16) -> Raw {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        Raw { r: BufReader::new(s) }
    }
    fn send(&mut self, s: &str) {
        self.r.get_mut().write_all(s.as_bytes()).unwrap();
    }
    /// Read one complete reply (all its lines), joined with `\n`.
    fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l).unwrap() == 0 {
                return all + "<eof>";
            }
            all.push_str(l.trim_end());
            if l.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
            all.push('\n');
        }
    }
    fn expect(&mut self, prefix: &str) -> String {
        let r = self.reply();
        assert!(r.starts_with(prefix), "expected {prefix:?}, got {r:?}");
        r
    }
    fn closed(&mut self) -> bool {
        let mut b = [0u8; 64];
        matches!(self.r.read(&mut b), Ok(0) | Err(_))
    }
}

const MSG: &[u8] = b"Subject: hi\r\n\r\n.leading dot\r\n..two\r\nend\r\n";

#[test]
fn starttls_auth_and_pipelined_send_from_mailo_client() {
    let s = start(base(true));
    let mut cfg = client_config(s.port, Security::StartTls);
    cfg.credentials = Some(Credentials::Password { user: "u".into(), pass: "p".into() });
    run(async {
        let mut c = Client::connect(&cfg).await.unwrap();
        assert!(c.is_tls());
        let e = c.extensions();
        assert!(e.pipelining && e.eight_bit_mime && e.smtputf8 && !e.starttls);
        assert_eq!(e.size, Some(25 * 1024 * 1024));
        let to = ["b@example.com", "nobody@example.com", "c@example.com"];
        for _ in 0..3 {
            let sent = c.send(&Envelope { from: "a@example.com", to: &to }, MSG).await.unwrap();
            assert_eq!(sent.accepted, 2);
            assert_eq!(sent.rejected.len(), 1);
            assert_eq!(sent.rejected[0].code, 550);
        }
        c.quit().await;
    });
    assert_eq!(s.rx.recv().unwrap(), Got::Auth("u".into(), "p".into()));
    for _ in 0..3 {
        let Got::Message { from, to, body, tls } = s.rx.recv().unwrap() else { panic!() };
        assert_eq!(from, "a@example.com");
        assert_eq!(to, ["b@example.com", "c@example.com"]);
        assert_eq!(body, MSG, "dot-stuffing must round-trip");
        assert!(tls);
    }
    let st = s.shutdown();
    assert_eq!((st.accepted, st.messages, st.active), (1, 3, 0));
}

#[test]
fn data_path_when_chunking_is_off() {
    let s = start(base(true));
    let mut cfg = client_config(s.port, Security::StartTls);
    cfg.credentials = Some(Credentials::Password { user: "u".into(), pass: "p".into() });
    cfg.chunking = false;
    run(async {
        let mut c = Client::connect(&cfg).await.unwrap();
        assert!(c.extensions().chunking);
        c.send(&Envelope { from: "a@example.com", to: &["b@example.com"] }, MSG).await.unwrap();
        // All recipients refused: an error, and the session stays usable.
        let e = c.send(&Envelope { from: "a@example.com", to: &["nobody@example.com"] }, MSG).await.unwrap_err();
        assert!(matches!(e, Error::NoRecipients(_)), "{e}");
        c.send(&Envelope { from: "a@example.com", to: &["c@example.com"] }, MSG).await.unwrap();
        c.quit().await;
    });
    let _ = s.rx.recv().unwrap();
    for want in ["b@example.com", "c@example.com"] {
        let Got::Message { to, body, .. } = s.rx.recv().unwrap() else { panic!() };
        assert_eq!(to, [want]);
        assert_eq!(body, MSG);
    }
    s.shutdown();
}

#[test]
fn bdat_refusals_keep_the_session_in_step() {
    let s = start(base(true));
    let mut cfg = client_config(s.port, Security::StartTls);
    cfg.credentials = Some(Credentials::Password { user: "u".into(), pass: "p".into() });
    run(async {
        let mut c = Client::connect(&cfg).await.unwrap();
        let e = c.send(&Envelope { from: "a@example.com", to: &["nobody@example.com"] }, MSG).await.unwrap_err();
        assert!(matches!(e, Error::NoRecipients(_)), "{e}");
        let e = c
            .send(&Envelope { from: "a@example.com", to: &["b@example.com"] }, b"Subject: defer\r\n\r\nx")
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { code: 451, .. }), "{e}");
        assert!(e.is_transient());
        c.send(&Envelope { from: "a@example.com", to: &["c@example.com"] }, MSG).await.unwrap();
        c.quit().await;
    });
    let _ = s.rx.recv().unwrap();
    let Got::Message { to, body, .. } = s.rx.recv().unwrap() else { panic!() };
    assert_eq!(to, ["c@example.com"]);
    assert_eq!(body, MSG);
    s.shutdown();
}

#[test]
fn bdat_chunks_raw() {
    let mut cfg = base(false);
    cfg.require_auth = false;
    cfg.max_message_bytes = 10;
    let s = start(cfg);
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("EHLO c\r\n");
    assert!(r.expect("250-").contains("CHUNKING"));
    // Without MAIL the chunk is still read, so the next command parses.
    r.send("BDAT 5\r\nhelloNOOP\r\n");
    r.expect("503");
    r.expect("250");
    r.send("MAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nBDAT 3\r\n.a\nBDAT 2 LAST\r\nbc");
    r.expect("250");
    r.expect("250");
    r.expect("250 2.0.0 Chunk");
    r.expect("250 2.0.0 Message accepted");
    let Got::Message { body, .. } = s.rx.recv().unwrap() else { panic!() };
    assert_eq!(body, b".a\nbc", "no unstuffing, bytes as sent");
    // Over the limit across chunks: read, then refused with 552.
    r.send("MAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nBDAT 8\r\n12345678BDAT 8 LAST\r\n12345678");
    r.expect("250");
    r.expect("250");
    r.expect("250");
    r.expect("552 5.3.4");
    // DATA after BDAT in one transaction is refused.
    r.send("MAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nBDAT 1\r\nxDATA\r\nRSET\r\n");
    r.expect("250");
    r.expect("250");
    r.expect("250");
    r.expect("503");
    r.expect("250");
    s.shutdown();
}

#[test]
fn implicit_tls() {
    let mut cfg = base(true);
    cfg.implicit_tls = true;
    let s = start(cfg);
    let mut cc = client_config(s.port, Security::Implicit);
    cc.credentials = Some(Credentials::Password { user: "u".into(), pass: "p".into() });
    run(async {
        let mut c = Client::connect(&cc).await.unwrap();
        c.send(&Envelope { from: "", to: &["b@example.com"] }, b"x").await.unwrap();
        c.quit().await;
    });
    let _ = s.rx.recv().unwrap();
    let Got::Message { from, body, .. } = s.rx.recv().unwrap() else { panic!() };
    assert_eq!(from, "", "null sender");
    assert_eq!(body, b"x\r\n");
    s.shutdown();
}

#[test]
fn auth_needs_tls_and_good_credentials() {
    let s = start(base(true));
    let mut r = Raw::connect(s.port);
    r.expect("220 mx.test");
    r.send("EHLO c\r\n");
    let ehlo = r.expect("250-mx.test");
    assert!(ehlo.contains("STARTTLS") && !ehlo.contains("AUTH"), "{ehlo}");
    r.send("AUTH PLAIN AHUAcA==\r\n");
    r.expect("538 5.7.11");
    r.send("MAIL FROM:<a@b.c>\r\n");
    r.expect("530 5.7.0");
    r.send("QUIT\r\n");
    r.expect("221");
    // Wrong password over TLS through the client: refused, reported.
    let mut cfg = client_config(s.port, Security::StartTls);
    cfg.credentials = Some(Credentials::Password { user: "u".into(), pass: "wrong".into() });
    let err = run(Client::connect(&cfg)).unwrap_err();
    assert!(matches!(err, Error::Rejected { code: 535, .. }), "{err}");
    s.shutdown();
}

#[test]
fn insecure_auth_login_and_plain_challenges() {
    let mut cfg = base(false);
    cfg.allow_insecure_auth = true;
    let s = start(cfg);
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("EHLO c\r\n");
    assert!(r.expect("250-").contains("AUTH PLAIN LOGIN"));
    // LOGIN with a cancel, then a wrong one, then the right one.
    r.send("AUTH LOGIN\r\n");
    r.expect("334 VXNlcm5hbWU6");
    r.send("*\r\n");
    r.expect("501 5.0.0");
    r.send("AUTH LOGIN dQ==\r\n"); // "u" as initial response
    r.expect("334 UGFzc3dvcmQ6");
    r.send("eA==\r\n"); // "x"
    r.expect("535 5.7.8");
    r.send("AUTH PLAIN\r\n");
    r.expect("334");
    r.send("not base64!\r\n");
    r.expect("501 5.5.2");
    r.send("AUTH PLAIN\r\n");
    r.expect("334");
    r.send("AHUAcA==\r\n");
    r.expect("235 2.7.0");
    r.send("AUTH PLAIN AHUAcA==\r\n");
    r.expect("503");
    r.send("QUIT\r\n");
    r.expect("221");
    s.shutdown();
}

#[test]
fn too_many_failed_logins_disconnects() {
    let mut cfg = base(false);
    cfg.allow_insecure_auth = true;
    let s = start(cfg);
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("EHLO c\r\n");
    r.expect("250");
    // Pipelined: the replies come back together.
    r.send("AUTH PLAIN AHUAeA==\r\nAUTH PLAIN AHUAeA==\r\nAUTH PLAIN AHUAeA==\r\n");
    r.expect("535");
    r.expect("535");
    r.expect("535");
    r.expect("421 4.7.0");
    assert!(r.closed());
    s.shutdown();
}

#[test]
fn envelope_order_limits_and_errors() {
    let mut cfg = base(false);
    cfg.require_auth = false;
    cfg.max_recipients = 2;
    cfg.max_message_bytes = 64;
    cfg.max_errors = 3;
    let s = start(cfg);
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("MAIL FROM:<a@b.c>\r\n");
    r.expect("503 5.5.1"); // no EHLO yet
    r.send("HELO c\r\n");
    r.expect("250 mx.test");
    r.send("RCPT TO:<x@y.z>\r\n");
    r.expect("503"); // no MAIL yet
    r.send("DATA\r\n");
    r.expect("503");
    r.send("MAIL FROM:<a@b.c> SIZE=100000\r\n");
    r.expect("552 5.3.4");
    r.send("MAIL FROM:<a@b.c>\r\n");
    r.expect("250");
    r.send("MAIL FROM:<a@b.c>\r\n");
    r.expect("503");
    r.send("DATA\r\n");
    r.expect("554"); // no recipients
    r.send("RCPT TO:<1@y.z>\r\nRCPT TO:<2@y.z>\r\nRCPT TO:<3@y.z>\r\n");
    r.expect("250");
    r.expect("250");
    r.expect("452 4.5.3");
    // Over the size limit: read to the end, refused, session still fine.
    r.send("DATA\r\n");
    r.expect("354");
    r.send(&("x".repeat(100) + "\r\n.\r\n"));
    r.expect("552 5.3.4");
    r.send("NOOP\r\n");
    r.expect("250");
    // A message the session defers.
    r.send("MAIL FROM:<a@b.c>\r\nRCPT TO:<1@y.z>\r\nDATA\r\n");
    r.expect("250");
    r.expect("250");
    r.expect("354");
    r.send("Subject: defer\r\n\r\n.\r\n");
    r.expect("451 4.3.0");
    r.send("VRFY x\r\n");
    r.expect("252");
    // Garbage: three errors and out.
    r.send("BOGUS\r\nMAIL FROM:<bad>\r\n");
    r.expect("500 5.5.1");
    r.expect("553 5.1.3");
    r.send("X\r\n");
    r.expect("500");
    r.expect("421 4.7.0");
    assert!(r.closed());
    s.shutdown();
}

#[test]
fn starttls_with_pipelined_plaintext_is_refused() {
    let s = start(base(true));
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("EHLO c\r\n");
    r.expect("250");
    r.send("STARTTLS\r\nMAIL FROM:<evil@x.y>\r\n");
    r.expect("554 5.5.1");
    assert!(r.closed());
    s.shutdown();
}

#[test]
fn starttls_resets_the_session() {
    let s = start(base(true));
    let tcp = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut r = Raw { r: BufReader::new(tcp) };
    r.expect("220");
    r.send("EHLO c\r\n");
    r.expect("250");
    r.send("STARTTLS\r\n");
    r.expect("220");
    let cfg = ClientConfig::with_roots_pem(CERT).unwrap();
    let conn = rustls::ClientConnection::new(Arc::clone(cfg.rustls()), "localhost".try_into().unwrap()).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, r.r.into_inner());
    // EHLO is required again after TLS.
    tls.write_all(b"MAIL FROM:<a@b.c>\r\n").unwrap();
    let mut t = BufReader::new(tls);
    let mut l = String::new();
    t.read_line(&mut l).unwrap();
    assert!(l.starts_with("503"), "{l}");
    t.get_mut().write_all(b"EHLO c\r\n").unwrap();
    let mut ehlo = String::new();
    loop {
        let mut l = String::new();
        t.read_line(&mut l).unwrap();
        ehlo.push_str(&l);
        if l.as_bytes()[3] == b' ' {
            break;
        }
    }
    assert!(ehlo.contains("AUTH PLAIN LOGIN") && !ehlo.contains("STARTTLS"), "{ehlo}");
    s.shutdown();
}

#[test]
fn idle_client_is_dropped() {
    let mut cfg = base(false);
    cfg.timeouts.command = Duration::from_millis(200);
    let s = start(cfg);
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.expect("421 4.4.2");
    assert!(r.closed());
    s.shutdown();
}

#[test]
fn stalled_data_times_out() {
    let mut cfg = base(false);
    cfg.require_auth = false;
    cfg.timeouts.data = Duration::from_millis(200);
    let s = start(cfg);
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("EHLO c\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n");
    r.expect("250-");
    r.expect("250");
    r.expect("250");
    r.expect("354");
    r.send("half a message");
    r.expect("421 4.4.2");
    assert!(r.closed());
    s.shutdown();
}

#[test]
fn long_line_is_refused() {
    let s = start(base(false));
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send(&("NOOP ".to_owned() + &"x".repeat(20_000) + "\r\n"));
    r.expect("500 5.5.2");
    r.expect("421");
    s.shutdown();
}

#[test]
fn connection_cap_refuses_with_421() {
    let mut cfg = base(false);
    cfg.max_connections = 1;
    let s = start(cfg);
    let mut a = Raw::connect(s.port);
    a.expect("220");
    let mut b = Raw::connect(s.port);
    b.expect("421 4.3.2");
    a.send("QUIT\r\n");
    a.expect("221");
    drop(a);
    // The slot frees once the first session ends.
    thread::sleep(Duration::from_millis(100));
    let mut c = Raw::connect(s.port);
    c.expect("220");
    let st = s.shutdown();
    assert_eq!(st.refused, 1);
}

#[test]
fn shutdown_tells_idle_clients_and_returns() {
    let s = start(base(false));
    let mut r = Raw::connect(s.port);
    r.expect("220");
    r.send("NOOP\r\n");
    r.expect("250");
    let stop = Arc::clone(&s.stop);
    let h = thread::spawn(move || s.shutdown());
    r.expect("421 4.3.2");
    assert!(r.closed());
    stop.store(true, Ordering::SeqCst);
    assert_eq!(h.join().unwrap().active, 0);
}
