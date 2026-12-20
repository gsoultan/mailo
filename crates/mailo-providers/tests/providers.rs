//! The senders against a scripted HTTP server on loopback.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use kinetio_http_tls::rustls;
use kinetio_http_tls::{ClientConfig, ServerConfig};
use mailo_providers::http::Options;
use mailo_providers::{Attachment, Email, Error, RetryConfig, mailgun, postmark, sendgrid};

const CERT: &str = include_str!("fixtures/cert.pem");
const KEY: &str = include_str!("fixtures/key.pem");

/// One request as the server saw it.
#[derive(Debug, Clone)]
struct Seen {
    conn: usize,
    line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
    }
}

/// What the server does with a request: a raw response, or close.
enum Act {
    Reply(String),
    Close,
    Silent,
}

fn reply(status: &str, body: &str) -> Act {
    Act::Reply(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len()))
}

type Handler = Box<dyn FnMut(&Seen) -> Act + Send>;

fn serve_conn(s: Box<dyn RW>, conn: usize, h: &Arc<Mutex<Handler>>, tx: &mpsc::Sender<Seen>) {
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut headers = Vec::new();
        loop {
            let mut l = String::new();
            r.read_line(&mut l).unwrap();
            let l = l.trim_end().to_owned();
            if l.is_empty() {
                break;
            }
            let (k, v) = l.split_once(':').unwrap();
            headers.push((k.to_owned(), v.trim().to_owned()));
        }
        let len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.parse().unwrap());
        let mut body = vec![0; len];
        r.read_exact(&mut body).unwrap();
        let seen = Seen { conn, line: line.trim_end().to_owned(), headers, body };
        let act = (h.lock().unwrap())(&seen);
        tx.send(seen).unwrap();
        match act {
            Act::Reply(s) => {
                r.get_mut().write_all(s.as_bytes()).unwrap();
                r.get_mut().flush().unwrap();
                if s.starts_with("HTTP/1.0") {
                    return;
                }
            }
            Act::Close => return,
            Act::Silent => {
                thread::sleep(Duration::from_millis(600));
                return;
            }
        }
    }
}

trait RW: Read + Write + Send {}
impl<T: Read + Write + Send> RW for T {}

/// A server that accepts any number of connections. Returns its base URL
/// and the stream of requests.
fn server(tls: bool, h: impl FnMut(&Seen) -> Act + Send + 'static) -> (String, mpsc::Receiver<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let h: Arc<Mutex<Handler>> = Arc::new(Mutex::new(Box::new(h)));
    thread::spawn(move || {
        for (n, s) in l.incoming().enumerate() {
            let s: TcpStream = s.unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (h, tx) = (Arc::clone(&h), tx.clone());
            thread::spawn(move || {
                let io: Box<dyn RW> = if tls {
                    let cfg = ServerConfig::from_pem(CERT, KEY).unwrap();
                    let conn = rustls::ServerConnection::new(Arc::clone(cfg.rustls())).unwrap();
                    Box::new(rustls::StreamOwned::new(conn, s))
                } else {
                    Box::new(s)
                };
                serve_conn(io, n, &h, &tx);
            });
        }
    });
    // TLS needs the name on the test certificate. Plain HTTP uses the
    // address itself: on Windows `localhost` tries ::1 first, and a
    // refused IPv6 connect there takes seconds.
    let base = if tls { format!("https://localhost:{port}") } else { format!("http://127.0.0.1:{port}") };
    (base, rx)
}

fn opts() -> Options {
    Options {
        timeout: Duration::from_millis(400),
        tls: Some(ClientConfig::with_roots_pem(CERT).unwrap()),
        ..Options::default()
    }
}

fn fast_retry() -> RetryConfig {
    RetryConfig { initial_interval: Duration::from_millis(5), ..RetryConfig::default() }
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    kinetio::block_on(f)
}

const PNG: &[u8] = b"\x89PNG\r\n";

fn email<'a>(to: &'a [&'a str], headers: &'a [(&'a str, &'a str)], att: &'a [Attachment<'a>]) -> Email<'a> {
    Email {
        from: "\"Shop, Inc.\" <shop@example.com>",
        to,
        reply_to: "help@example.com",
        subject: "Your \"order\"",
        text: b"Hi\nthere",
        html: b"<p>Hi</p>",
        headers,
        attachments: att,
        ..Email::default()
    }
}

#[test]
fn sendgrid_body_auth_and_keep_alive() {
    let (url, rx) = server(false, |_| reply("202 Accepted", ""));
    run(async {
        let mut s = sendgrid::Sender::with_options("SG.key", &url, opts()).unwrap();
        let att = [Attachment { filename: "a.png", content_type: "image/png", data: PNG, content_id: "logo" }];
        let hdr = [("List-Unsubscribe", "<mailto:u@example.com>"), ("Subject", "ignored"), ("X-Tag", "café")];
        let to = ["Ann <ann@example.com>", "not an address", "bob@example.com"];
        let e = email(&to, &hdr, &att);
        s.send(&e, &["audit@example.com"]).await.unwrap();
        s.send(&e, &[]).await.unwrap();
    });
    let a = rx.recv().unwrap();
    let b = rx.recv().unwrap();
    assert_eq!(a.line, "POST /v3/mail/send HTTP/1.1");
    assert_eq!(a.header("authorization"), Some("Bearer SG.key"));
    assert_eq!(a.header("content-type"), Some("application/json"));
    assert_eq!(a.header("host").unwrap(), url.trim_start_matches("http://"));
    assert_eq!(a.conn, b.conn, "the second send reuses the connection");
    let body = String::from_utf8(a.body).unwrap();
    assert_eq!(
        body,
        concat!(
            r#"{"personalizations":[{"to":[{"email":"ann@example.com","name":"Ann"},{"email":"bob@example.com"}],"#,
            r#""bcc":[{"email":"audit@example.com"}]}],"from":{"email":"shop@example.com","name":"Shop, Inc."},"#,
            r#""reply_to":{"email":"help@example.com"},"subject":"Your \"order\"","#,
            r#""content":[{"type":"text/plain","value":"Hi\nthere"},{"type":"text/html","value":"<p>Hi</p>"}],"#,
            r#""attachments":[{"content":"iVBORw0K","type":"image/png","filename":"a.png","disposition":"inline","content_id":"logo"}],"#,
            r#""headers":{"List-Unsubscribe":"<mailto:u@example.com>","X-Tag":"=?utf-8?q?caf=C3=A9?="}}"#
        )
    );
}

#[test]
fn postmark_body_and_stream() {
    let (url, rx) = server(false, |_| reply("200 OK", "{\"ErrorCode\":0}"));
    run(async {
        let mut s = postmark::Sender::with_options("tok", &url, opts()).unwrap();
        s.set_message_stream("outbound");
        let att = [Attachment { filename: "r.pdf", content_type: "", data: b"%PDF", content_id: "" }];
        let to = ["Ann <ann@example.com>", "bob@example.com"];
        let e = email(&to, &[("X-A", "1")], &att);
        s.send(&e, &[]).await.unwrap();
    });
    let a = rx.recv().unwrap();
    assert_eq!(a.line, "POST /email HTTP/1.1");
    assert_eq!(a.header("x-postmark-server-token"), Some("tok"));
    assert_eq!(a.header("accept"), Some("application/json"));
    assert_eq!(
        String::from_utf8(a.body).unwrap(),
        concat!(
            r#"{"From":"\"Shop, Inc.\" <shop@example.com>","To":"Ann <ann@example.com>, bob@example.com","#,
            r#""Subject":"Your \"order\"","TextBody":"Hi\nthere","HtmlBody":"<p>Hi</p>","ReplyTo":"help@example.com","#,
            r#""MessageStream":"outbound","Headers":[{"Name":"X-A","Value":"1"}],"#,
            r#""Attachments":[{"Name":"r.pdf","Content":"JVBERg==","ContentType":"application/octet-stream"}]}"#
        )
    );
}

#[test]
fn mailgun_multipart_form() {
    let (url, rx) = server(false, |_| reply("200 OK", "{\"id\":\"<x>\"}"));
    let boundary = run(async {
        let mut s = mailgun::Sender::with_options("mg.example.com", "key-1", &format!("{url}/v3"), opts()).unwrap();
        let att = [Attachment { filename: "a\"b.txt", content_type: "text/plain", data: b"hello", content_id: "" }];
        let e = Email { cc: &["cc@example.com"], ..email(&["ann@example.com"], &[("X-A", "1")], &att) };
        s.send(&e, &["hidden@example.com"]).await.unwrap();
        s.boundary().to_owned()
    });
    let a = rx.recv().unwrap();
    assert_eq!(a.line, "POST /v3/mg.example.com/messages HTTP/1.1");
    assert_eq!(a.header("authorization"), Some("Basic YXBpOmtleS0x"));
    assert_eq!(a.header("content-type").unwrap(), format!("multipart/form-data; boundary={boundary}"));
    let b = format!("--{boundary}\r\nContent-Disposition: form-data; name=");
    let want = format!(
        "{b}\"from\"\r\n\r\n\"Shop, Inc.\" <shop@example.com>\r\n\
         {b}\"to\"\r\n\r\nann@example.com\r\n\
         {b}\"cc\"\r\n\r\ncc@example.com\r\n\
         {b}\"bcc\"\r\n\r\nhidden@example.com\r\n\
         {b}\"subject\"\r\n\r\nYour \"order\"\r\n\
         {b}\"h:Reply-To\"\r\n\r\nhelp@example.com\r\n\
         {b}\"h:X-A\"\r\n\r\n1\r\n\
         {b}\"text\"\r\n\r\nHi\nthere\r\n\
         {b}\"html\"\r\n\r\n<p>Hi</p>\r\n\
         {b}\"attachment\"; filename=\"a%22b.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
         --{boundary}--\r\n"
    );
    assert_eq!(String::from_utf8(a.body).unwrap(), want);
}

#[test]
fn retries_5xx_and_429_but_not_4xx() {
    let mut n = 0;
    let (url, rx) = server(false, move |_| {
        n += 1;
        match n {
            1 => reply("503 Service Unavailable", "busy"),
            2 => Act::Reply("HTTP/1.1 429 Too Many\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n".into()),
            3 => reply("202 Accepted", ""),
            _ => reply("400 Bad Request", "{\"errors\":[{\"message\":\"bad to\"}]}"),
        }
    });
    run(async {
        let mut s = sendgrid::Sender::with_options("k", &url, opts()).unwrap();
        s.set_retry(fast_retry());
        let e = email(&["a@example.com"], &[], &[]);
        s.send(&e, &[]).await.unwrap();
        match s.send(&e, &[]).await.unwrap_err() {
            Error::Http { provider: "sendgrid", status: 400, body, .. } => assert!(body.contains("bad to")),
            e => panic!("{e:?}"),
        }
    });
    assert_eq!(rx.try_iter().count(), 4);
}

#[test]
fn long_retry_after_fails_at_once() {
    let (url, rx) =
        server(false, |_| Act::Reply("HTTP/1.1 429 Slow\r\nRetry-After: 3600\r\nContent-Length: 0\r\n\r\n".into()));
    run(async {
        let mut s = postmark::Sender::with_options("k", &url, opts()).unwrap();
        let e = s.send(&email(&["a@example.com"], &[], &[]), &[]).await.unwrap_err();
        assert!(e.is_retryable());
        assert_eq!(e.retry_after(), Some(Duration::from_secs(3600)));
    });
    assert_eq!(rx.try_iter().count(), 1);
}

#[test]
fn stale_keep_alive_connection_is_replaced() {
    let mut n = 0;
    let (url, rx) = server(false, move |_| {
        n += 1;
        // The first response keeps the connection; the server then drops
        // it, as an idle timeout would.
        if n == 2 { Act::Close } else { reply("202 Accepted", "") }
    });
    run(async {
        let mut s = sendgrid::Sender::with_options("k", &url, opts()).unwrap();
        s.set_retry(RetryConfig { max_retries: 0, ..fast_retry() });
        let e = email(&["a@example.com"], &[], &[]);
        s.send(&e, &[]).await.unwrap();
        s.send(&e, &[]).await.unwrap();
    });
    let conns: Vec<usize> = rx.try_iter().map(|s| s.conn).collect();
    assert_eq!(conns.len(), 3);
    assert_eq!(conns[0], conns[1]);
    assert_ne!(conns[1], conns[2]);
}

#[test]
fn chunked_and_close_delimited_responses() {
    let mut n = 0;
    let (url, _rx) = server(false, move |_| {
        n += 1;
        if n == 1 {
            Act::Reply(
                "HTTP/1.1 500 Oops\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nfail\r\n3\r\ned!\r\n0\r\nT: 1\r\n\r\n"
                    .into(),
            )
        } else {
            Act::Reply("HTTP/1.0 404 Not Found\r\n\r\nno such domain".into())
        }
    });
    run(async {
        let mut s = mailgun::Sender::with_options("d.com", "k", &url, opts()).unwrap();
        s.set_retry(RetryConfig { max_retries: 0, ..fast_retry() });
        let e = email(&["a@example.com"], &[], &[]);
        match s.send(&e, &[]).await.unwrap_err() {
            Error::Http { status: 500, body, .. } => assert_eq!(body, "failed!"),
            e => panic!("{e:?}"),
        }
        match s.ping().await.unwrap_err() {
            Error::Http { provider: "mailgun ping", status: 404, body, .. } => assert_eq!(body, "no such domain"),
            e => panic!("{e:?}"),
        }
    });
}

#[test]
fn silent_server_times_out() {
    let (url, _rx) = server(false, |_| Act::Silent);
    run(async {
        let mut s = sendgrid::Sender::with_options("k", &url, opts()).unwrap();
        s.set_retry(RetryConfig { max_retries: 1, ..fast_retry() });
        let t = std::time::Instant::now();
        let e = s.send(&email(&["a@example.com"], &[], &[]), &[]).await.unwrap_err();
        assert!(matches!(e, Error::Timeout), "{e:?}");
        assert!(t.elapsed() < Duration::from_secs(3));
    });
}

#[test]
fn tls_and_ping() {
    let (url, rx) = server(true, |_| reply("200 OK", "{}"));
    run(async {
        let o = Options { timeout: Duration::from_secs(10), ..opts() };
        let mut s = postmark::Sender::with_options("tok", &url, o).unwrap();
        s.ping().await.unwrap();
        s.send(&email(&["a@example.com"], &[], &[]), &[]).await.unwrap();
    });
    let a = rx.recv().unwrap();
    assert_eq!(a.line, "GET /server HTTP/1.1");
    assert_eq!(a.header("content-length"), None);
    assert_eq!(rx.recv().unwrap().conn, a.conn);
}

#[test]
fn bad_input_is_refused_before_sending() {
    run(async {
        let mut s = sendgrid::Sender::with_options("k", "http://127.0.0.1:9", opts()).unwrap();
        let bad = [
            email(&["nobody"], &[], &[]),
            Email { subject: "a\r\nBcc: x@y.z", ..email(&["a@example.com"], &[], &[]) },
            Email { from: "x", ..email(&["a@example.com"], &[], &[]) },
            email(&["a@example.com"], &[("X-A", "1\r\nBcc: evil@x.com")], &[]),
            email(&["a@example.com"], &[("Bad Name", "1")], &[]),
            Email { text: b"", html: b"", ..email(&["a@example.com"], &[], &[]) },
        ];
        for e in &bad {
            assert!(matches!(s.send(e, &[]).await, Err(Error::Invalid(_))), "{e:?}");
        }
    });
    assert!(sendgrid::Sender::with_options("k\r\nX: y", "http://a", opts()).is_err());
    assert!(mailgun::Sender::with_options("a/b", "k", "http://a", opts()).is_err());
    assert!(postmark::Sender::with_options("k", "ftp://a", opts()).is_err());
}

fn ses_sender(url: &str) -> mailo_providers::ses::Sender {
    let creds = mailo_aws::Provider::fixed(mailo_aws::Credentials {
        access_key_id: "ASIATEST".into(),
        secret_access_key: "secret".into(),
        session_token: Some("session".into()),
        expires: None,
    });
    mailo_providers::ses::Sender::with_options("eu-west-1", creds, Some(url), opts()).unwrap()
}

fn b64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    mailo_codec::base64_decode(s.as_bytes(), &mut out).unwrap();
    out
}

#[test]
fn ses_simple_raw_and_ping_are_signed() {
    let (url, rx) = server(false, |_| reply("200 OK", "{\"MessageId\":\"m\"}"));
    run(async {
        let mut s = ses_sender(&url);
        // Text only: the simple form.
        let e = Email { html: b"", reply_to: "", ..email(&["Ann <ann@example.com>"], &[], &[]) };
        s.send(&e, &["audit@example.com"]).await.unwrap();
        // Text and HTML: raw MIME.
        s.send(&email(&["ann@example.com"], &[("X-A", "1")], &[]), &["hidden@example.com"]).await.unwrap();
        s.ping().await.unwrap();
    });
    let a = rx.recv().unwrap();
    assert_eq!(a.line, "POST /v2/email/outbound-emails HTTP/1.1");
    let auth = a.header("authorization").unwrap();
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=ASIATEST/"), "{auth}");
    assert!(
        auth.contains("/eu-west-1/ses/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, ")
    );
    assert_eq!(a.header("x-amz-security-token"), Some("session"));
    assert_eq!(
        String::from_utf8(a.body).unwrap(),
        concat!(
            r#"{"FromEmailAddress":"\"Shop, Inc.\" <shop@example.com>","#,
            r#""Destination":{"ToAddresses":["Ann <ann@example.com>"],"BccAddresses":["audit@example.com"]},"#,
            r#""Content":{"Simple":{"Subject":{"Data":"Your \"order\""},"Body":{"Text":{"Data":"Hi\nthere"}}}}}"#
        )
    );
    let b = String::from_utf8(rx.recv().unwrap().body).unwrap();
    assert!(b.starts_with(r#"{"FromEmailAddress":"\"Shop, Inc.\" <shop@example.com>","Destination":{"ToAddresses":["ann@example.com"],"BccAddresses":["hidden@example.com"]},"Content":{"Raw":{"Data":""#), "{b}");
    let data = b.split("\"Data\":\"").nth(1).unwrap().split('"').next().unwrap();
    let msg = String::from_utf8(b64(data)).unwrap();
    assert!(msg.contains("\r\nX-A: 1\r\n") && msg.contains("Reply-To: help@example.com\r\n"), "{msg}");
    assert!(!msg.contains("hidden@example.com"), "Bcc must not be in the message");
    let p = rx.recv().unwrap();
    assert_eq!(p.line, "GET /v2/email/account HTTP/1.1");
    assert!(p.header("authorization").unwrap().contains("SignedHeaders=host;x-amz-date;x-amz-security-token, "));
}

#[test]
fn ses_dkim_forces_raw_and_signs() {
    let (url, rx) = server(false, |_| reply("200 OK", "{}"));
    run(async {
        let mut s = ses_sender(&url);
        let doc = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let key = mailo_dkim::PrivateKey::from_pkcs8_der(doc.as_ref()).unwrap();
        s.set_dkim(Some(mailo_dkim::Signer::new(key, mailo_dkim::Options::new("example.com", "s1"))));
        let e = Email { html: b"", ..email(&["ann@example.com"], &[], &[]) };
        s.send(&e, &[]).await.unwrap();
    });
    let b = String::from_utf8(rx.recv().unwrap().body).unwrap();
    let data = b.split("\"Raw\":{\"Data\":\"").nth(1).unwrap().split('"').next().unwrap();
    let msg = String::from_utf8(b64(data)).unwrap();
    assert!(msg.starts_with("DKIM-Signature: v=1; a=ed25519-sha256;"), "{msg}");
}

#[test]
fn ses_errors_are_classified() {
    let mut n = 0;
    let (url, rx) = server(false, move |_| {
        n += 1;
        match n {
            1 => reply("429 Too Many Requests", "{\"message\":\"Maximum sending rate exceeded.\"}"),
            2 => reply("200 OK", "{}"),
            _ => reply("400 Bad Request", "{\"message\":\"Email address is not verified.\"}"),
        }
    });
    run(async {
        let mut s = ses_sender(&url);
        s.set_retry(fast_retry());
        let e = email(&["a@example.com"], &[], &[]);
        s.send(&e, &[]).await.unwrap();
        match s.send(&e, &[]).await.unwrap_err() {
            Error::Http { provider: "ses", status: 400, body, .. } => assert!(body.contains("not verified")),
            e => panic!("{e:?}"),
        }
    });
    assert_eq!(rx.try_iter().count(), 3);
    assert!(mailo_providers::ses::Sender::with_keys("bad region!", "a", "b").is_err());
}
