//! Templates loaded from servers that behave and servers that do not.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use mailo_aws::{Credentials, Provider, Signer, sigv4};
use mailo_compose::{Body, LoadError, Loader, S3};
use mailo_send::{RetryConfig, Retryable};
use mailo_template::{Data, Functions};
use mailo_test::*;

fn loader() -> Loader {
    let ms = Duration::from_millis(5);
    let retry = RetryConfig { max_retries: 1, initial_interval: ms, max_interval: ms, ..RetryConfig::default() };
    Loader::new().allow_http().allow_private().retry(retry).timeout(Duration::from_millis(300)).max_size(1000)
}

#[test]
fn templates_from_a_url() {
    kinetio::block_on(async {
        let busy = Rc::new(Cell::new(true));
        let f = FakeHttp::start(move |r| match r.target.as_str() {
            "/hi?sig=a%2Fb&x=1" => Reply::new(200).body("\u{feff}<p>Hi {{.Name}}</p>"),
            "/plain/" => Reply::new(200).body("Hi {{.Name}}"),
            "/moved" => Reply::new(302).header("Location", "/plain/#top"),
            "/loop" => Reply::new(301).header("Location", "/loop"),
            "/out" => Reply::new(301).header("Location", "file:///etc/passwd"),
            "/lost" => Reply::new(307),
            "/busy" if busy.replace(false) => Reply::new(503),
            "/busy" => Reply::new(200).body("ok"),
            "/large" => Reply::new(200).body("x".repeat(1001)),
            "/most" => Reply::new(200).body("x".repeat(1000)),
            "/binary" => Reply::new(200).body(vec![0xff, 0xfe]),
            "/broken" => Reply::new(200).body("{{.Name"),
            "/silent" => Reply::silent(),
            "/function" => Reply::new(200).body("{{hi}}"),
            "/empty" => Reply::new(204),
            _ => Reply::new(404),
        })
        .unwrap();
        let l = loader();
        let get = async |path: &str| l.url(&format!("{}{path}", f.url())).await;
        let data = Data::from_json(r#"{"Name": "A&B"}"#).unwrap();
        let mut body = Body::new();
        body.render(&get("/hi?sig=a%2Fb&x=1").await.unwrap(), &data).unwrap();
        body.render(&get("/moved").await.unwrap(), &data).unwrap();
        assert_eq!((body.html(), body.text()), (&b"<p>Hi A&amp;B</p>"[..], &b"Hi A&B"[..]));
        get("/busy").await.unwrap();
        assert!(matches!(get("/function").await, Err(LoadError::Template(_))));
        let mut functions = Functions::new();
        functions.add("hi", |_| Ok(Data::Str("hello".to_owned())));
        let own = l.clone().functions(functions).url(&format!("{}/function", f.url())).await.unwrap();
        body.render(&own, &data).unwrap();
        assert_eq!(body.text(), b"hello");
        get("/most").await.unwrap();
        l.url(&format!("{}/plain/", f.url().replace("http", "HTTP"))).await.unwrap();

        assert!(matches!(get("/large").await, Err(LoadError::TooLarge)));
        assert!(matches!(get("/binary").await, Err(LoadError::NotText)));
        assert!(matches!(get("/broken").await, Err(LoadError::Template(_))));
        assert!(matches!(get("/empty").await, Err(LoadError::Status { status: 204, .. })));
        for bad in ["/loop", "/out", "/lost", "/a b", "/a\r\nX: y"] {
            let e = get(bad).await.unwrap_err();
            assert!(!e.is_retryable(), "{bad}: {e}");
        }
        let n = f.requests().len();
        assert!(!get("/none").await.unwrap_err().is_retryable());
        assert_eq!(f.requests().len(), n + 1, "a 404 is not repeated");
        assert!(get("/silent").await.unwrap_err().is_retryable());
        assert_eq!(f.requests().len(), n + 3);
    });
}

#[test]
fn a_url_cannot_reach_into_the_network() {
    kinetio::block_on(async {
        let f = FakeHttp::start(|_| Reply::new(200).body("secret")).unwrap();
        let port = f.url().rsplit(':').next().unwrap().to_owned();
        let l = loader();
        let strict = Loader::new().allow_http().timeout(Duration::from_secs(2)).retry(RetryConfig::none());
        l.url(&f.url()).await.unwrap();
        for host in ["127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]", "0.0.0.0", "169.254.169.254", "10.0.0.1"]
        {
            let e = strict.url(&format!("http://{host}:{port}/")).await.unwrap_err();
            assert!(!matches!(e, LoadError::Timeout), "{host}: {e}");
        }
        assert_eq!(f.connections(), 1);
        // http needs to be asked for.
        assert!(matches!(Loader::new().url(&f.url()).await, Err(LoadError::Url(_))));
        assert_eq!(f.connections(), 1);
    });
}

#[test]
fn templates_from_s3() {
    kinetio::block_on(async {
        let expired = Rc::new(Cell::new(true));
        let f = FakeHttp::start(move |r| match r.target.as_str() {
            "/bucket/mail/a%20b%2B%C3%A9.html" => Reply::new(200).body("<p>{{.X}}</p>"),
            "/bucket/expired" if expired.replace(false) => Reply::new(403),
            "/bucket/expired" => Reply::new(200).body("x"),
            "/bucket/large" => Reply::new(200).body("x".repeat(1001)),
            "/bucket/denied" => Reply::new(403),
            _ => Reply::new(404),
        })
        .unwrap();
        let creds = Credentials::new("AKID", "secret");
        let mut s3 = S3::new("eu-west-1", Provider::fixed(creds.clone())).endpoint(&f.url()).limits(loader());
        assert!(s3.load("bucket", "mail/a b+\u{e9}.html").await.unwrap().is_html());

        // The signature is the one that AWS computes from the request.
        let r = &f.requests()[0];
        let hash = r.header("x-amz-content-sha256").unwrap().to_owned();
        assert_eq!(hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let d = r.header("x-amz-date").unwrap();
        let date = format!("{}-{}-{}T{}:{}:{}Z", &d[..4], &d[4..6], &d[6..8], &d[9..11], &d[11..13], &d[13..15]);
        let req = sigv4::Request {
            method: "GET",
            host: r.header("host").unwrap(),
            path: &r.target,
            query: "",
            headers: &[("x-amz-content-sha256", hash.as_bytes())],
            payload: b"",
        };
        let mut want = Vec::new();
        let at = mailo_aws::__text::iso8601(&date).unwrap();
        Signer::new("eu-west-1", "s3").sign(&creds, at, &req, &mut want).unwrap();
        let want = String::from_utf8(want).unwrap();
        assert!(want.contains(r.header("authorization").unwrap()), "{want}\n{r:?}");

        s3.load("bucket", "expired").await.unwrap();
        assert_eq!(f.connections(), 1, "the connection is kept");
        assert!(matches!(s3.load("bucket", "large").await, Err(LoadError::TooLarge)));
        assert!(matches!(s3.load("bucket", "denied").await, Err(LoadError::Status { status: 403, .. })));
        assert!(matches!(s3.load("bucket", "none").await, Err(LoadError::Status { status: 404, .. })));
        let n = f.requests().len();
        for (b, k) in [("", "k"), ("b", ""), ("evil.com/x", "k"), ("a@b", "k"), ("Upper", "k")] {
            assert!(matches!(s3.load(b, k).await, Err(LoadError::Url(_))), "{b} {k}");
        }
        assert_eq!(f.requests().len(), n);
    });
}
