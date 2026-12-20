//! The credential chain against a fake environment and local endpoints
//! standing in for STS, ECS and EC2 instance metadata.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use mailo_aws::{Env, Error, Provider};

#[derive(Default, Clone)]
struct FakeEnv {
    vars: HashMap<String, String>,
    files: HashMap<String, String>,
}

impl FakeEnv {
    fn var(mut self, k: &str, v: &str) -> Self {
        self.vars.insert(k.into(), v.into());
        self
    }
    fn file(mut self, k: &str, v: &str) -> Self {
        self.files.insert(k.into(), v.into());
        self
    }
}

impl Env for FakeEnv {
    fn var(&self, name: &str) -> Option<String> {
        self.vars.get(name).cloned()
    }
    fn read(&self, path: &str) -> std::io::Result<String> {
        self.files.get(path).cloned().ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
}

/// A request as the endpoint saw it.
#[derive(Debug)]
struct Seen {
    line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
    }
}

/// An endpoint answering each request (one per connection) with
/// `respond(path) -> (status, body)`.
fn endpoint(respond: impl Fn(&Seen) -> (u16, String) + Send + 'static) -> (String, mpsc::Receiver<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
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
            let seen = Seen { line: line.trim_end().to_owned(), headers, body: String::from_utf8(body).unwrap() };
            let (status, body) = respond(&seen);
            tx.send(seen).unwrap();
            let out =
                format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            s.write_all(out.as_bytes()).unwrap();
        }
    });
    (format!("http://127.0.0.1:{port}"), rx)
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    kinetio::block_on(f)
}

const STS_OK: &str = "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
    <AccessKeyId>ASIASTS</AccessKeyId><SecretAccessKey>stssecret</SecretAccessKey>\
    <SessionToken>ststoken</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>\
    </Credentials></AssumeRoleResult></AssumeRoleResponse>";

#[test]
fn environment_first() {
    let env = FakeEnv::default()
        .var("AWS_ACCESS_KEY_ID", "AKIAENV")
        .var("AWS_SECRET_ACCESS_KEY", "envsecret")
        .var("AWS_SESSION_TOKEN", "envtoken")
        .var("AWS_REGION", "ap-southeast-1");
    let mut p = Provider::with_env(env);
    assert_eq!(p.region().as_deref(), Some("ap-southeast-1"));
    let c = run(p.credentials()).unwrap().clone();
    assert_eq!((c.access_key_id.as_str(), c.session_token.as_deref()), ("AKIAENV", Some("envtoken")));
}

#[test]
fn profile_static_keys_and_region() {
    let env = FakeEnv::default()
        .var("HOME", "/h")
        .var("AWS_PROFILE", "work")
        .file("/h/.aws/credentials", "[default]\naws_access_key_id=D\naws_secret_access_key=d\n[work]\naws_access_key_id = W\naws_secret_access_key = w\n")
        .file("/h/.aws/config", "[profile work]\nregion = eu-central-1\n");
    let mut p = Provider::with_env(env);
    assert_eq!(p.region().as_deref(), Some("eu-central-1"));
    assert_eq!(run(p.credentials()).unwrap().access_key_id, "W");
}

#[test]
fn missing_named_profile_is_an_error() {
    let env = FakeEnv::default().var("HOME", "/h").var("AWS_PROFILE", "nope").var("AWS_EC2_METADATA_DISABLED", "true");
    assert!(matches!(run(Provider::with_env(env).credentials()), Err(Error::Config(_))));
}

#[test]
fn assume_role_with_source_profile_is_signed() {
    let (url, rx) = endpoint(|_| (200, STS_OK.into()));
    let env = FakeEnv::default()
        .var("HOME", "/h")
        .var("AWS_PROFILE", "admin")
        .var("AWS_ENDPOINT_URL_STS", &url)
        .file("/h/.aws/credentials", "[base]\naws_access_key_id=AKIABASE\naws_secret_access_key=basesecret\n")
        .file(
            "/h/.aws/config",
            "[profile admin]\nrole_arn = arn:aws:iam::123:role/Admin\nsource_profile = base\nexternal_id = ext-1\nrole_session_name = s1\nregion = eu-west-1\n",
        );
    let mut p = Provider::with_env(env);
    let c = run(p.credentials()).unwrap().clone();
    assert_eq!((c.access_key_id.as_str(), c.session_token.as_deref()), ("ASIASTS", Some("ststoken")));
    assert_eq!(c.expires, Some(4_070_908_800));
    let r = rx.recv().unwrap();
    assert_eq!(r.line, "POST / HTTP/1.1");
    assert_eq!(
        r.body,
        "Action=AssumeRole&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A123%3Arole%2FAdmin&RoleSessionName=s1&ExternalId=ext-1"
    );
    let auth = r.header("authorization").unwrap();
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIABASE/"), "{auth}");
    assert!(auth.contains("/eu-west-1/sts/aws4_request"));
    assert!(auth.contains("SignedHeaders=content-type;host;x-amz-date"));
    // Cached: no second call.
    run(p.credentials()).unwrap();
    assert!(rx.try_recv().is_err());
}

#[test]
fn web_identity_from_environment() {
    let (url, rx) = endpoint(|_| (200, STS_OK.into()));
    let env = FakeEnv::default()
        .var("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/token")
        .var("AWS_ROLE_ARN", "arn:aws:iam::1:role/R")
        .var("AWS_ROLE_SESSION_NAME", "pod")
        .var("AWS_ENDPOINT_URL_STS", &url)
        .file("/var/run/token", "eyJ.tok+en/=\n");
    let mut p = Provider::with_env(env);
    assert_eq!(run(p.credentials()).unwrap().access_key_id, "ASIASTS");
    let r = rx.recv().unwrap();
    assert_eq!(
        r.body,
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2FR&RoleSessionName=pod&WebIdentityToken=eyJ.tok%2Ben%2F%3D"
    );
    assert_eq!(r.header("authorization"), None);
}

#[test]
fn sts_error_is_reported() {
    let (url, _rx) = endpoint(|_| (403, "<Error><Code>AccessDenied</Code></Error>".into()));
    let env = FakeEnv::default()
        .var("AWS_WEB_IDENTITY_TOKEN_FILE", "/t")
        .var("AWS_ROLE_ARN", "arn:aws:iam::1:role/R")
        .var("AWS_ENDPOINT_URL_STS", &url)
        .file("/t", "x");
    match run(Provider::with_env(env).credentials()) {
        Err(Error::Status { status: 403, body, .. }) => assert!(body.contains("AccessDenied")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn container_full_uri_with_token_file() {
    let (url, rx) = endpoint(|_| {
        (
            200,
            r#"{"AccessKeyId":"ASIAECS","SecretAccessKey":"s","Token":"t","Expiration":"2099-01-01T00:00:00Z"}"#.into(),
        )
    });
    let env = FakeEnv::default()
        .var("HOME", "/h")
        .var("AWS_CONTAINER_CREDENTIALS_FULL_URI", &format!("{url}/v1/credentials"))
        .var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "/tok")
        .file("/tok", "pod-token\n");
    let mut p = Provider::with_env(env);
    let c = run(p.credentials()).unwrap().clone();
    assert_eq!((c.access_key_id.as_str(), c.session_token.as_deref()), ("ASIAECS", Some("t")));
    let r = rx.recv().unwrap();
    assert_eq!(r.line, "GET /v1/credentials HTTP/1.1");
    assert_eq!(r.header("authorization"), Some("pod-token"));
}

#[test]
fn container_uri_must_be_local_or_https() {
    let env = FakeEnv::default().var("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://10.1.2.3/creds");
    assert!(matches!(run(Provider::with_env(env).credentials()), Err(Error::Config(_))));
}

#[test]
fn imds_v2_session_token_then_role() {
    let (url, rx) = endpoint(|s| {
        match s.line.as_str() {
        "PUT /latest/api/token HTTP/1.1" => (200, "imds-token".into()),
        "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1" => (200, "web-role\n".into()),
        "GET /latest/meta-data/iam/security-credentials/web-role HTTP/1.1" => (
            200,
            r#"{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAIMDS","SecretAccessKey":"s","Token":"t","Expiration":"2099-01-01T00:00:00Z"}"#.into(),
        ),
        _ => (404, String::new()),
    }
    });
    let env = FakeEnv::default().var("HOME", "/h").var("AWS_EC2_METADATA_SERVICE_ENDPOINT", &url);
    assert_eq!(run(Provider::with_env(env).credentials()).unwrap().access_key_id, "ASIAIMDS");
    let a = rx.recv().unwrap();
    assert_eq!(a.header("x-aws-ec2-metadata-token-ttl-seconds"), Some("21600"));
    assert_eq!(rx.recv().unwrap().header("x-aws-ec2-metadata-token"), Some("imds-token"));
    assert_eq!(rx.recv().unwrap().header("x-aws-ec2-metadata-token"), Some("imds-token"));
}

#[test]
fn nothing_configured_is_not_found_quickly() {
    // Metadata disabled, as off EC2.
    let env = FakeEnv::default().var("HOME", "/h").var("AWS_EC2_METADATA_DISABLED", "true");
    assert!(matches!(run(Provider::with_env(env).credentials()), Err(Error::NotFound)));
}

#[cfg(unix)]
#[test]
fn credential_process() {
    let env = FakeEnv::default().var("HOME", "/h").file(
        "/h/.aws/config",
        "[default]\ncredential_process = printf '{\"Version\": 1, \"AccessKeyId\": \"AKIAPROC\", \"SecretAccessKey\": \"p\"}'\n",
    );
    assert_eq!(run(Provider::with_env(env).credentials()).unwrap().access_key_id, "AKIAPROC");
    let env = FakeEnv::default().var("HOME", "/h").file("/h/.aws/config", "[default]\ncredential_process = exit 3\n");
    assert!(matches!(run(Provider::with_env(env).credentials()), Err(Error::Process(_))));
}

#[test]
fn expired_credentials_are_refreshed() {
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n2 = std::sync::Arc::clone(&n);
    let (url, _rx) = endpoint(move |_| {
        let i = n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // The first credentials expire within the refresh margin.
        let exp = if i == 0 { "2000-01-01T00:00:00Z" } else { "2099-01-01T00:00:00Z" };
        (200, format!(r#"{{"AccessKeyId":"K{i}","SecretAccessKey":"s","Token":"t","Expiration":"{exp}"}}"#))
    });
    let env = FakeEnv::default().var("AWS_CONTAINER_CREDENTIALS_FULL_URI", &url);
    let mut p = Provider::with_env(env);
    assert_eq!(run(p.credentials()).unwrap().access_key_id, "K0");
    assert_eq!(run(p.credentials()).unwrap().access_key_id, "K1");
    assert_eq!(run(p.credentials()).unwrap().access_key_id, "K1");
}
