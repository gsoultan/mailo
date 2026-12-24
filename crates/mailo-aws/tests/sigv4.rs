//! SigV4 against AWS's published test vector and an independent
//! implementation, and signing without allocation once warm.
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use mailo_aws::Credentials;
use mailo_aws::sigv4::{Request, Signer};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
thread_local!(static ON: Cell<bool> = const { Cell::new(false) });

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.try_with(|o| o.get()).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.try_with(|o| o.get()).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

#[test]
fn aws_get_vanilla_vector() {
    // aws-sig-v4-test-suite/get-vanilla.
    let c = Credentials::new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    let mut s = Signer::new("us-east-1", "service");
    let mut out = Vec::new();
    let req =
        Request { method: "GET", host: "example.amazonaws.com", path: "/", query: "", headers: &[], payload: b"" };
    s.sign(&c, 1_440_938_160, &req, &mut out).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "X-Amz-Date: 20150830T123600Z\r\n\
         Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31\r\n"
    );
}

#[test]
fn post_with_session_token_matches_reference() {
    // Computed with a separate Python implementation (hashlib + hmac).
    let c = Credentials {
        access_key_id: "ASIAEXAMPLE".into(),
        secret_access_key: "secret/key".into(),
        session_token: Some("tok==".into()),
        expires: None,
    };
    let mut s = Signer::new("eu-west-1", "ses");
    let mut out = Vec::new();
    let req = Request {
        method: "POST",
        host: "email.eu-west-1.amazonaws.com",
        path: "/v2/email/outbound-emails",
        query: "",
        headers: &[("content-type", b"application/json")],
        payload: br#"{"a":1}"#,
    };
    s.sign(&c, 1_797_760_800, &req, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("X-Amz-Date: 20261220T100000Z\r\nX-Amz-Security-Token: tok==\r\n"), "{out}");
    assert!(out.contains("Credential=ASIAEXAMPLE/20261220/eu-west-1/ses/aws4_request, "));
    assert!(out.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, "));
    assert!(out.ends_with("Signature=2dc2809a0e4d296aa7dae3a4ef30d5586a21966edb6a2410b12cdd1b8711d23b\r\n"));
}

#[test]
fn refuses_injection_and_bad_names() {
    let mut s = Signer::new("us-east-1", "ses");
    let mut out = Vec::new();
    let bad = Credentials { session_token: Some("t\r\nX: y".into()), ..Credentials::new("A", "B") };
    let req = Request { method: "GET", host: "h", path: "/", query: "", headers: &[], payload: b"" };
    assert!(s.sign(&bad, 0, &req, &mut out).is_err());
    let c = Credentials::new("A", "B");
    let r2 = Request { headers: &[("Content-Type", b"x")], ..req };
    assert!(s.sign(&c, 0, &r2, &mut out).is_err());
    let r3 = Request { headers: &[("x-a", b"1\n2")], ..req };
    assert!(s.sign(&c, 0, &r3, &mut out).is_err());
    let long = Credentials::new("A", "s".repeat(500));
    assert!(s.sign(&long, 0, &req, &mut out).is_err());
}

#[test]
fn signing_allocates_nothing_after_warm_up() {
    let c = Credentials {
        access_key_id: "ASIAEXAMPLE".into(),
        secret_access_key: "secret".into(),
        session_token: Some("tok".into()),
        expires: None,
    };
    let mut s = Signer::new("eu-west-1", "ses");
    let mut out = Vec::with_capacity(1024);
    let body = vec![b'x'; 4096];
    let req = Request {
        method: "POST",
        host: "email.eu-west-1.amazonaws.com",
        path: "/v2/email/outbound-emails",
        query: "",
        headers: &[("content-type", b"application/json")],
        payload: &body,
    };
    for i in 0..1003 {
        if i == 3 {
            ON.with(|o| o.set(true));
        }
        out.clear();
        // Same day: the cached signing key is reused.
        s.sign(&c, 1_797_760_800 + i, &req, &mut out).unwrap();
    }
    ON.with(|o| o.set(false));
    let n = ALLOCS.load(Ordering::Relaxed);
    assert!(n == 0, "{n} allocations in 1000 signatures");
}
