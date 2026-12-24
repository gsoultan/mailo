//! Parsing events and checking signatures allocate nothing once warm (SNS
//! with its certificate cached).
#![allow(unsafe_code, clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use aws_lc_rs::hmac;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
thread_local!(static ON: Cell<bool> = const { Cell::new(false) });

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.with(Cell::get) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.with(Cell::get) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

const SENDGRID: &[u8] = br#"[{"email":"a@b.c","timestamp":1513299570,"event":"bounce","reason":"500 unknown","status":"5.0.0","type":"bounce","sg_message_id":"m4"},{"email":"a@b.c","event":"click","url":"http://x/?a=1\u0026b=2"}]"#;
const MAILGUN_DATA: &str = r#""event-data": {"event": "failed", "severity": "permanent", "recipient": "a@b.c", "message": {"headers": {"message-id": "m@x"}}, "delivery-status": {"code": 550, "description": "gone"}}"#;
const POSTMARK: &[u8] = br#"{"RecordType": "Bounce", "Type": "HardBounce", "Email": "a@b.c", "MessageID": "m", "Details": "smtp;550", "BouncedAt": "2019-11-05T16:33:54.9070259Z"}"#;

#[test]
fn zero_alloc() {
    let key = "key-1";
    let (ts, token) = ("1529006854", "tok");
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()), format!("{ts}{token}").as_bytes());
    let sig: String = tag.as_ref().iter().map(|x| format!("{x:02x}")).collect();
    let mailgun_body = format!(
        r#"{{"signature": {{"timestamp": "{ts}", "token": "{token}", "signature": "{sig}"}}, {MAILGUN_DATA}}}"#
    );
    let mailgun = mailo_webhook::mailgun::Verifier::new(key);
    let postmark = mailo_webhook::postmark::Verifier::new("u", "p");
    let auth = b"Basic dTpw";
    let sns = mailo_webhook::sns::Verifier::new(&["arn:aws:sns:us-west-2:123456789012:MyTopic"]);
    sns.add_certificate(
        "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-test.pem",
        include_bytes!("data/test-sns.pem"),
    )
    .unwrap();
    let sns_body = include_bytes!("data/sns-v1.json");
    let mut msg = Vec::new();

    let round = |msg: &mut Vec<u8>| -> usize {
        let mut n = 0;
        for e in mailo_webhook::sendgrid::events(SENDGRID).unwrap() {
            n += usize::from(e.is_hard_bounce()) + usize::from(e.url.is("http://x/?a=1&b=2"));
        }
        mailgun.verify_body(mailgun_body.as_bytes(), 1_529_006_900).unwrap();
        n += usize::from(mailo_webhook::mailgun::event(mailgun_body.as_bytes()).unwrap().is_hard_bounce());
        postmark.verify(auth).unwrap();
        n += usize::from(mailo_webhook::postmark::event(POSTMARK).unwrap().is_hard_bounce());
        let env = mailo_webhook::sns::Envelope::parse(sns_body).unwrap();
        sns.verify_cached(&env).unwrap();
        msg.clear();
        env.message_into(msg);
        for e in mailo_webhook::ses::events(msg).unwrap() {
            n += usize::from(e.is_hard_bounce());
        }
        n
    };

    ON.with(|c| c.set(true));
    let first = round(&mut msg);
    ON.with(|c| c.set(false));
    assert!(ALLOCS.swap(0, Ordering::Relaxed) > 0, "the counter should see the message buffer grow");
    assert_eq!(first, 5);
    for _ in 0..3 {
        round(&mut msg);
    }
    ON.with(|c| c.set(true));
    let mut total = 0;
    for _ in 0..200 {
        total += round(&mut msg);
    }
    ON.with(|c| c.set(false));
    assert_eq!(total, first * 200);
    assert_eq!(ALLOCS.load(Ordering::Relaxed), 0);
}
