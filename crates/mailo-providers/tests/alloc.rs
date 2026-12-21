//! Sending on a warm sender allocates nothing on the client's thread:
//! building the JSON or multipart body, the request, and reading the
//! response, for SendGrid, Postmark, Mailgun and SES (raw and simple,
//! SigV4-signed).
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use mailo_providers::http::Options;
use mailo_providers::{Attachment, Email, mailgun, postmark, sendgrid, ses};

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

const ROUNDS: usize = 200;

/// A keep-alive server answering every request with `status`.
fn server() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming() {
            let s = s.unwrap();
            thread::spawn(move || {
                s.set_nodelay(true).unwrap();
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let mut line = String::new();
                loop {
                    let mut len = 0usize;
                    let mut first = true;
                    loop {
                        line.clear();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if first {
                            first = false;
                            continue;
                        }
                        let l = line.trim_end();
                        if l.is_empty() {
                            break;
                        }
                        if let Some(v) = l.strip_prefix("Content-Length: ") {
                            len = v.parse().unwrap();
                        }
                    }
                    let mut body = vec![0; len];
                    r.read_exact(&mut body).unwrap();
                    w.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"message\":\"\"}")
                        .unwrap();
                }
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[test]
fn sends_allocate_nothing_after_warm_up() {
    let url = server();
    let html = "<p>Hello &amp; welcome, \"friend\"</p>\n".repeat(50);
    let att = [Attachment { filename: "a.txt", content_type: "text/plain", data: b"hello world", content_id: "" }];
    let to = ["Ann Example <ann@example.com>", "bob@example.com"];
    let headers = [("List-Unsubscribe", "<mailto:u@example.com>"), ("X-Tag", "café")];
    let e = Email {
        from: "\"Shop, Inc.\" <shop@example.com>",
        to: &to,
        subject: "Order #1",
        text: b"Hello",
        html: html.as_bytes(),
        headers: &headers,
        attachments: &att,
        ..Email::default()
    };
    kinetio::block_on(async {
        let mut sg = sendgrid::Sender::with_options("k", &url, Options::default()).unwrap();
        let mut pm = postmark::Sender::with_options("k", &url, Options::default()).unwrap();
        let mut mg = mailgun::Sender::with_options("d.com", "k", &url, Options::default()).unwrap();
        let creds = mailo_aws::Provider::fixed(mailo_aws::Credentials::new("AKIATEST", "secret"));
        let mut aws = ses::Sender::with_options("us-east-1", creds, Some(&url), Options::default()).unwrap();
        let simple = Email { html: b"", headers: &[], attachments: &[], ..e };
        for round in 0..ROUNDS + 3 {
            if round == 3 {
                ON.with(|o| o.set(true));
            }
            sg.send(&e, &["audit@example.com"]).await.unwrap();
            pm.send(&e, &["audit@example.com"]).await.unwrap();
            mg.send(&e, &["audit@example.com"]).await.unwrap();
            aws.send(&e, &["audit@example.com"]).await.unwrap();
            aws.send(&simple, &[]).await.unwrap();
        }
        ON.with(|o| o.set(false));
    });
    let n = ALLOCS.load(Ordering::Relaxed);
    assert!(n == 0, "{n} allocations in {ROUNDS} rounds");
}
