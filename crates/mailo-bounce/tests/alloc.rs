//! Parsing a report allocates nothing once the scratch buffer is warm.
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, missing_docs)]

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

const DSN: &[u8] = b"From: m@x\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\nContent-Transfer-Encoding: base64\r\n\r\nUmVwb3J0aW5nLU1UQTogZG5zOyB4DQoNCkZpbmFsLVJlY2lwaWVudDogcmZjODIyOyBhQGIuYw0KQWN0aW9uOiBmYWlsZWQNClN0YXR1czogNS4xLjENCg==\r\n--b\r\nContent-Type: text/rfc822-headers\r\n\r\nMessage-ID: <1@x>\r\n\r\n--b--\r\n";
const ARF: &[u8] = b"From: f@x\r\nContent-Type: multipart/report; report-type=feedback-report; boundary=z\r\n\r\n--z\r\nContent-Type: message/feedback-report\r\n\r\nFeedback-Type: abuse\r\nOriginal-Rcpt-To: a@b.c\r\n\r\n--z\r\nContent-Type: message/rfc822\r\n\r\nMessage-ID: <2@x>\r\n\r\nhi\r\n--z--\r\n";

fn round(scratch: &mut Vec<u8>) -> usize {
    let mut n = 0;
    {
        let d = mailo_bounce::parse_dsn(DSN, scratch).unwrap();
        for r in d.recipients() {
            n += r.address.len() + usize::from(r.class() == mailo_bounce::Class::Hard);
        }
        n += d.original.message_id.len();
    }
    let a = mailo_bounce::parse_arf(ARF, scratch).unwrap();
    n + a.recipient().len() + a.original.message_id.len()
}

#[test]
fn zero_alloc() {
    let mut scratch = Vec::new();
    ON.with(|c| c.set(true));
    let first = round(&mut scratch);
    let warmup = ALLOCS.swap(0, Ordering::Relaxed);
    ON.with(|c| c.set(false));
    assert!(warmup > 0, "the counter should see the scratch buffer grow");
    for _ in 0..3 {
        round(&mut scratch);
    }
    ON.with(|c| c.set(true));
    let mut total = 0;
    for _ in 0..1000 {
        total += round(&mut scratch);
    }
    ON.with(|c| c.set(false));
    assert_eq!(total, first * 1000);
    assert_eq!(ALLOCS.load(Ordering::Relaxed), 0);
}
