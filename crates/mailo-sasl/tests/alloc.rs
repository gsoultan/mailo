//! Building and reading messages allocates nothing once the buffer is warm.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;
// Per thread, so that tests running side by side do not count each other.
thread_local!(static ON: Cell<bool> = const { Cell::new(false) });
thread_local!(static ALLOCS: Cell<usize> = const { Cell::new(0) });

fn note() {
    if ON.with(Cell::get) {
        ALLOCS.with(|a| a.set(a.get() + 1));
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note();
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        note();
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn counted(f: impl FnOnce()) -> usize {
    let before = ALLOCS.with(Cell::get);
    ON.with(|c| c.set(true));
    f();
    ON.with(|c| c.set(false));
    ALLOCS.with(Cell::get) - before
}

#[test]
fn warm_messages_allocate_nothing() {
    let mut m = Vec::with_capacity(256);
    let mut name = Vec::with_capacity(64);
    let err = br#"{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}"#;
    let n = counted(|| {
        for _ in 0..1000 {
            m.clear();
            mailo_sasl::plain("", "alice@example.com", "correct horse", &mut m).unwrap();
            assert_eq!(mailo_sasl::parse_plain(&m).unwrap().user, "alice@example.com");
            mailo_sasl::wipe(&mut m);
            mailo_sasl::xoauth2("alice@example.com", "ya29.token", &mut m).unwrap();
            assert_eq!(mailo_sasl::parse_xoauth2(&m).unwrap().token, "ya29.token");
            m.clear();
            mailo_sasl::oauth_bearer("a,b=c", "ya29.token", &mut m).unwrap();
            let b = mailo_sasl::parse_oauth_bearer(&m).unwrap();
            assert!(b.user_eq("a,b=c"));
            name.clear();
            mailo_sasl::unescape_saslname(b.user, &mut name).unwrap();
            assert!(mailo_sasl::parse_oauth_error(err).unwrap().is_expired());
            assert!(mailo_sasl::Mechanisms::parse(b"PLAIN LOGIN XOAUTH2").best_for_token().is_some());
        }
    });
    assert_eq!(n, 0, "{n} allocations");
}
