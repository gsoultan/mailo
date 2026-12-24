//! A warm conversion allocates nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(unsafe_code)]

use mailo_html::{already_converted, is_html, to_outlook_html_into};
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

const DOC: &str = r#"<!DOCTYPE html><html><head><title>Order</title></head><body class="b">
<table width="600"><tr><td></td><td>Item</td><td> </td></tr></table><img src="cid:logo"><!-- <table> -->
<p>Thanks, Ana &amp; Bo</p></body></html>"#;

#[test]
fn warm_conversion_allocates_nothing() {
    let docs = [DOC, "<p>fragment</p><td></td>", "<head><html><body>x</body>"];
    let (mut out, mut scratch) = (Vec::new(), Vec::new());
    for d in docs {
        to_outlook_html_into(d.as_bytes(), &mut out, &mut scratch);
        out.clear();
    }
    for d in docs {
        let n = counted(|| {
            to_outlook_html_into(d.as_bytes(), &mut out, &mut scratch);
            assert!(already_converted(&out) && is_html(&out));
            out.clear();
        });
        assert_eq!(n, 0, "{d}");
    }
}

#[test]
fn url_vetting_allocates_nothing() {
    let mut out = Vec::new();
    for raw in ["https://Example.com/a b?x=1#f g", "http://[::1%25eth0]:8/", "/%2A"] {
        let u = mailo_url::Url::parse(raw).unwrap();
        u.write(&mut out);
        out.clear();
        let n = counted(|| {
            let u = mailo_url::Url::parse(raw).unwrap();
            u.write(&mut out);
            out.clear();
        });
        assert_eq!(n, 0, "{raw}");
    }
}
