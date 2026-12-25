//! Once warm, rendering a body allocates nothing.
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use mailo_compose::{Body, Template};
use mailo_template::Data;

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
fn rendering_allocates_nothing_after_warm_up() {
    let html = Template::parse(
        "<html><head></head><body><table><tr><td>{{.Name}}</td></tr></table>\
         <a href=\"/{{.Name}}\">{{range .Items}}<b>{{.}}</b>{{end}}</a></body></html>",
    )
    .unwrap();
    let text = Template::parse("Hello {{.Name}}").unwrap();
    let data = Data::from_json(r#"{"Name": "Ann & Bob", "Items": ["<a>", "b"]}"#).unwrap();
    for mut body in [Body::new(), Body::new().outlook()] {
        for round in 0..100 {
            ON.set(round >= 5);
            body.render(&html, &data).unwrap();
            body.render(&text, &data).unwrap();
            ON.set(false);
        }
        assert_eq!(body.text(), b"Hello Ann & Bob");
    }
    assert_eq!(ALLOCS.load(Ordering::Relaxed), 0);
}
