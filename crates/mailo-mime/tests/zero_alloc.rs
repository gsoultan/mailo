//! Rendering and parsing allocate nothing once their buffers are warm.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(unsafe_code)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn count<F: FnMut()>(mut f: F) -> usize {
    for _ in 0..3 {
        f();
    }
    let before = ALLOCS.load(Ordering::Relaxed);
    for _ in 0..100 {
        f();
    }
    ALLOCS.load(Ordering::Relaxed) - before
}

#[test]
fn zero_alloc_after_warmup() {
    use mailo_mime::{Attachment, Email, Extracted, Renderer};
    let body = vec![b'x'; 16 * 1024];
    let atts = [
        Attachment { filename: "a.txt", data: b"Some data", ..Attachment::default() },
        Attachment { filename: "r\u{e9}sum\u{e9}.pdf", data: &body, ..Attachment::default() },
    ];
    let headers: Vec<(String, String)> = (0..16)
        .map(|i| (format!("X-Custom-Header-{i:02}"), "some reasonably long header value here".to_string()))
        .collect();
    let hrefs: Vec<(&str, &str)> = headers.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let e = Email {
        from: "\u{c9}milie Name <sender@example.com>",
        to: &["a@example.com", "\"Doe, J\" <b@example.com>"],
        cc: &["c@example.com"],
        subject: "Caf\u{e9} subject",
        text: &body,
        html: b"<p>hi</p>",
        headers: &hrefs,
        attachments: &atts,
        ..Email::default()
    };
    let mut r = Renderer::new();
    let mut x = Extracted::new();
    let mut raw = Vec::new();
    let n = count(|| {
        raw.clear();
        let _ = r.render_into(&e, &mut raw);
    });
    assert_eq!(n, 0, "render allocated");
    let n = count(|| {
        let _ = x.read(&raw);
    });
    assert_eq!(n, 0, "parse allocated");
    assert_eq!(x.attachments().count(), 2);
}
