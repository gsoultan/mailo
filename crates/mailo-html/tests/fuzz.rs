//! Mutated documents and URLs never panic, and the output keeps its
//! promises. `MAILO_FUZZ_ITERS` sets the number of rounds.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_html as h;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const PIECES: &[&[u8]] = &[
    b"<html",
    b"<HTML",
    b"<head",
    b"<HEAD",
    b"<body",
    b"<BODY",
    b">",
    b"</body>",
    b"</BODY>",
    b"</head>",
    b"<td",
    b"<TD",
    b"</td>",
    b"</tD>",
    b" ",
    b"\n",
    b"\t",
    b"<table",
    b"<TABLE",
    b" role=\"x\"",
    b"<img",
    b"/",
    b"/>",
    b"<!--",
    b"-->",
    b"<!--gsmail:outlook-->",
    b"x",
    b"\xff",
    b"\xc3\xa9",
    b"<",
    b"<p",
    b"<h2",
    b"<!doctype",
    b"lang=",
    b"xmlns:v=",
    b"&",
    b"\"",
    b"'",
    b"\0",
];

fn iters() -> usize {
    std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

#[test]
fn documents_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut out, mut again, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..iters() {
        let mut doc = Vec::new();
        for _ in 0..rng.below(24) + 1 {
            if rng.below(8) == 0 {
                doc.push(rng.next() as u8);
            } else {
                doc.extend_from_slice(PIECES[rng.below(PIECES.len())]);
            }
        }
        out.clear();
        h::to_outlook_html_into(&doc, &mut out, &mut scratch);
        let _ = (h::is_html(&doc), h::is_outlook_compatible(&doc));
        // gsmail adds no head block (so no mark) when a <head has no '>'
        // after it; everything else converts once.
        if !h::already_converted(&out) {
            let head = doc
                .windows(5)
                .position(|w| w == b"<head")
                .or_else(|| doc.windows(5).position(|w| w == b"<HEAD"))
                .unwrap();
            assert!(!doc[head..].contains(&b'>'), "{:?}", String::from_utf8_lossy(&doc));
            continue;
        }
        again.clear();
        h::to_outlook_html_into(&out, &mut again, &mut scratch);
        assert_eq!(out, again, "not idempotent");
    }
}

#[test]
fn urls_never_panic() {
    const URL: &[&str] = &[
        "http",
        "https",
        "javascript",
        "mailto",
        ":",
        "//",
        "/",
        "?",
        "#",
        "@",
        "[",
        "]",
        "%",
        "%2",
        "%25",
        "%41",
        "%e9",
        "%zz",
        "::1",
        "1.2.3.4",
        "ffff",
        "a",
        "0",
        " ",
        "'",
        "\"",
        "<",
        ">",
        "&",
        "+",
        "*",
        "é",
        "\t",
        "\u{7f}",
        "\u{130}",
    ];
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut out = Vec::new();
    for _ in 0..iters() {
        let mut s = String::new();
        for _ in 0..rng.below(10) + 1 {
            s.push_str(URL[rng.below(URL.len())]);
        }
        if let Ok(u) = mailo_url::Url::parse(&s) {
            out.clear();
            u.write(&mut out);
        }
        let safe = h::safe_url(&s);
        assert!(!safe.contains(['"', '<', '>']), "{s:?} -> {safe:?}");
        let w = rng.below(9) as i64 - 4;
        let img = h::mso_image(&s, &s, w, 3, &s);
        assert_eq!(img.matches('"').count(), h::mso_image("x", "a", w, 3, "").matches('"').count(), "{s:?}");
    }
}
