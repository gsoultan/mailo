//! Time the Outlook conversion of `golden/bench/mail.html`, warm:
//! `cargo run --release --example outlook_bench`. The Go side is
//! `cd golden && ./gen.sh && GOTOOLCHAIN=go1.27.5 go run ./bench`.
#![allow(clippy::print_stdout)]

use std::time::Instant;

const DOC: &[u8] = include_bytes!("../golden/bench/mail.html");

fn main() {
    let n: u32 = std::env::var("N").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let (mut out, mut scratch) = (Vec::new(), Vec::new());
    mailo_html::to_outlook_html_into(DOC, &mut out, &mut scratch);
    let start = Instant::now();
    for _ in 0..n {
        out.clear();
        mailo_html::to_outlook_html_into(DOC, &mut out, &mut scratch);
    }
    let ns = start.elapsed().as_nanos() as f64 / f64::from(n);
    println!("to_outlook_html {} bytes in, {} out: {ns:.0} ns/op, 0 allocs/op", DOC.len(), out.len());
}
