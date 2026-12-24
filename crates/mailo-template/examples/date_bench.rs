//! Times panmail's formatDate path: `cargo run --release --example date_bench`.
#![allow(clippy::unwrap_used, missing_docs)]

use mailo_template::Data;
use mailo_template::date::format_date;
use std::time::Instant;

fn main() {
    let cases = [
        (Data::from("2026-12-01T09:30:00Z"), "DD/MM/YYYY HH:mm", Some("Asia/Jakarta")),
        (Data::from("2026-12-01 09:30:00"), "MMMM D, YYYY h:mm a", None),
        (Data::from(1_764_581_400_i64), "2026-12-01 14:05", Some("America/New_York")),
    ];
    let mut out = Vec::with_capacity(256);
    let n: u32 = std::env::var("N").ok().and_then(|v| v.parse().ok()).unwrap_or(1_000_000);
    for (v, l, z) in &cases {
        let start = Instant::now();
        for _ in 0..n {
            out.clear();
            format_date(std::hint::black_box(v), l, *z, &mut out).unwrap();
        }
        let ns = start.elapsed().as_nanos() as f64 / f64::from(n);
        println!(
            "{:>24} {:>20} {:>18}: {ns:.0} ns  {}",
            format!("{v:?}"),
            l,
            format!("{z:?}"),
            String::from_utf8_lossy(&out)
        );
    }
}
