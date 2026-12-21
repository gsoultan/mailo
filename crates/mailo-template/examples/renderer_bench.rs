//! Time panmail's routing (`Renderer`) on the cases in
//! `golden/render/bench/cases.json`, warm:
//! `cargo run --release --example renderer_bench`. The Go side is
//! `cd golden/render && ./gen.sh && go run ./bench`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout, clippy::panic)]

use mailo_template::{Data, Renderer, Scratch};
use std::time::Instant;

const CASES: &str = include_str!("../golden/render/bench/cases.json");
const DATA: &str = include_str!("../golden/render/data.json");

fn main() {
    let n: u32 = std::env::var("N").ok().and_then(|v| v.parse().ok()).unwrap_or(200_000);
    let data = Data::from_json(DATA).unwrap();
    let cases = Data::from_json(CASES).unwrap();
    let mut r = Renderer::new();
    let mut scratch = Scratch::new();
    let mut out = Vec::new();
    let Data::Array(cases) = cases else { panic!("cases.json is an array") };
    for c in &cases {
        let (Some(Data::Str(name)), Some(Data::Str(tpl)), Some(&Data::Bool(html))) =
            (c.get("name"), c.get("tpl"), c.get("html"))
        else {
            panic!("bad case {c:?}")
        };
        r.render(tpl, &data, html, &mut out, &mut scratch).unwrap();
        let start = Instant::now();
        for _ in 0..n {
            out.clear();
            r.render(tpl, &data, html, &mut out, &mut scratch).unwrap();
        }
        let ns = start.elapsed().as_nanos() as f64 / f64::from(n);
        println!("{name:<16} {ns:8.0} ns/op  {} bytes out", out.len());
    }
}
