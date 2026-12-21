//! The renderer against panmail's own: tests/data/render.jsonl holds what
//! panmail's Render (raymond, then Go's templates) made of each case
//! (golden/render).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use mailo_template::{Data, Error, Renderer, Scratch};

fn s(v: &Data, k: &str) -> Option<String> {
    match v.get(k) {
        Some(Data::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

#[test]
fn renders_as_panmail_does() {
    let data = Data::from_json(include_str!("data/render_data.json")).unwrap();
    let mut r = Renderer::new();
    let mut scratch = Scratch::new();
    let (mut n, mut bad) = (0, Vec::new());
    for line in include_str!("data/render.jsonl").lines() {
        let c = Data::from_json(line).unwrap();
        let html = matches!(c.get("h"), Some(Data::Bool(true)));
        let src = s(&c, "t").unwrap();
        n += 1;
        let mut out = Vec::new();
        let got = match r.render(&src, &data, html, &mut out, &mut scratch) {
            Ok(()) => ("o", String::from_utf8(out).unwrap()),
            Err(Error::Render(e)) => ("e", e),
            Err(e) => ("??", e.to_string()),
        };
        let want = ["o", "e"].iter().find_map(|k| s(&c, k).map(|v| (*k, v))).unwrap();
        if (got.0, got.1.as_str()) != (want.0, want.1.as_str()) {
            bad.push(format!("{src:?} html={html}\n   want {want:?}\n   got  {got:?}"));
        }
    }
    let limit: usize = std::env::var("SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(30);
    for b in bad.iter().take(limit) {
        eprintln!("{b}");
    }
    assert!(bad.is_empty(), "{} of {n} differ", bad.len());
}
