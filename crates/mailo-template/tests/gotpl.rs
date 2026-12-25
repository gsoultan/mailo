//! The Go-style template engine against Go: tests/data/gotpl.jsonl holds what Go's
//! text/template and html/template make of each case (golden/gotpl).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use mailo_template::{Data, Error, GoTemplate, Scratch};

fn s(v: &Data, k: &str) -> Option<String> {
    match v.get(k) {
        Some(Data::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn check(html: bool) {
    let data = Data::from_json(include_str!("data/gotpl_data.json")).unwrap();
    let corpus = include_str!("data/gotpl.jsonl");
    let mut scratch = Scratch::new();
    let (mut n, mut bad) = (0, Vec::new());
    for line in corpus.lines() {
        let c = Data::from_json(line).unwrap();
        if matches!(c.get("h"), Some(Data::Bool(true))) != html {
            continue;
        }
        n += 1;
        let src = s(&c, "t").unwrap();
        let parsed = if html { GoTemplate::parse_html(&src) } else { GoTemplate::parse_text(&src) };
        let got = match parsed {
            Err(Error::Parse(e)) => ("pe", e),
            Err(e) => ("??", e.to_string()),
            Ok(t) => {
                let mut out = Vec::new();
                match t.execute(&data, &mut out, &mut scratch) {
                    Ok(()) => ("o", String::from_utf8(out).unwrap()),
                    Err(Error::Render(e)) => ("e", e),
                    Err(e) => ("??", e.to_string()),
                }
            }
        };
        let want = ["o", "e", "pe"].iter().find_map(|k| s(&c, k).map(|v| (*k, v))).unwrap();
        if (got.0, got.1.as_str()) != (want.0, want.1.as_str()) {
            bad.push(format!("{src:?}\n   want {want:?}\n   got  {got:?}"));
        }
    }
    let limit: usize = std::env::var("SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(30);
    for b in bad.iter().take(limit) {
        eprintln!("{b}");
    }
    assert!(bad.is_empty(), "{} of {n} differ", bad.len());
}

#[test]
fn text_template_matches_go() {
    check(false);
}

#[test]
fn html_template_matches_go() {
    check(true);
}
