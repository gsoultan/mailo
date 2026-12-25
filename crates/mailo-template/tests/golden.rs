//! Output compared with raymond's own, case by case. The corpus is made by
//! `golden/gen.sh`, which renders every case with raymond v2.0.2: its test
//! tables, the mustache spec, mail-style templates and random templates.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_template::{Data, Error, Handlebars, Scratch};

fn get<'a>(d: &'a Data, k: &str) -> &'a Data {
    d.get(k).unwrap_or(&Data::Null)
}

fn check(
    name: &str,
    tpl: &Result<Handlebars, Error>,
    data: &Data,
    html: bool,
    want: &Data,
    scratch: &mut Scratch,
) -> Option<String> {
    let mode = if html { "html" } else { "text" };
    if matches!(get(want, "pe"), Data::Bool(true)) {
        return tpl.is_ok().then(|| format!("{name} [{mode}]: parsed, raymond refuses it"));
    }
    let tpl = match tpl {
        Ok(t) => t,
        Err(e) => return Some(format!("{name} [{mode}]: {e}")),
    };
    let mut out = Vec::new();
    let got = tpl.render(data, html, &mut out, scratch);
    match (get(want, "o"), got) {
        (Data::Str(w), Ok(())) if w.as_bytes() == out.as_slice() => None,
        (Data::Str(w), Ok(())) => {
            Some(format!("{name} [{mode}]:\n  want {w:?}\n  got  {:?}", String::from_utf8_lossy(&out)))
        }
        (Data::Str(w), Err(e)) => Some(format!("{name} [{mode}]: want {w:?}, got {e}")),
        (_, Ok(())) => Some(format!("{name} [{mode}]: raymond fails, got {:?}", String::from_utf8_lossy(&out))),
        (_, Err(_)) => None,
    }
}

#[test]
fn matches_raymond() {
    let corpus = include_str!("data/handlebars.jsonl");
    let mut lines = corpus.lines();
    let datas = Data::from_json(lines.next().unwrap()).unwrap();
    let Data::Array(datas) = datas else { panic!("data table") };
    let mut scratch = Scratch::new();
    let mut failures = Vec::new();
    let mut n = 0;
    for line in lines {
        let case = Data::from_json(line).unwrap();
        let Data::Str(name) = get(&case, "n") else { panic!("name") };
        let Data::Str(src) = get(&case, "t") else { panic!("template") };
        let Data::Num(id) = get(&case, "d") else { panic!("data id") };
        let data = &datas[*id as usize];
        let tpl = Handlebars::parse(src);
        for (html, key) in [(true, "h"), (false, "p")] {
            if let Some(f) = check(name, &tpl, data, html, get(&case, key), &mut scratch) {
                failures.push(format!("{f}\n  template {src:?}"));
            }
        }
        n += 1;
    }
    assert!(n > 2000, "corpus has {n} cases");
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        n,
        failures.iter().take(40).cloned().collect::<Vec<_>>().join("\n")
    );
}
