//! The date helpers against Go: tests/data/dates.jsonl holds panmail's
//! formatDate and inZone results and Go's own time.Format and time.Parse,
//! written by golden/dates/main.go (see golden/gen.sh).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use mailo_template::Data;
use mailo_template::date::{Time, format_date, in_zone};

fn s(v: &Data, k: &str) -> String {
    match v.get(k) {
        Some(Data::Str(s)) => s.clone(),
        _ => String::new(),
    }
}

fn int(v: &Data, k: &str) -> i64 {
    match v.get(k) {
        Some(Data::Int(i)) => *i,
        Some(Data::Num(f)) => *f as i64,
        other => panic!("{k}: {other:?}"),
    }
}

#[test]
fn dates_match_go() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/dates.jsonl")).unwrap();
    let (mut n, mut bad) = (0, Vec::new());
    for line in text.lines() {
        let c = Data::from_json(line).unwrap();
        let want = match c.get("o") {
            Some(Data::Str(o)) => Some(o.clone()),
            _ => None,
        };
        let mut out = Vec::new();
        let mut err = String::new();
        let mut keep = |r: Result<(), mailo_template::Error>| match r {
            Ok(()) => Some(()),
            Err(e) => {
                err = match e {
                    mailo_template::Error::Render(m) => m,
                    other => other.to_string(),
                };
                None
            }
        };
        let got: Option<()> = match s(&c, "k").as_str() {
            "fd" => {
                let z = s(&c, "z");
                let zone = if z.is_empty() { None } else { Some(z.as_str()) };
                keep(format_date(c.get("v").unwrap_or(&Data::Null), &s(&c, "l"), zone, &mut out))
            }
            "in" => keep(in_zone(c.get("v").unwrap_or(&Data::Null), &s(&c, "z")).map(|_| ()))
                .and_then(|()| in_zone(c.get("v").unwrap_or(&Data::Null), &s(&c, "z")).ok())
                .map(|t| {
                    t.write_string(&mut out);
                    out.push(b'|');
                    t.format("short", &mut out);
                    out.push(b'|');
                    t.format("DD MMM YYYY HH:mm ZZZ", &mut out);
                }),
            "fmt" => {
                let t = Time::from_unix(int(&c, "s"), int(&c, "n") as u32).in_zone(&s(&c, "z")).unwrap();
                t.format_go(&s(&c, "l"), &mut out);
                Some(())
            }
            "parse" => Time::parse_go(&s(&c, "l"), &s(&c, "v")).map(|t| {
                t.format_go("2006-01-02 15:04:05.999999999 Z07:00:00 MST", &mut out);
                out.extend_from_slice(format!("|{}", t.unix()).as_bytes());
            }),
            k => panic!("kind {k}"),
        };
        let got = got.map(|()| String::from_utf8_lossy(&out).into_owned());
        n += 1;
        let err_ok = match c.get("e") {
            Some(Data::Str(e)) => *e == err,
            _ => true,
        };
        if got != want || !err_ok {
            bad.push(format!("{line}\n   got {got:?} {err}"));
        }
    }
    for b in bad.iter().take(40) {
        eprintln!("{b}");
    }
    assert!(bad.is_empty(), "{} of {n} differ", bad.len());
}
