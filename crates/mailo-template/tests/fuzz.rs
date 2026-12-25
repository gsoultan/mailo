//! Broken templates and data never panic. A dependency-free stand-in for
//! cargo-fuzz: mutations of the golden corpus, run `MAILO_FUZZ_ITERS` times.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_template::{Data, Handlebars, Scratch};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const PIECES: &[&str] = &[
    "{{",
    "}}",
    "{{{",
    "}}}",
    "{{#",
    "{{/",
    "{{^",
    "{{else}}",
    "{{~",
    "~}}",
    "{{!",
    "{{!--",
    "--}}",
    "(",
    ")",
    "as |x y|",
    "|",
    "..",
    "../",
    "@root",
    "@index",
    "@key",
    "this",
    ".",
    "[",
    "]",
    "\"",
    "'",
    "=",
    "includeZero=true",
    "\\",
    "{{>",
    "{{{{",
    "}}}}",
    "#if",
    "#each",
    "#with",
    "lookup",
    "equal",
    "log",
    " ",
    "\n",
    "-1",
    "0",
    "1.5",
    "true",
    "null",
    "é",
    "\u{0}",
];

fn mutate(rng: &mut Rng, src: &str) -> String {
    let mut s: Vec<u8> = src.as_bytes().to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(s.len() + 1);
        match rng.below(4) {
            0 => {
                let p = PIECES[rng.below(PIECES.len())].as_bytes();
                s.splice(at..at, p.iter().copied());
            }
            1 if !s.is_empty() => {
                let end = (at + rng.below(8)).min(s.len());
                s.drain(at.min(end)..end);
            }
            2 if !s.is_empty() => {
                let i = at.min(s.len() - 1);
                s[i] = rng.next() as u8;
            }
            _ => {
                let end = (at + rng.below(16)).min(s.len());
                let chunk: Vec<u8> = s[at.min(end)..end].to_vec();
                let to = rng.below(s.len() + 1);
                s.splice(to..to, chunk);
            }
        }
    }
    String::from_utf8_lossy(&s).into_owned()
}

#[test]
fn never_panics() {
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let corpus = include_str!("data/handlebars.jsonl");
    let mut lines = corpus.lines();
    let Data::Array(datas) = Data::from_json(lines.next().unwrap()).unwrap() else { panic!() };
    let seeds: Vec<(String, usize)> = lines
        .map(|l| {
            let c = Data::from_json(l).unwrap();
            let Some(Data::Str(t)) = c.get("t") else { panic!() };
            let Some(Data::Num(d)) = c.get("d") else { panic!() };
            (t.clone(), *d as usize)
        })
        .collect();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut scratch = Scratch::new();
    let mut out = Vec::new();
    for i in 0..iters {
        let (seed, d) = &seeds[rng.below(seeds.len())];
        let src = mutate(&mut rng, seed);
        if let Ok(t) = Handlebars::parse(&src) {
            out.clear();
            let _ = t.render(&datas[*d], i % 2 == 0, &mut out, &mut scratch);
        }
        let json = mutate(&mut rng, r#"{"a":[1,"x\u00e9",{"b":null}],"c":true,"d":-1.5e3}"#);
        let _ = Data::from_json(&json);
    }
}

#[test]
fn dates_never_panic() {
    use mailo_template::date::{Time, format_date, in_zone};
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let mut seeds: Vec<String> = Vec::new();
    for l in include_str!("data/dates.jsonl").lines() {
        let c = Data::from_json(l).unwrap();
        for k in ["l", "v", "o"] {
            if let Some(Data::Str(s)) = c.get(k) {
                seeds.push(s.clone());
            }
        }
    }
    seeds.sort();
    seeds.dedup();
    let zones =
        ["", "UTC", "Asia/Jakarta", "America/New_York", "Australia/Lord_Howe", "Pacific/Chatham", "Etc/GMT+5", "x"];
    let secs = [
        i64::MIN,
        i64::MIN / 2,
        -62_135_596_800 - 1,
        -1,
        0,
        1_764_581_400,
        253_402_300_799 + 1,
        i64::MAX / 2,
        i64::MAX,
    ];
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut out = Vec::new();
    for i in 0..iters {
        let (a, b) = (rng.below(seeds.len()), rng.below(seeds.len()));
        let layout = mutate(&mut rng, &seeds[a]);
        let value = mutate(&mut rng, &seeds[b]);
        let zone = zones[rng.below(zones.len())];
        out.clear();
        let v = match i % 4 {
            0 => Data::from(value.as_str()),
            1 => Data::Num(f64::from_bits(rng.next())),
            2 => Data::Int(rng.next() as i64),
            _ => Data::Num((rng.next() % 20_000_000_000_000) as f64),
        };
        let _ = format_date(&v, &layout, Some(zone), &mut out);
        let _ = in_zone(&v, zone).map(|t| t.write_string(&mut out));
        if let Some(t) = Time::parse_go(&layout, &value) {
            t.format_go(&layout, &mut out);
            t.write_string(&mut out);
        }
        let sec = if i % 3 == 0 { secs[rng.below(secs.len())] } else { rng.next() as i64 };
        if let Ok(t) = Time::from_unix(sec, rng.next() as u32).in_zone(zone) {
            t.format_go(&layout, &mut out);
            t.format(&layout, &mut out);
            t.write_string(&mut out);
        }
    }
}

const GO_PIECES: &[&str] = &[
    "{{",
    "}}",
    "{{-",
    "-}}",
    "{{/*",
    "*/}}",
    "{{end}}",
    "{{else}}",
    "{{if ",
    "{{range ",
    "{{with ",
    "{{define \"x\"}}",
    "{{template \"x\" .}}",
    "{{block \"b\" .}}",
    "{{break}}",
    "{{continue}}",
    " := ",
    " = ",
    "$x",
    "$",
    ".",
    ".a.b",
    "|",
    "(",
    ")",
    "printf",
    "\"%v %5.2f %q %x\"",
    "index",
    "slice",
    "len",
    "eq",
    "lt",
    "and",
    "or",
    "not",
    "html",
    "js",
    "urlquery",
    "call",
    "nil",
    "true",
    "1e3",
    "0x1F",
    "'a'",
    "`r`",
    "-",
    "<a href=\"",
    "\">",
    "<script>",
    "</script>",
    "<style>",
    "</style>",
    "onclick='",
    "<!--",
    "-->",
    "/*",
    "*/",
    "//",
    "`",
    "${",
    "<textarea>",
    "srcset=\"",
    "style=\"",
    "url(",
    "\\",
    "&amp;",
    "&#x3f;",
    "?",
    "#",
    "=",
    " ",
    "\n",
    "é",
    "\u{0}",
    "formatDate",
    "inZone",
    ".Format \"2006\"",
    ".In \"Asia/Jakarta\"",
    "(time.LoadLocation \"UTC\")",
    "{{#if x}}",
    "{{/if}}",
    "{{{x}}}",
];

fn go_mutate(rng: &mut Rng, src: &str) -> String {
    let mut s = mutate(rng, src).into_bytes();
    for _ in 0..rng.below(3) {
        let at = rng.below(s.len() + 1);
        let p = GO_PIECES[rng.below(GO_PIECES.len())].as_bytes();
        s.splice(at..at, p.iter().copied());
    }
    String::from_utf8_lossy(&s).into_owned()
}

fn seeds_of(corpus: &str) -> Vec<String> {
    let mut seeds: Vec<String> = corpus
        .lines()
        .filter_map(|l| match Data::from_json(l).ok()?.get("t") {
            Some(Data::Str(t)) => Some(t.clone()),
            _ => None,
        })
        .collect();
    seeds.dedup();
    seeds
}

#[test]
fn go_templates_never_panic() {
    use mailo_template::GoTemplate;
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let seeds = seeds_of(include_str!("data/gotpl.jsonl"));
    let data = Data::from_json(include_str!("data/gotpl_data.json")).unwrap();
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let mut scratch = Scratch::new();
    let mut out = Vec::new();
    for i in 0..iters {
        let seed = &seeds[rng.below(seeds.len())];
        let src = go_mutate(&mut rng, seed);
        let t = if i % 2 == 0 { GoTemplate::parse_text(&src) } else { GoTemplate::parse_html(&src) };
        if let Ok(t) = t {
            out.clear();
            let _ = t.execute(&data, &mut out, &mut scratch);
        }
    }
}

#[test]
fn renderer_never_panics() {
    use mailo_template::Renderer;
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let seeds = seeds_of(include_str!("data/render.jsonl"));
    let data = Data::from_json(include_str!("data/render_data.json")).unwrap();
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut scratch = Scratch::new();
    let mut r = Renderer::new();
    let mut out = Vec::new();
    for i in 0..iters {
        let seed = &seeds[rng.below(seeds.len())];
        let src = go_mutate(&mut rng, seed);
        out.clear();
        let _ = r.render(&src, &data, i % 2 == 0, &mut out, &mut scratch);
    }
}
