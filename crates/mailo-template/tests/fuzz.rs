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
    let corpus = include_str!("data/raymond.jsonl");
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
