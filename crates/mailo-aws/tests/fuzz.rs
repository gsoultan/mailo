//! Hostile input for the credential readers (JSON, STS XML, ISO 8601
//! times): random bytes and mutations of real responses. A panic fails
//! the test. Set `MAILO_FUZZ_ITERS` to run longer.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use mailo_aws::__text::{iso8601, json_str, xml_tag};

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

const SEEDS: &[&str] = &[
    r#"{"Code":"Success","AccessKeyId":"ASIA","SecretAccessKey":"s\u00e9\ud83d\ude00\"","Token":"t","Expiration":"2026-12-20T10:00:00Z"}"#,
    "<Credentials><AccessKeyId>A</AccessKeyId><SessionToken>a&amp;b</SessionToken><Expiration>2026-12-20T10:00:00.5+01:00</Expiration></Credentials>",
    "2026-12-20T10:00:00Z",
];
const DICT: &[&str] = &["\"", "\\", "\\u", "\\ud800", ":", "<", ">", "</", "&", "Z", "+", "T", "é"];

#[test]
fn readers_never_panic() {
    let iters = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000usize);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..iters {
        let mut s: String = SEEDS[rng.below(SEEDS.len())].to_owned();
        for _ in 0..1 + rng.below(5) {
            let chars: Vec<char> = s.chars().collect();
            let i = rng.below(chars.len() + 1);
            let mut v: Vec<char> = chars;
            match rng.below(3) {
                0 if !v.is_empty() => {
                    let i = i.min(v.len() - 1);
                    v[i] = char::from_u32(rng.next() as u32 % 0x800).unwrap_or('x');
                }
                1 if !v.is_empty() => {
                    let i = i.min(v.len() - 1);
                    let n = rng.below(v.len() - i + 1);
                    v.drain(i..i + n);
                }
                _ => v.splice(i..i, DICT[rng.below(DICT.len())].chars()).for_each(drop),
            }
            s = v.into_iter().collect();
        }
        for k in ["AccessKeyId", "SecretAccessKey", "Token", "Expiration"] {
            let _ = json_str(&s, k);
            let _ = xml_tag(&s, k);
        }
        let _ = iso8601(&s);
        let _ = iso8601(s.get(..s.len().min(25)).unwrap_or(""));
    }
}
