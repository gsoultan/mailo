//! Hostile input for the SMTP parsers: random bytes and mutations of real
//! traffic. A panic or a wrong answer fails the test. Set
//! `MAILO_FUZZ_ITERS` to run longer.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use mailo_smtp::proto::{Extensions, ReplyReader};
use mailo_smtp::server::proto::{DataDecoder, parse_command, reply};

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

fn iters() -> usize {
    std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

const SEEDS: &[&[u8]] = &[
    b"EHLO client.example\r\n",
    b"MAIL FROM:<a@b.c> SIZE=100 BODY=8BITMIME SMTPUTF8 AUTH=<>\r\n",
    b"RCPT TO:<@r1,@r2:x@y.z>\r\n",
    b"AUTH PLAIN AHUAcA==\r\n",
    b"STARTTLS\r\n",
    b"250-mx\r\n250-SIZE 100\r\n250 AUTH=LOGIN PLAIN\r\n",
    b"Subject: x\r\n\r\n..a\r\n.\r\n",
];
const DICT: &[&[u8]] =
    &[b"\r\n", b"\n", b"\r", b".", b"<", b">", b":", b"=", b" ", b"\x00", b"\xff", b"\xc3\xa9", b"@"];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(6) {
        match rng.below(4) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                let n = rng.below(v.len() - i + 1);
                v.drain(i..i + n);
            }
            _ => {
                let i = rng.below(v.len() + 1);
                let d = DICT[rng.below(DICT.len())];
                v.splice(i..i, d.iter().copied());
            }
        }
    }
    v
}

/// The straightforward reading of RFC 5321 §4.5.2, for comparison.
fn reference_unstuff(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let end = data[i..].iter().position(|&c| c == b'\n').map(|p| i + p + 1)?;
        let line = &data[i..end];
        if line == b".\r\n" || line == b".\n" {
            return Some((out, end));
        }
        out.extend_from_slice(line.strip_prefix(b".").unwrap_or(line));
        i = end;
    }
    None
}

#[test]
fn parsers_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::new();
    for _ in 0..iters() {
        let input = if rng.below(4) == 0 {
            (0..rng.below(64)).map(|_| rng.next() as u8).collect()
        } else {
            let s = SEEDS[rng.below(SEEDS.len())];
            mutate(&mut rng, s)
        };
        let _ = parse_command(&input);
        let mut r = ReplyReader::new();
        for l in input.split_inclusive(|&c| c == b'\n') {
            if r.line(l).is_err() {
                break;
            }
            let _ = Extensions::parse(&r.reply());
        }
        out.clear();
        reply(&mut out, rng.below(700) as u16, None, &String::from_utf8_lossy(&input));
        // Whatever the text, the reply is whole lines that each start with
        // a code: nothing a client could read as a second reply.
        for line in out.split_inclusive(|&c| c == b'\n') {
            assert!(line.ends_with(b"\r\n") && line[..3].iter().all(u8::is_ascii_digit), "{out:?}");
            assert!(!line[..line.len() - 2].contains(&b'\r'));
        }
    }
}

#[test]
fn data_decoder_matches_reference_under_any_split() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut got = Vec::new();
    for _ in 0..iters() {
        let mut data = mutate(&mut rng, SEEDS[6]);
        if rng.below(2) == 0 {
            data.extend_from_slice(b"\r\n.\r\n");
        }
        let Some((want, used)) = reference_unstuff(&data) else { continue };
        // Feed in random pieces.
        let mut dec = DataDecoder::new(usize::MAX);
        got.clear();
        let mut at = 0;
        let mut done = false;
        while at < data.len() {
            let n = 1 + rng.below(data.len() - at);
            let f = dec.feed(&data[at..at + n], &mut got);
            at += f.used;
            if f.done {
                done = true;
                break;
            }
            assert_eq!(f.used, n);
        }
        assert!(done, "{data:?}");
        assert_eq!(at, used, "{data:?}");
        // The reference does not treat `.` CR <other> specially; compare
        // only inputs where every dot line is well formed.
        if !data.windows(3).any(|w| w[0] == b'\n' && w[1] == b'.' && w[2] == b'\r') {
            assert_eq!(got, want, "{data:?}");
        }
    }
}
