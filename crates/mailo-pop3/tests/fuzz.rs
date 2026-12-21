//! Hostile input for the POP3 protocol core: random bytes and mutations
//! of real replies. A panic fails the test. Set `MAILO_FUZZ_ITERS` to run
//! longer.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use mailo_pop3::proto::{self, Capabilities, Decoder};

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

const SEEDS: &[&[u8]] = &[
    b"+OK 2 320\r\n",
    b"-ERR [SYS/TEMP] try later\r\n",
    b"+ eyJzdGF0dXMiOiI0MDEifQ==\r\n",
    b"Subject: hi\r\n\r\n..dot\r\nbody\r\n.\r\n",
    b"1 whqtswO00WBw418f9t5JxYwZ\r\n2 QhdPYR:00WBw1Ph7x7\r\n.\r\n",
    b"SASL PLAIN XOAUTH2 OAUTHBEARER\r\n",
];
const DICT: &[&[u8]] = &[b"\r\n", b"\n", b".", b".\r\n", b"\r", b"[", b"]", b" ", b"+", b"-", b"\x00", b"\xff"];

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

#[test]
fn protocol_core_never_panics() {
    let iters = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000usize);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::new();
    for _ in 0..iters {
        let input = if rng.below(4) == 0 {
            let len = rng.below(200);
            (0..len).map(|_| rng.next() as u8).collect()
        } else {
            let seed = SEEDS[rng.below(SEEDS.len())];
            mutate(&mut rng, seed)
        };
        let _ = proto::status(&input);
        let _ = proto::two_words(core::str::from_utf8(&input).unwrap_or(""));
        let mut c = Capabilities::default();
        c.line(&input);
        out.clear();
        let _ = proto::command(&mut out, b"USER", Some(&input));
        // The decoder, fed in random pieces, uses every byte it is given
        // until it finishes, and never stores more than its limit.
        let limit = rng.below(64);
        let mut d = Decoder::new(limit);
        out.clear();
        let mut at = 0usize;
        while at < input.len() {
            let n = 1 + rng.below(input.len() - at);
            let piece = &input[at..at + n];
            let f = d.feed(piece, &mut out);
            assert!(f.used <= piece.len());
            assert!(out.len() <= limit);
            if f.done {
                break;
            }
            assert_eq!(f.used, piece.len());
            at += n;
        }
    }
}
