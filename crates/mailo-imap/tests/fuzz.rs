//! Hostile input for the IMAP parser and encoders: random bytes and
//! mutations of real responses. A panic fails the test. Set
//! `MAILO_FUZZ_ITERS` to run longer.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use mailo_imap::proto::{self, Search, Str, Untagged};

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
    b"* 12 FETCH (UID 99 FLAGS (\\Seen $Junk) RFC822.SIZE 11 INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 3 1) BODY[HEADER.FIELDS (FROM TO)] {4}\r\nab\r\n BODY[] {5}\r\nhello MODSEQ (7))\r\n",
    b"A1 OK [UIDVALIDITY 42] SELECT done\r\n",
    b"* LIST (\\HasNoChildren) \"/\" \"Entw&APw-rfe\"\r\n",
    b"* SEARCH 2 84 882\r\n",
    b"* CAPABILITY IMAP4rev1 IDLE MOVE\r\n",
    b"+ go\r\n",
    b"* OK [APPENDUID 9 77] ok\r\n",
];
const DICT: &[&[u8]] = &[
    b"\r\n", b"(", b")", b"{", b"}", b"{5}\r\n", b"\"", b"\\", b"[", b"]", b" ", b"NIL", b"&", b"-", b"\x00", b"\xff",
    b"*",
];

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
fn parser_and_encoders_never_panic() {
    let iters = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000usize);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut out, mut name) = (Vec::new(), String::new());
    for _ in 0..iters {
        let input = if rng.below(4) == 0 {
            (0..rng.below(80)).map(|_| rng.next() as u8).collect()
        } else {
            let s = SEEDS[rng.below(SEEDS.len())];
            mutate(&mut rng, s)
        };
        let _ = proto::literal_len(&input);
        if let Ok(proto::Response::Untagged(u)) = proto::parse(&input) {
            match u {
                Untagged::List { flags, name: n, .. } => {
                    let _ = proto::flags(flags).count();
                    out.clear();
                    n.write_to(&mut out);
                    let _ = n.eq_ignore_case("inbox");
                    name.clear();
                    proto::decode_mailbox(&out, &mut name);
                }
                Untagged::Fetch(f) => {
                    if let Some(fl) = f.flags {
                        let _ = proto::flags(fl).count();
                    }
                }
                Untagged::Search(s) => {
                    let _ = proto::numbers(s).count();
                }
                _ => {}
            }
        }
        name.clear();
        proto::decode_mailbox(&input, &mut name);
        // Round trip: whatever the name, encoding then decoding gives it back.
        let text = String::from_utf8_lossy(&input).into_owned();
        out.clear();
        proto::encode_mailbox(&text, &mut out);
        name.clear();
        proto::decode_mailbox(&out, &mut name);
        assert_eq!(name, text, "{out:?}");
        out.clear();
        let _ = proto::push_search(&mut out, &Search { subject: Some(&text), ..Search::default() }, |o, s| {
            if !proto::push_string(o, s, false) {
                o.extend_from_slice(s);
            }
        });
        let _ = Str::Quoted(&input).as_bytes();
    }
}
