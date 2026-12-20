//! Mutated reports never panic. Iterations: MAILO_FUZZ_ITERS (default 20000).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

const SEEDS: &[&[u8]] = &[
    b"Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; x\r\n\r\nFinal-Recipient: rfc822; a@b.c\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550\r\n  folded\r\n\r\n--b\r\nContent-Type: message/rfc822\r\n\r\nMessage-ID: <1@x>\r\nTo: a@b.c\r\n\r\nbody\r\n--b--\r\n",
    b"Content-Type: multipart/report; boundary=z\n\n--z\nContent-Type: message/feedback-report\nContent-Transfer-Encoding: base64\n\nRmVlZGJhY2stVHlwZTogYWJ1c2UK\n--z\nContent-Type: text/rfc822-headers\n\nMessage-ID: <2@x>\n--z--\n",
    b"Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\nContent-Type: multipart/report; boundary=i\r\n\r\n--i\r\nContent-Type: message/global-delivery-status\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nReporting-MTA: x=\r\n\r\n\r\nFinal-Recipient: a\r\n--i--\r\n--o--\r\n",
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

#[test]
fn no_panic() {
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut buf = Vec::new();
    let mut scratch = Vec::new();
    let interesting = b"\r\n:;-=\" \tb5z\x00\xff";
    for i in 0..iters {
        let seed = SEEDS[i % SEEDS.len()];
        buf.clear();
        buf.extend_from_slice(seed);
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(buf.len() + 1);
            match rng.below(4) {
                0 if !buf.is_empty() => {
                    let at = at.min(buf.len() - 1);
                    buf[at] = interesting[rng.below(interesting.len())];
                }
                1 if !buf.is_empty() => {
                    let end = (at + rng.below(16)).min(buf.len());
                    buf.drain(at.min(end)..end);
                }
                2 => {
                    let b = interesting[rng.below(interesting.len())];
                    buf.insert(at, b);
                }
                _ => {
                    let from = rng.below(buf.len());
                    let end = (from + rng.below(32)).min(buf.len());
                    let chunk: Vec<u8> = buf[from..end].to_vec();
                    let at = at.min(buf.len());
                    buf.splice(at..at, chunk);
                }
            }
        }
        match mailo_bounce::parse(&buf, &mut scratch) {
            Ok(mailo_bounce::Report::Bounce(d)) => {
                for r in d.recipients() {
                    let _ = (r.class(), r.failed());
                }
            }
            Ok(mailo_bounce::Report::Complaint(a)) => {
                let _ = a.recipient();
            }
            Err(_) => {}
        }
    }
}
