//! Every parser gets hostile input: random bytes and mutations of real
//! messages. A panic, a slow input (possible hang) or runaway output fails
//! the test. A dependency-free stand-in for cargo-fuzz that runs in CI.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use mailo::{addr, codec, dkim, mime, time};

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

const DICT: &[&[u8]] = &[
    b"\r\n",
    b"\n",
    b"\r",
    b"--",
    b"=?utf-8?q?",
    b"=?iso-8859-1?b?",
    b"?=",
    b"Content-Type: multipart/mixed; boundary=",
    b"Content-Transfer-Encoding: base64\r\n",
    b"Content-Transfer-Encoding: quoted-printable\r\n",
    b"boundary=\"",
    b"\"",
    b"<",
    b">",
    b"@",
    b",",
    b";",
    b":",
    b"(",
    b")",
    b"\\",
    b"=",
    b"==",
    b" ",
    b"\t",
    b"\x00",
    b"\xff",
    b"\xc3\xa9",
    b"filename*=utf-8''%C3%A9",
    b"DKIM-Signature: v=1; a=rsa-sha256; b=",
    b"bh=",
    b"h=from:from:to",
];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(8) {
        match rng.below(6) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                let n = rng.below(v.len() - i + 1);
                v.drain(i..i + n);
            }
            2 => {
                let i = rng.below(v.len() + 1);
                let d = DICT[rng.below(DICT.len())];
                v.splice(i..i, d.iter().copied());
            }
            3 if !v.is_empty() => {
                let i = rng.below(v.len());
                let n = rng.below(64.min(v.len() - i) + 1);
                let chunk: Vec<u8> = v[i..i + n].to_vec();
                let j = rng.below(v.len() + 1);
                v.splice(j..j, chunk);
            }
            4 => v.truncate(rng.below(v.len() + 1)),
            _ => {
                let i = rng.below(v.len() + 1);
                let n = rng.below(32);
                let bytes: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                v.splice(i..i, bytes);
            }
        }
    }
    v
}

fn seeds() -> Vec<Vec<u8>> {
    let mut r = mime::Renderer::new();
    let atts = [
        mime::Attachment { filename: "a.txt", data: b"Some data", ..Default::default() },
        mime::Attachment {
            filename: "r\u{e9}sum\u{e9}.pdf",
            data: &[1, 2, 3],
            content_id: "x@y",
            ..Default::default()
        },
    ];
    let e = mime::Email {
        from: "\u{c9}milie <e@example.com>",
        to: &["\"Doe, J\" <j@example.com>", "k@example.com"],
        subject: "Caf\u{e9}",
        text: b"plain text\r\nline two",
        html: b"<p>hi</p>",
        attachments: &atts,
        ..Default::default()
    };
    let rendered = r.render(&e).map(<[u8]>::to_vec).unwrap_or_default();
    vec![
        rendered,
        b"From: sender@example.com\r\nTo: a@b.co, \"x, y\" <c@d.co>\r\nSubject: =?utf-8?q?caf=C3=A9?=\r\n\r\nHello".to_vec(),
        b"From: x@y.z\r\nContent-Type: multipart/mixed; boundary=\"XYZ\"\r\n\r\n--XYZ\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9=\r\n!\r\n--XYZ--\r\n".to_vec(),
        b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=s1; h=from:to; bh=AAAA; b=AAAA\r\nFrom: a@b.c\r\n\r\nbody\r\n".to_vec(),
    ]
}

fn exercise(input: &[u8], x: &mut mime::Extracted) {
    let _ = x.read(input);
    let _ = (
        x.from(),
        x.subject(),
        x.to().count(),
        x.cc().count(),
        x.text().len(),
        x.html().len(),
        x.attachments().count(),
    );
    if let Ok(m) = mime::parse(input) {
        for h in m.headers().flatten() {
            let _ = (h.name, h.value);
        }
        let ct = m.content_type();
        let _ = (ct.is_multipart(), ct.param("boundary"));
        for p in m.parts() {
            let mut out = Vec::new();
            let _ = p.decode_body(&mut out);
            let (mut a, mut b) = (Vec::new(), Vec::new());
            let _ = p.filename_into(&mut out, &mut a, &mut b);
        }
    }
    let s = String::from_utf8_lossy(input);
    let _ = addr::parse(&s);
    let _ = addr::parse_list(&s).count();
    let _ = addr::is_valid_email(&s);
    let (mut o, mut sc) = (Vec::new(), addr::Scratch::default());
    let _ = addr::write_list([s.as_ref()], 4, &mut o, &mut sc);
    let _ = time::parse_rfc5322(input);
    let _ = time::parse_http_date(input);
    let mut out = Vec::new();
    let _ = codec::base64_decode(input, &mut out);
    codec::qp_decode(input, &mut out);
    let mut t = Vec::new();
    codec::words::decode_header(input, &mut out, &mut t);
    assert!(out.len() <= input.len() * 8 + 64, "output grew without bound");
    let _ = dkim::verify(input, 0, |_, _| Some("v=DKIM1; k=rsa; p=AAAA".to_owned()));
}

#[test]
fn parsers_never_panic_or_stall() {
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ iters as u64);
    let seeds = seeds();
    let mut x = mime::Extracted::new();
    let mut slowest = Duration::ZERO;
    for i in 0..iters {
        let input = if i % 5 == 0 {
            (0..rng.below(512)).map(|_| rng.next() as u8).collect()
        } else {
            let k = rng.below(seeds.len());
            mutate(&mut rng, &seeds[k])
        };
        let t = Instant::now();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exercise(&input, &mut x)));
        let dt = t.elapsed();
        slowest = slowest.max(dt);
        if r.is_err() {
            panic!("panic on input {:?}", String::from_utf8_lossy(&input));
        }
        assert!(dt < Duration::from_millis(250), "slow input ({dt:?}): {:?}", String::from_utf8_lossy(&input));
    }
    eprintln!("{iters} inputs, slowest {slowest:?}");
}

#[test]
fn pathological_sizes_stay_linear() {
    // Deep nesting, huge header counts and long lines: time must stay
    // roughly linear in input size.
    let mut x = mime::Extracted::new();
    let mut big = b"From: a@b.c\r\n".to_vec();
    for i in 0..20_000 {
        big.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    big.extend_from_slice(b"Content-Type: multipart/mixed; boundary=b\r\n\r\n");
    for _ in 0..5_000 {
        big.extend_from_slice(b"--b\r\n\r\nx\r\n");
    }
    let t = Instant::now();
    let _ = x.read(&big);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    let long = vec![b'a'; 4 << 20];
    let t = Instant::now();
    let _ = addr::parse_list(std::str::from_utf8(&long).unwrap()).count();
    let _ = x.read(&long);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}
