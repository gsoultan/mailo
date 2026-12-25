//! mailo against the Rust mail crates, on the workloads of gsmail's own
//! Go benchmarks. Run with `cargo run --release`; see README.md.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::encoding::AsDer;
use mail_auth::headers::HeaderWriter;
use mailo::{addr, codec, dkim, mime};

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(n as u64, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

#[derive(Clone, Copy)]
struct Res {
    ns: f64,
    allocs: f64,
    bytes: f64,
}

/// Median ns/op over 7 samples of about 150 ms each, after warm-up;
/// allocations per op from a separate counted pass.
fn bench<F: FnMut()>(mut f: F) -> Res {
    let t = Instant::now();
    let mut warm = 0u64;
    while t.elapsed() < Duration::from_millis(100) {
        f();
        warm += 1;
    }
    let per = t.elapsed().as_nanos() as f64 / warm as f64;
    let iters = ((20_000_000.0 / per) as u64).max(3);
    let mut samples = Vec::new();
    for _ in 0..25 {
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
    }
    samples.sort_by(f64::total_cmp);
    let n = iters.min(1000);
    let (a0, b0) = (ALLOCS.load(Ordering::Relaxed), BYTES.load(Ordering::Relaxed));
    for _ in 0..n {
        f();
    }
    let (a1, b1) = (ALLOCS.load(Ordering::Relaxed), BYTES.load(Ordering::Relaxed));
    Res { ns: samples[0], allocs: (a1 - a0) as f64 / n as f64, bytes: (b1 - b0) as f64 / n as f64 }
}

struct Row {
    group: &'static str,
    case: String,
    lib: &'static str,
    r: Res,
    note: &'static str,
}

fn headers(n: usize) -> Vec<(String, String)> {
    (0..n).map(|i| (format!("X-Custom-Header-{i:02}"), "some reasonably long header value here".to_owned())).collect()
}

fn render_cases(rows: &mut Vec<Row>, group: &'static str, case: String, nh: usize, kb: usize, competitors: bool) {
    let body = vec![b'x'; kb * 1024];
    let body_s = String::from_utf8(body.clone()).unwrap();
    let hs = headers(nh);
    let hrefs: Vec<(&str, &str)> = hs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let e = mime::Email {
        from: "Sender Name <sender@example.com>",
        to: &["a@example.com", "b@example.com"],
        cc: &["c@example.com"],
        subject: "Benchmark subject line",
        text: &body,
        headers: &hrefs,
        ..Default::default()
    };
    let mut r = mime::Renderer::new();
    let res = bench(|| {
        black_box(r.render(black_box(&e)).map(<[u8]>::len).unwrap_or(0));
    });
    rows.push(Row { group, case: case.clone(), lib: "mailo", r: res, note: "reused buffer, like gsmail WithMessage" });
    let mut r2 = mime::Renderer::new();
    let res = bench(|| {
        black_box(r2.render(black_box(&e)).map(<[u8]>::to_vec).unwrap_or_default());
    });
    rows.push(Row {
        group,
        case: case.clone(),
        lib: "mailo, owned Vec",
        r: res,
        note: "fresh Vec per message, like gsmail RenderMessage",
    });
    if !competitors {
        return;
    }
    use lettre::message::header::{ContentTransferEncoding, ContentType, HeaderName, HeaderValue};
    use lettre::message::{Message, SinglePart};
    let res = bench(|| {
        let mut b = Message::builder()
            .from("Sender Name <sender@example.com>".parse().unwrap())
            .to("a@example.com".parse().unwrap())
            .to("b@example.com".parse().unwrap())
            .cc("c@example.com".parse().unwrap())
            .subject("Benchmark subject line");
        for (n, v) in &hs {
            b = b.raw_header(HeaderValue::new(HeaderName::new_from_ascii(n.clone()).unwrap(), v.clone()));
        }
        let m = b
            .singlepart(
                SinglePart::builder()
                    .header(ContentType::TEXT_PLAIN)
                    .header(ContentTransferEncoding::Base64)
                    .body(body_s.clone()),
            )
            .unwrap();
        black_box(m.formatted());
    });
    rows.push(Row {
        group,
        case: case.clone(),
        lib: "lettre 0.11",
        r: res,
        note: "build + format: a lettre Message is built per send",
    });
    let mut out = Vec::new();
    let res = bench(|| {
        use mail_builder::mime::MimePart;
        let mut b = mail_builder::MessageBuilder::new()
            .from(("Sender Name", "sender@example.com"))
            .to(vec!["a@example.com", "b@example.com"])
            .cc("c@example.com")
            .subject("Benchmark subject line");
        for (n, v) in &hrefs {
            b = b.header(*n, mail_builder::headers::raw::Raw::new(*v));
        }
        let b = b.body(MimePart::new("text/plain; charset=utf-8", body_s.as_str()));
        out.clear();
        b.write_to(&mut out).unwrap();
        black_box(out.len());
    });
    rows.push(Row {
        group,
        case,
        lib: "mail-builder 2.0",
        r: res,
        note: "build + write into a reused Vec; picks its own transfer encoding",
    });
}

/// The `privateKey` OCTET STRING inside a PKCS#8 RSA key: its PKCS#1 form,
/// which is what lettre loads.
fn pkcs8_to_pkcs1(der: &[u8]) -> Vec<u8> {
    fn tlv(d: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = d[0];
        let (len, hdr) = if d[1] < 0x80 {
            (d[1] as usize, 2)
        } else {
            let n = (d[1] & 0x7f) as usize;
            (d[2..2 + n].iter().fold(0usize, |a, &b| a << 8 | b as usize), 2 + n)
        };
        (tag, &d[hdr..hdr + len], &d[hdr + len..])
    }
    let (_, seq, _) = tlv(der);
    let (_, _, rest) = tlv(seq);
    let (_, _, rest) = tlv(rest);
    let (tag, key, _) = tlv(rest);
    assert_eq!(tag, 0x04);
    key.to_vec()
}

fn pem(label: &str, der: &[u8]) -> String {
    // RFC 7468 strict: 64-column lines.
    let mut b = Vec::new();
    codec::base64_encode(der, &mut b);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let mut rows = Vec::new();

    render_cases(&mut rows, "Render", "4 KB body, no custom headers".into(), 0, 4, true);
    if !quick {
        for n in [0, 4, 8, 16, 32, 64] {
            render_cases(&mut rows, "Render, header scaling (1 KB body)", format!("{n} headers"), n, 1, n == 64);
        }
        for kb in [1, 16, 256] {
            render_cases(&mut rows, "Render, body scaling (4 headers)", format!("{kb} KB body"), 4, kb, true);
        }
    }

    // gsmail BenchmarkRenderMessageParallel: 4 headers, 4 KB, 4 threads.
    {
        let ops = AtomicU64::new(0);
        let dur = Duration::from_secs(1);
        let t = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..4 {
                let ops = &ops;
                s.spawn(move || {
                    let body = vec![b'x'; 4096];
                    let hs = headers(4);
                    let hrefs: Vec<(&str, &str)> = hs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
                    let e = mime::Email {
                        from: "Sender Name <sender@example.com>",
                        to: &["a@example.com", "b@example.com"],
                        cc: &["c@example.com"],
                        subject: "Benchmark subject line",
                        text: &body,
                        headers: &hrefs,
                        ..Default::default()
                    };
                    let mut r = mime::Renderer::new();
                    let start = Instant::now();
                    let mut n = 0u64;
                    while start.elapsed() < dur {
                        for _ in 0..64 {
                            black_box(r.render(black_box(&e)).map(<[u8]>::len).unwrap_or(0));
                        }
                        n += 64;
                    }
                    ops.fetch_add(n, Ordering::Relaxed);
                });
            }
        });
        let ns = t.elapsed().as_nanos() as f64 / ops.load(Ordering::Relaxed) as f64;
        rows.push(Row {
            group: "Render, 4 threads",
            case: "4 KB body, 4 headers".into(),
            lib: "mailo",
            r: Res { ns, allocs: 0.0, bytes: 0.0 },
            note: "wall time / total messages, one Renderer per thread",
        });
    }

    // gsmail BenchmarkFormatAddresses
    {
        let list = ["Alice <a@example.com>", "b@example.com", "Carol Smith <c@example.com>"];
        let (mut out, mut sc) = (Vec::new(), addr::Scratch::default());
        let res = bench(|| {
            out.clear();
            black_box(addr::write_list(black_box(list), 4, &mut out, &mut sc));
        });
        rows.push(Row { group: "Addresses", case: "format 3 addresses".into(), lib: "mailo", r: res, note: "" });
    }

    // gsmail BenchmarkWriteMIMEBase64
    {
        let data = vec![b'x'; 64 * 1024];
        let mut out = Vec::new();
        let res = bench(|| {
            out.clear();
            codec::base64_encode_mime(black_box(&data), &mut out);
            black_box(out.len());
        });
        rows.push(Row {
            group: "Base64, MIME-wrapped",
            case: "64 KB".into(),
            lib: "mailo",
            r: res,
            note: "AVX-512 VBMI here; AVX2, SSSE3 or NEON elsewhere",
        });
    }

    // gsmail BenchmarkParseRawEmail / BenchmarkParseRawEmailMultipart
    let simple = b"From: sender@example.com\r\nTo: receiver1@example.com, receiver2@example.com\r\nSubject: Test Subject\r\n\r\nHello World!".to_vec();
    let multipart = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/data/gsmail_multipart.eml")).unwrap();
    for (case, raw) in [("simple", &simple), ("multipart, 2 attachments", &multipart)] {
        let mut x = mime::Extracted::new();
        let res = bench(|| {
            x.read(black_box(raw)).unwrap();
            black_box((
                x.from().len(),
                x.subject().len(),
                x.to().count(),
                x.text().len(),
                x.attachments().map(|a| a.data.len()).sum::<usize>(),
            ));
        });
        rows.push(Row {
            group: "Parse",
            case: case.into(),
            lib: "mailo",
            r: res,
            note: "decodes every field and attachment",
        });
        let parser = mail_parser::MessageParser::default();
        let res = bench(|| {
            let m = parser.parse(black_box(raw.as_slice())).unwrap();
            let to = m.to().map(|a| a.iter().count()).unwrap_or(0);
            black_box((
                m.from().map(|f| f.iter().count()),
                m.subject().map(str::len),
                to,
                m.body_text(0).map(|t| t.len()),
                m.attachments().map(|a| a.decoded().len()).sum::<usize>(),
            ));
        });
        rows.push(Row { group: "Parse", case: case.into(), lib: "mail-parser 1.0", r: res, note: "same fields read" });
    }

    // gsmail BenchmarkSignDKIM100KB
    let raw = {
        let mut m = b"From: a@example.com\r\nTo: b@example.net\r\nSubject: x\r\n\r\n".to_vec();
        for _ in 0..(100 << 10) / 42 {
            m.extend_from_slice(b"hello world, this is a line of body text\r\n");
        }
        m
    };
    let rsa = aws_lc_rs::signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let rsa_pkcs8 = rsa.as_der().unwrap().as_ref().to_vec();
    let ed_pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec();
    let now = 1_797_596_436;
    {
        let key = dkim::PrivateKey::from_pkcs8_der(&rsa_pkcs8).unwrap();
        let mut s = dkim::Signer::new(key, dkim::Options::new("example.com", "s1"));
        let mut out = Vec::new();
        let res = bench(|| {
            out.clear();
            s.sign_into(black_box(&raw), now, &mut out).unwrap();
            black_box(out.len());
        });
        rows.push(Row {
            group: "DKIM sign, 100 KB",
            case: "RSA-2048".into(),
            lib: "mailo",
            r: res,
            note: "aws-lc; output = signature + message",
        });

        #[allow(deprecated)]
        let k = mail_auth::crypto::RsaKey::<mail_auth::crypto::Sha256>::from_pkcs8_der(&rsa_pkcs8).unwrap();
        let signer = mail_auth::dkim::DkimSigner::from_key(k)
            .domain("example.com")
            .selector("s1")
            .headers(["From", "To", "Subject"]);
        let mut out2 = Vec::new();
        let res = bench(|| {
            let sig = signer.sign(black_box(&raw)).unwrap();
            out2.clear();
            out2.extend_from_slice(sig.to_header().as_bytes());
            out2.extend_from_slice(&raw);
            black_box(out2.len());
        });
        rows.push(Row {
            group: "DKIM sign, 100 KB",
            case: "RSA-2048".into(),
            lib: "mail-auth 0.17",
            r: res,
            note: "aws-lc",
        });

        let pkcs1 = pem("RSA PRIVATE KEY", &pkcs8_to_pkcs1(&rsa_pkcs8));
        let lk = lettre::message::dkim::DkimSigningKey::new(&pkcs1, lettre::message::dkim::DkimSigningAlgorithm::Rsa)
            .unwrap();
        let cfg = lettre::message::dkim::DkimConfig::default_config("s1".into(), "example.com".into(), lk);
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body = String::from_utf8(raw[split..].to_vec()).unwrap();
        let base = lettre::Message::builder()
            .from("a@example.com".parse().unwrap())
            .to("b@example.net".parse().unwrap())
            .subject("x")
            .header(lettre::message::header::ContentTransferEncoding::SevenBit)
            .body(body)
            .unwrap();
        let res = bench(|| {
            let mut m = base.clone();
            m.sign(&cfg);
            black_box(m.formatted().len());
        });
        rows.push(Row {
            group: "DKIM sign, 100 KB",
            case: "RSA-2048".into(),
            lib: "lettre 0.11",
            r: res,
            note: "RustCrypto rsa; includes Message clone + format",
        });
    }
    {
        let key = dkim::PrivateKey::from_pkcs8_der(&ed_pkcs8).unwrap();
        let mut s = dkim::Signer::new(key, dkim::Options::new("example.com", "s1"));
        let mut out = Vec::new();
        let res = bench(|| {
            out.clear();
            s.sign_into(black_box(&raw), now, &mut out).unwrap();
            black_box(out.len());
        });
        rows.push(Row { group: "DKIM sign, 100 KB", case: "Ed25519".into(), lib: "mailo", r: res, note: "RFC 8463" });
        let k = mail_auth::crypto::Ed25519Key::from_pkcs8_maybe_unchecked_der(&ed_pkcs8).unwrap();
        let signer = mail_auth::dkim::DkimSigner::from_key(k)
            .domain("example.com")
            .selector("s1")
            .headers(["From", "To", "Subject"]);
        let mut out2 = Vec::new();
        let res = bench(|| {
            let sig = signer.sign(black_box(&raw)).unwrap();
            out2.clear();
            out2.extend_from_slice(sig.to_header().as_bytes());
            out2.extend_from_slice(&raw);
            black_box(out2.len());
        });
        rows.push(Row { group: "DKIM sign, 100 KB", case: "Ed25519".into(), lib: "mail-auth 0.17", r: res, note: "" });
    }

    // What the hardware and the crypto library need at the very least, so
    // the rows above can be read against it.
    {
        let src = vec![b'x'; 360_000];
        let mut dst = vec![0u8; 360_000];
        for (case, body) in
            [("copy the output of a 64 KB encode", 64 << 10), ("copy a rendered 256 KB body", 256 << 10)]
        {
            let n = codec::base64_mime_len(body);
            let res = bench(|| {
                dst[..n].copy_from_slice(black_box(&src[..n]));
                black_box(&dst);
            });
            rows.push(Row { group: "Floor", case: case.into(), lib: "memcpy", r: res, note: "" });
        }
        use aws_lc_rs::{digest, signature as sig};
        let res = bench(|| {
            black_box(digest::digest(&digest::SHA256, black_box(&raw)));
        });
        rows.push(Row { group: "Floor", case: "SHA-256 of 100 KB".into(), lib: "aws-lc", r: res, note: "" });
        let hash = digest::digest(&digest::SHA256, &raw);
        let mut out = vec![0u8; 256];
        let res = bench(|| {
            rsa.sign_digest(&sig::RSA_PKCS1_SHA256, black_box(&hash), &mut out).unwrap();
        });
        rows.push(Row { group: "Floor", case: "one RSA-2048 signature".into(), lib: "aws-lc", r: res, note: "" });
    }

    for r in &rows {
        println!("{}\t{}\t{}\t{:.1}\t{:.2}\t{:.0}\t{}", r.group, r.case, r.lib, r.r.ns, r.r.allocs, r.r.bytes, r.note);
    }
}
