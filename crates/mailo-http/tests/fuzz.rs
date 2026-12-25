//! Hostile HTTP responses: mutations of real ones, sent by a loopback
//! server that then closes. The client must return (an error or not)
//! within its time limit and never panic. Set `MAILO_FUZZ_ITERS` to run
//! longer.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use mailo_http::{Endpoint, HttpClient, Options, Request};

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
    b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok",
    b"HTTP/1.1 500 Oops\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nfail\r\n0\r\nT: 1\r\n\r\n",
    b"HTTP/1.1 429 Slow\r\nRetry-After: Wed, 21 Oct 2035 07:28:00 GMT\r\nConnection: close\r\n\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.0 404 Not Found\r\n\r\nbody to the end",
];
const DICT: &[&[u8]] =
    &[b"\r\n", b"\n", b":", b" ", b"0", b"ffffffffffffffff", b"Content-Length: 99999999999\r\n", b"chunked", b"\xff"];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(3) {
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
fn client_survives_broken_responses() {
    let iters = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000usize) / 10;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let Ok(resp) = rx.recv() else { return };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(&resp);
        }
    });
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let opts = Options { timeout: Duration::from_millis(500), ..Options::default() };
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    kinetio::block_on(async {
        for _ in 0..iters.max(50) {
            let seed = SEEDS[rng.below(SEEDS.len())];
            tx.send(mutate(&mut rng, seed)).unwrap();
            // A fresh client each time, so each response gets its own
            // connection.
            let mut c = HttpClient::new(ep.clone(), opts.clone());
            let req = Request { method: "POST", path: &[b"/x"], query: b"q=1", headers: &[], body: b"{}" };
            let t = std::time::Instant::now();
            let _ = c.request(&req).await;
            assert!(t.elapsed() < Duration::from_secs(2));
        }
    });
}
