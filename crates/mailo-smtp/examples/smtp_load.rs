//! Load generator: `cargo run --release --example smtp_load -- PORT CONNS SECONDS [pipelined|chunking]`.
//! Each connection sends messages back to back; prints messages per second.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn reply(r: &mut BufReader<TcpStream>, line: &mut String) -> u16 {
    loop {
        line.clear();
        if r.read_line(line).unwrap() == 0 {
            panic!("closed");
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return line[..3].parse().unwrap();
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = a[0].parse().unwrap();
    let conns: usize = a[1].parse().unwrap();
    let secs: u64 = a[2].parse().unwrap();
    let mode = a.get(3).cloned().unwrap_or_default();
    let pipelined = mode == "pipelined";
    let chunking = mode == "chunking";
    let body = "From: a@example.com\r\nTo: b@example.com\r\nSubject: load\r\n\r\n".to_owned()
        + &"The quick brown fox jumps over the lazy dog, again and again.\r\n".repeat(32);
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let hs: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done, body) = (Arc::clone(&stop), Arc::clone(&done), body.clone());
            std::thread::spawn(move || {
                let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_nodelay(true).unwrap();
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let mut l = String::new();
                assert_eq!(reply(&mut r, &mut l), 220);
                w.write_all(b"EHLO load\r\n").unwrap();
                assert_eq!(reply(&mut r, &mut l), 250);
                let mut chunk =
                    format!("MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nBDAT {} LAST\r\n", body.len())
                        .into_bytes();
                chunk.extend_from_slice(body.as_bytes());
                let dotted = body.clone() + ".\r\n";
                while !stop.load(Ordering::Relaxed) {
                    if chunking {
                        w.write_all(&chunk).unwrap();
                        assert_eq!(reply(&mut r, &mut l), 250);
                        assert_eq!(reply(&mut r, &mut l), 250);
                        assert_eq!(reply(&mut r, &mut l), 250);
                        done.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if pipelined {
                        w.write_all(b"MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n").unwrap();
                        assert_eq!(reply(&mut r, &mut l), 250);
                        assert_eq!(reply(&mut r, &mut l), 250);
                    } else {
                        w.write_all(b"MAIL FROM:<a@example.com>\r\n").unwrap();
                        assert_eq!(reply(&mut r, &mut l), 250);
                        w.write_all(b"RCPT TO:<b@example.com>\r\n").unwrap();
                        assert_eq!(reply(&mut r, &mut l), 250);
                        w.write_all(b"DATA\r\n").unwrap();
                    }
                    assert_eq!(reply(&mut r, &mut l), 354);
                    w.write_all(dotted.as_bytes()).unwrap();
                    assert_eq!(reply(&mut r, &mut l), 250);
                    done.fetch_add(1, Ordering::Relaxed);
                }
                let _ = w.write_all(b"QUIT\r\n");
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    for h in hs {
        h.join().unwrap();
    }
    let n = done.load(Ordering::Relaxed);
    println!(
        "{} msgs in {:.2}s = {:.0} msg/s",
        n,
        start.elapsed().as_secs_f64(),
        n as f64 / start.elapsed().as_secs_f64()
    );
}
