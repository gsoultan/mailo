//! Steady-state sends on an open connection allocate nothing on the
//! client's thread.
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use mailo_smtp::{Client, Config, Envelope, Security};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
thread_local!(static ON: Cell<bool> = const { Cell::new(false) });

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.try_with(|o| o.get()).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.try_with(|o| o.get()).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

const ROUNDS: usize = 200;

#[test]
fn send_allocates_nothing_after_warm_up() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_nodelay(true).unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        w.write_all(b"220 t\r\n").unwrap();
        let mut line = Vec::new();
        let mut in_data = false;
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line).unwrap() == 0 {
                return;
            }
            if in_data {
                if line == b".\r\n" {
                    in_data = false;
                    w.write_all(b"250 2.0.0 queued\r\n").unwrap();
                }
                continue;
            }
            match &line[..4] {
                b"EHLO" => w.write_all(b"250-t\r\n250-PIPELINING\r\n250-SIZE 100000\r\n250 8BITMIME\r\n").unwrap(),
                b"MAIL" | b"RCPT" => w.write_all(b"250 ok\r\n").unwrap(),
                b"DATA" => {
                    in_data = true;
                    w.write_all(b"354 go\r\n").unwrap();
                }
                _ => w.write_all(b"221 bye\r\n").unwrap(),
            }
        }
    });
    let body = "Subject: x\r\n\r\n".to_owned() + &"line of text, with a .dot\r\n.leading\r\n".repeat(100);
    kinetio::block_on(async {
        let mut cfg = Config::new("localhost", port);
        cfg.security = Security::None;
        let mut c = Client::connect(&cfg).await.unwrap();
        let env = Envelope { from: "a@example.com", to: &["b@example.com", "c@example.com"] };
        for _ in 0..3 {
            c.send(&env, body.as_bytes()).await.unwrap();
        }
        ON.with(|o| o.set(true));
        for _ in 0..ROUNDS {
            let s = c.send(&env, body.as_bytes()).await.unwrap();
            assert_eq!(s.accepted, 2);
        }
        ON.with(|o| o.set(false));
        c.quit().await;
    });
    h.join().unwrap();
    let n = ALLOCS.load(Ordering::Relaxed);
    assert!(n == 0, "{n} allocations in {ROUNDS} sends");
}
