//! Once warm, the layers and the SMTP sender allocate nothing per message,
//! apart from what returning a connection to the pool costs.
#![cfg(feature = "smtp")]
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use mailo_send::*;
use mailo_smtp::{Config, Pool, PoolConfig, Security};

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

/// Never reached.
struct NoSender;
impl Sender for NoSender {
    async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> {
        Err(Error::NoRecipients)
    }
    async fn ping(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn layers_and_sender_allocate_nothing_after_warm_up() {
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
    kinetio::block_on(async {
        let mut cfg = Config::new("127.0.0.1", port);
        cfg.security = Security::None;
        let list = SuppressionList::new();
        list.add("gone@example.com", Reason::HardBounce);
        let smtp = SmtpSender::new(Pool::new(cfg, PoolConfig { max_messages: u32::MAX, ..PoolConfig::default() }));
        let failover = Failover::new((CatchPanic::new(smtp), NoSender));
        let limited = RateLimited::new(failover, TokenBucket::per_second(1_000_000, 10));
        let logged = Logged::new(limited, |e: &LogEntry<'_>| assert!(matches!(e.result, Some(Ok(_)))));
        let mut s = RequireOneClick::new(Suppress::new(logged, Arc::new(list)));
        let message = Outgoing {
            email: Email {
                from: "Me <me@example.com>",
                to: &["a@example.com", "Gone <GONE@example.com>"],
                cc: &["b@example.com"],
                subject: "news",
                text: b"line of text\r\n",
                html: b"<p>line of text</p>",
                headers: &[
                    ("List-Unsubscribe", "<https://example.com/u>"),
                    ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
                ],
                ..Email::default()
            },
            bcc: &["c@example.com"],
            ..Outgoing::default()
        };
        for round in 0..ROUNDS + 3 {
            if round == 3 {
                ON.with(|o| o.set(true));
            }
            assert!(s.send(&message).await.unwrap().rejected.is_empty());
        }
        ON.with(|o| o.set(false));
    });
    h.join().unwrap();
    let n = ALLOCS.load(Ordering::Relaxed);
    // `Pooled` leaves a closed client in its place when it is dropped, and
    // kinetio's BufStream allocates two 64-byte buffers even for that one.
    assert!(n <= 2 * ROUNDS, "{n} allocations in {ROUNDS} sends");
}
