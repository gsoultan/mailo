//! Steady-state commands on an open session allocate nothing on the
//! client's thread: STAT, UIDL, pipelined RETR of whole messages, DELE,
//! NOOP.
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use mailo_pop3::{Client, Config, Credentials, Message, Security};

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
fn commands_allocate_nothing_after_warm_up() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let body = "Subject: x\r\n\r\n".to_owned() + &"line of text\r\n..dotted\r\n".repeat(200);
    let h = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_nodelay(true).unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        w.write_all(b"+OK hi\r\n").unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).unwrap() == 0 {
                return;
            }
            let cmd = line.trim_end();
            let out = if cmd == "CAPA" {
                "+OK\r\nUSER\r\nUIDL\r\nPIPELINING\r\n.\r\n".to_owned()
            } else if cmd == "STAT" {
                "+OK 3 9000\r\n".to_owned()
            } else if cmd == "UIDL" {
                "+OK\r\n1 aaa\r\n2 bbb\r\n3 ccc\r\n.\r\n".to_owned()
            } else if cmd.starts_with("RETR") {
                format!("+OK\r\n{body}.\r\n")
            } else {
                "+OK\r\n".to_owned()
            };
            w.write_all(out.as_bytes()).unwrap();
        }
    });
    kinetio::block_on(async {
        let mut cfg = Config::new("localhost", port, Credentials::Password { user: "u".into(), pass: "p".into() });
        cfg.security = Security::None;
        cfg.allow_plaintext_auth = true;
        let mut c = Client::connect(&cfg).await.unwrap();
        let mut bytes = 0usize;
        let mut uids = 0usize;
        for round in 0..ROUNDS + 3 {
            if round == 3 {
                ON.with(|o| o.set(true));
            }
            assert_eq!(c.stat().await.unwrap().0, 3);
            c.uidl(|_, u| uids += u.len()).await.unwrap();
            c.retr_many(&[1, 2, 3], |_, m| {
                if let Message::Body(b) = m {
                    bytes += b.len();
                }
            })
            .await
            .unwrap();
            assert_eq!(c.dele_many(&[1, 2, 3]).await.unwrap(), 3);
            c.rset().await.unwrap();
            c.noop().await.unwrap();
        }
        ON.with(|o| o.set(false));
        assert!(bytes > 0 && uids > 0);
        c.quit().await.unwrap();
    });
    h.join().unwrap();
    let n = ALLOCS.load(Ordering::Relaxed);
    assert!(n == 0, "{n} allocations in {ROUNDS} rounds");
}
