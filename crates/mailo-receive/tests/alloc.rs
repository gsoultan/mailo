//! Once warm, reading mail into the same batch allocates nothing.
#![cfg(feature = "imap")]
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use mailo_receive::{Batch, ImapReceiver, Receiver, Search, imap};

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
fn reading_allocates_nothing_after_warm_up() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let body = "From: A <a@b.c>\r\nTo: d@e.f\r\nSubject: =?utf-8?q?x=C3=A9?=\r\nContent-Type: text/plain\r\n\r\n"
        .to_owned()
        + &"line of text\r\n".repeat(200);
    let h = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_nodelay(true).unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        w.write_all(b"* PREAUTH [CAPABILITY IMAP4rev1 UIDPLUS] hi\r\n").unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).unwrap() == 0 {
                return;
            }
            let (tag, rest) = line.trim_end().split_once(' ').unwrap();
            let out = if rest.starts_with("UID SEARCH") {
                format!("* SEARCH 1 2 3\r\n{tag} OK\r\n")
            } else if rest.starts_with("EXAMINE") || rest.starts_with("SELECT") {
                format!("* 3 EXISTS\r\n* OK [UIDVALIDITY 1] x\r\n{tag} OK\r\n")
            } else if rest.contains("FETCH") && !rest.contains("BODY") {
                let o: String = (1..=3)
                    .map(|n| format!("* {n} FETCH (UID {n} FLAGS (\\Seen) RFC822.SIZE {})\r\n", body.len()))
                    .collect();
                o + &format!("{tag} OK\r\n")
            } else if rest.starts_with("UID FETCH") {
                let mut o = String::new();
                for (i, uid) in [1, 2, 3].iter().enumerate() {
                    o += &format!(
                        "* {} FETCH (UID {uid} FLAGS (\\Seen) RFC822.SIZE {} BODY[] {{{}}}\r\n{body})\r\n",
                        i + 1,
                        body.len(),
                        body.len()
                    );
                }
                o + &format!("{tag} OK\r\n")
            } else if rest.starts_with("LOGOUT") {
                format!("* BYE\r\n{tag} OK\r\n")
            } else {
                format!("{tag} OK\r\n")
            };
            w.write_all(out.as_bytes()).unwrap();
        }
    });
    kinetio::block_on(async {
        let mut cfg = imap::Config::new("localhost", port);
        cfg.security = imap::Security::None;
        let mut r = ImapReceiver::new(cfg);
        let mut mail = Batch::new();
        let what = Search { from: Some("a@b.c"), unseen: true, ..Search::default() };
        for round in 0..ROUNDS + 3 {
            if round == 3 {
                ON.with(|o| o.set(true));
            }
            r.receive(5, &mut mail).await.unwrap();
            assert!(mail.len() == 3 && mail.iter().all(|m| m.content().unwrap().subject() == "x\u{e9}"));
            r.search(&what, 2, &mut mail).await.unwrap();
            assert_eq!(mail.len(), 2);
            r.mark_seen(mail.uids()).await.unwrap();
        }
        ON.with(|o| o.set(false));
        r.close().await;
    });
    h.join().unwrap();
    let n = ALLOCS.load(Ordering::Relaxed);
    assert!(n == 0, "{n} allocations in {ROUNDS} rounds");
}
