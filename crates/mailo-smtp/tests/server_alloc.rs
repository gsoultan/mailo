//! Once a connection is warm, the server allocates nothing per message:
//! envelope, pipelined replies, DATA decoding and the session calls.
#![allow(unsafe_code)] // the counting allocator only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use kinetio::net::TcpListener;
use kinetio::sync::CancellationToken;
use mailo_smtp::server::proto::MailArgs;
use mailo_smtp::server::{self, Handler, Info, Peer, Response, Session};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ON: AtomicBool = AtomicBool::new(false);
thread_local!(static SERVER: Cell<bool> = const { Cell::new(false) });

fn counted() -> bool {
    ON.load(Ordering::Relaxed) && SERVER.try_with(Cell::get).unwrap_or(false)
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if counted() {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if counted() {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

struct Sink;
struct Count(Rc<Cell<usize>>);

thread_local!(static BYTES: Rc<Cell<usize>> = Rc::new(Cell::new(0)));

impl Handler for Sink {
    type Session = Count;
    fn open(&self, _p: &Peer) -> Result<Count, Response> {
        Ok(Count(BYTES.with(Rc::clone)))
    }
}

impl Session for Count {
    async fn mail(&mut self, _i: &Info<'_>, _f: &str, _a: &MailArgs) -> Result<(), Response> {
        Ok(())
    }
    async fn rcpt(&mut self, _i: &Info<'_>, to: &str) -> Result<(), Response> {
        if to.starts_with("nobody@") { Err(Response::NO_MAILBOX) } else { Ok(()) }
    }
    async fn data(&mut self, _i: &Info<'_>, m: &[u8]) -> Result<Option<Response>, Response> {
        self.0.set(self.0.get() + m.len());
        Ok(None)
    }
}

const ROUNDS: usize = 300;

#[test]
fn server_allocates_nothing_per_message_after_warm_up() {
    let (ptx, prx) = mpsc::channel();
    let server = thread::spawn(move || {
        SERVER.with(|s| s.set(true));
        kinetio::block_on(async move {
            let mut cfg = server::Config::new("mx.test");
            cfg.require_auth = false;
            cfg.prefer_ring = false;
            let srv = server::Server::new(cfg, Sink).unwrap();
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            ptx.send(l.local_addr().unwrap().port()).unwrap();
            let (tcp, addr) = l.accept().await.unwrap();
            let stop = CancellationToken::new();
            srv.handle(kinetio::io::PollStream::new(tcp), Some(addr), &stop).await;
            assert_eq!(srv.stats().messages as usize, 2 * ROUNDS + 5);
        });
    });
    let port = prx.recv().unwrap();
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_nodelay(true).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let mut read_reply = |r: &mut BufReader<TcpStream>| loop {
        line.clear();
        r.read_line(&mut line).unwrap();
        if line.as_bytes().get(3) != Some(&b'-') {
            return line[..3].to_owned();
        }
    };
    assert_eq!(read_reply(&mut r), "220");
    w.write_all(b"EHLO c\r\n").unwrap();
    assert_eq!(read_reply(&mut r), "250");
    let body = "Subject: x\r\n\r\n".to_owned() + &"line of text, with a .dot\r\n.leading\r\n".repeat(100) + ".\r\n";
    let batch = b"MAIL FROM:<a@example.com> SIZE=5000 BODY=8BITMIME\r\nRCPT TO:<b@example.com>\r\nRCPT TO:<nobody@example.com>\r\nRCPT TO:<c@example.com>\r\nDATA\r\n";
    let mut send = |w: &mut TcpStream, r: &mut BufReader<TcpStream>| {
        w.write_all(batch).unwrap();
        assert_eq!(read_reply(r), "250");
        assert_eq!(read_reply(r), "250");
        assert_eq!(read_reply(r), "550");
        assert_eq!(read_reply(r), "250");
        assert_eq!(read_reply(r), "354");
        w.write_all(body.as_bytes()).unwrap();
        assert_eq!(read_reply(r), "250");
    };
    for _ in 0..5 {
        send(&mut w, &mut r);
    }
    ON.store(true, Ordering::SeqCst);
    for _ in 0..ROUNDS {
        send(&mut w, &mut r);
    }
    // The same with BDAT: one write and one batch of replies per message.
    let raw = body.strip_suffix(".\r\n").unwrap();
    let mut chunk = format!(
        "MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nRCPT TO:<nobody@example.com>\r\nBDAT {} LAST\r\n",
        raw.len()
    )
    .into_bytes();
    chunk.extend_from_slice(raw.as_bytes());
    for _ in 0..ROUNDS {
        w.write_all(&chunk).unwrap();
        for want in ["250", "250", "550", "250"] {
            assert_eq!(read_reply(&mut r), want);
        }
    }
    ON.store(false, Ordering::SeqCst);
    w.write_all(b"QUIT\r\n").unwrap();
    server.join().unwrap();
    let n = ALLOCS.load(Ordering::Relaxed);
    assert!(n == 0, "{n} allocations in {ROUNDS} messages");
}
