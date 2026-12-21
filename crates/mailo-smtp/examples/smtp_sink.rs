//! A submission server that accepts every message and drops it, one per
//! core, for load tests: `cargo run --release --example smtp_sink -- 2525 [cores]`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::rc::Rc;

use kinetio::net::TcpListener;
use kinetio::sync::CancellationToken;
use mailo_smtp::server::proto::MailArgs;
use mailo_smtp::server::{Config, Handler, Info, Peer, Response, Server, Session};

struct Sink;
struct Drop;

impl Handler for Sink {
    type Session = Drop;
    fn open(&self, _p: &Peer) -> Result<Drop, Response> {
        Ok(Drop)
    }
}

impl Session for Drop {
    async fn mail(&mut self, _i: &Info<'_>, _f: &str, _a: &MailArgs) -> Result<(), Response> {
        Ok(())
    }
    async fn rcpt(&mut self, _i: &Info<'_>, _t: &str) -> Result<(), Response> {
        Ok(())
    }
    async fn data(&mut self, _i: &Info<'_>, _m: &[u8]) -> Result<Option<Response>, Response> {
        Ok(None)
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|p| p.parse().ok()).unwrap_or(2525);
    let cores: usize = args.next().and_then(|p| p.parse().ok()).unwrap_or(1);
    let threads: Vec<_> = (0..cores)
        .map(|_| {
            std::thread::spawn(move || {
                kinetio::block_on(async move {
                    let mut cfg = Config::new("sink");
                    cfg.require_auth = false;
                    let srv = Server::new(cfg, Sink).unwrap();
                    let l = TcpListener::bind_reuseport(("127.0.0.1", port)).unwrap();
                    Rc::clone(&srv).serve(l, CancellationToken::new()).await.unwrap();
                });
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
}
