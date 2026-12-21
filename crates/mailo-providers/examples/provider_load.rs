//! Load generator: `provider_load <port> <sends> <senders>` sends through
//! SendGrid's API format to a local sink on one core, with one sender
//! (one keep-alive connection) per task.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use std::rc::Rc;
use std::time::Instant;

use mailo_providers::http::Options;
use mailo_providers::{Email, sendgrid};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port = &args[1];
    let n: usize = args[2].parse().unwrap();
    let conc: usize = args[3].parse().unwrap();
    let url = Rc::new(format!("http://127.0.0.1:{port}"));
    let html = Rc::new(format!("{:>2000}", "<p>hi</p>"));
    kinetio::block_on(async move {
        let t = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..conc {
            let (url, html) = (Rc::clone(&url), Rc::clone(&html));
            tasks.push(kinetio::spawn(async move {
                let mut s = sendgrid::Sender::with_options("k", &url, Options::default()).unwrap();
                let to = ["Ann <ann@example.com>"];
                let e = Email {
                    from: "Shop <shop@example.com>",
                    to: &to,
                    subject: "Order",
                    text: b"Hello",
                    html: html.as_bytes(),
                    ..Email::default()
                };
                for _ in 0..n / conc {
                    s.send(&e, &[]).await.unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let d = t.elapsed();
        println!("rust: {n} sends in {d:?} = {:.0}/s", n as f64 / d.as_secs_f64());
    });
}
