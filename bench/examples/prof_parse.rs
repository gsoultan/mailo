//! Profiling driver: parse the simple message repeatedly.
use mailo::mime;
fn main() {
    let simple = b"From: sender@example.com\r\nTo: receiver1@example.com, receiver2@example.com\r\nSubject: Test Subject\r\n\r\nHello World!";
    let mut x = mime::Extracted::new();
    let mut n = 0;
    for _ in 0..100000 {
        x.read(simple).unwrap();
        n += x.subject().len();
    }
    println!("{n}");
}
