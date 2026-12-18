//! Profiling driver: render a 64-header message repeatedly.
use mailo::mime;
fn main() {
    let hs: Vec<(String, String)> = (0..std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(64))
        .map(|i| (format!("X-Custom-Header-{i:02}"), "some reasonably long header value here".to_string()))
        .collect();
    let hr: Vec<(&str, &str)> = hs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let body = vec![b'x'; 1024];
    let e = mime::Email {
        from: "Sender Name <sender@example.com>",
        to: &["a@example.com", "b@example.com"],
        cc: &["c@example.com"],
        subject: "Benchmark subject line",
        text: &body,
        headers: &hr,
        ..Default::default()
    };
    let mut r = mime::Renderer::new();
    let mut n = 0;
    for _ in 0..20000 {
        n += r.render(&e).map(<[u8]>::len).unwrap_or(0);
    }
    println!("{n}");
}
