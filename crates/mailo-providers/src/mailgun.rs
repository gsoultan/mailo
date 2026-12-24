//! Mailgun (`POST /v3/{domain}/messages`, multipart form), the port of
//! gsmail's `mailgun` package.

use crate::http::{self, push_header};
use crate::{Core, Email, Error, RetryConfig, custom_headers};

/// Sends through Mailgun. Keep one per core; it reuses its connection
/// and buffers.
#[derive(Debug)]
pub struct Sender {
    core: Core,
    /// `Authorization` and `Content-Type` lines.
    headers: Vec<u8>,
    send_path: Vec<u8>,
    ping_path: Vec<u8>,
    boundary: [u8; 32],
}

impl Sender {
    /// A sender for `domain` on `https://api.mailgun.net/v3` (use
    /// [`Sender::with_options`] with `https://api.eu.mailgun.net/v3` for the
    /// EU region).
    pub fn new(domain: &str, api_key: &str) -> Result<Sender, Error> {
        Sender::with_options(domain, api_key, "https://api.mailgun.net/v3", http::Options::default())
    }

    /// A sender for another base URL and HTTP settings.
    pub fn with_options(domain: &str, api_key: &str, base_url: &str, opts: http::Options) -> Result<Sender, Error> {
        if domain.is_empty() || !domain.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.') {
            return Err(Error::Invalid("mailgun: invalid sending domain"));
        }
        let mut boundary = [0u8; 32];
        let mut rnd = [0u8; 16];
        aws_lc_rs::rand::fill(&mut rnd).map_err(|_| Error::Invalid("no random numbers"))?;
        for (i, b) in rnd.iter().enumerate() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            if let Some(d) = boundary.get_mut(i * 2..i * 2 + 2) {
                d.copy_from_slice(&[
                    HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
                    HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
                ]);
            }
        }
        let mut headers = Vec::new();
        let mut cred = b"api:".to_vec();
        cred.extend_from_slice(api_key.as_bytes());
        let mut v = b"Basic ".to_vec();
        mailo_codec::base64_encode(&cred, &mut v);
        mailo_smtp::proto::wipe(&mut cred);
        push_header(&mut headers, "Authorization", &v)?;
        mailo_smtp::proto::wipe(&mut v);
        let mut ct = b"multipart/form-data; boundary=".to_vec();
        ct.extend_from_slice(&boundary);
        push_header(&mut headers, "Content-Type", &ct)?;
        Ok(Sender {
            core: Core::new(base_url, opts)?,
            headers,
            send_path: [b"/", domain.as_bytes(), b"/messages"].concat(),
            ping_path: [b"/domains/", domain.as_bytes()].concat(),
            boundary,
        })
    }

    /// Change the retry policy.
    pub fn set_retry(&mut self, retry: RetryConfig) {
        self.core.retry = retry;
    }

    /// The multipart boundary this sender uses.
    pub fn boundary(&self) -> &str {
        core::str::from_utf8(&self.boundary).unwrap_or("")
    }

    /// Build the request body for `e` without sending it.
    pub fn build(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<&[u8], Error> {
        let c = &mut self.core;
        let mut f = Form { out: &mut c.body, boundary: &self.boundary };
        build(e, bcc, &mut f, &mut c.scratch, &mut c.scratch2, &mut c.scratch3)?;
        Ok(&c.body)
    }

    /// Send `e` to its To and Cc recipients and to `bcc`. Expects 2xx.
    pub async fn send(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<(), Error> {
        self.build(e, bcc)?;
        let headers: [&[u8]; 1] = [&self.headers];
        let path: [&[u8]; 1] = [&self.send_path];
        self.core.call("mailgun", "POST", &path, &headers, |s| (200..300).contains(&s)).await
    }

    /// Check the key and domain work (`GET /v3/domains/{domain}`,
    /// expecting 200).
    pub async fn ping(&mut self) -> Result<(), Error> {
        // Only the Authorization line: the body is empty.
        let auth_end = self.headers.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
        let headers: [&[u8]; 1] = [self.headers.get(..auth_end).unwrap_or_default()];
        let path: [&[u8]; 1] = [&self.ping_path];
        self.core.call("mailgun ping", "GET", &path, &headers, |s| s == 200).await
    }
}

/// A multipart/form-data body being written.
struct Form<'a> {
    out: &'a mut Vec<u8>,
    boundary: &'a [u8],
}

impl Form<'_> {
    fn open(&mut self, name: &[u8]) {
        self.out.extend_from_slice(b"--");
        self.out.extend_from_slice(self.boundary);
        self.out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        quoted(self.out, name);
        self.out.push(b'"');
    }

    fn field(&mut self, name: &[u8], value: &[u8]) {
        self.open(name);
        self.out.extend_from_slice(b"\r\n\r\n");
        self.out.extend_from_slice(value);
        self.out.extend_from_slice(b"\r\n");
    }

    fn file(&mut self, name: &[u8], filename: &str, content_type: &str, data: &[u8]) {
        self.open(name);
        self.out.extend_from_slice(b"; filename=\"");
        quoted(self.out, filename.as_bytes());
        self.out.extend_from_slice(b"\"\r\nContent-Type: ");
        let ok = !content_type.is_empty()
            && content_type.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
            && content_type.contains('/');
        self.out.extend_from_slice(if ok { content_type.as_bytes() } else { b"application/octet-stream" });
        self.out.extend_from_slice(b"\r\n\r\n");
        self.out.extend_from_slice(data);
        self.out.extend_from_slice(b"\r\n");
    }

    fn close(&mut self) {
        self.out.extend_from_slice(b"--");
        self.out.extend_from_slice(self.boundary);
        self.out.extend_from_slice(b"--\r\n");
    }
}

/// A name or file name inside a quoted parameter, encoded as the HTML
/// form standard does: `"` and line breaks percent-encoded.
fn quoted(out: &mut Vec<u8>, v: &[u8]) {
    for &c in v {
        match c {
            b'"' => out.extend_from_slice(b"%22"),
            b'\r' => out.extend_from_slice(b"%0D"),
            b'\n' => out.extend_from_slice(b"%0A"),
            _ => out.push(c),
        }
    }
}

fn build(
    e: &Email<'_>,
    bcc: &[&str],
    f: &mut Form<'_>,
    s0: &mut Vec<u8>,
    s1: &mut Vec<u8>,
    s2: &mut Vec<u8>,
) -> Result<(), Error> {
    crate::check(e)?;
    crate::has_recipients(e, bcc)?;
    // A part whose content holds the boundary would end the form early.
    let b = f.boundary;
    let holds = |d: &[u8]| mailo_codec::find(b, d).is_some();
    if holds(e.text) || holds(e.html) || e.attachments.iter().any(|a| holds(a.data)) {
        return Err(Error::Invalid("mailgun: message content contains the form boundary"));
    }
    f.out.clear();
    let mut addr = |f: &mut Form<'_>, name: &[u8], a: &str| {
        s0.clear();
        if mailo_addr::format_into(a, s0, s1, s2).is_ok() {
            f.field(name, s0);
        }
    };
    addr(f, b"from", e.from);
    for a in e.to {
        addr(f, b"to", a);
    }
    for a in e.cc {
        addr(f, b"cc", a);
    }
    for a in bcc {
        addr(f, b"bcc", a);
    }
    f.field(b"subject", e.subject.as_bytes());
    if !e.reply_to.is_empty() {
        addr(f, b"h:Reply-To", e.reply_to);
    }
    custom_headers(e, s0, |name, value| {
        s1.clear();
        s1.extend_from_slice(b"h:");
        s1.extend_from_slice(name.as_bytes());
        f.field(s1, value);
        Ok(())
    })?;
    if !e.text.is_empty() {
        f.field(b"text", e.text);
    }
    if !e.html.is_empty() {
        f.field(b"html", e.html);
    }
    for a in e.attachments {
        let name: &[u8] = if a.content_id.is_empty() { b"attachment" } else { b"inline" };
        f.file(name, a.filename, a.content_type, a.data);
    }
    f.close();
    Ok(())
}
