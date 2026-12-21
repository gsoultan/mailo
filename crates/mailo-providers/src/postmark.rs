//! Postmark (`POST /email`), the port of gsmail's `postmark` package.

use crate::http::{self, push_header};
use crate::{Core, Email, Error, RetryConfig, custom_headers, json};

/// Sends through Postmark. Keep one per core; it reuses its connection
/// and buffers.
#[derive(Debug)]
pub struct Sender {
    core: Core,
    auth: Vec<u8>,
    stream: String,
}

impl Sender {
    /// A sender for `https://api.postmarkapp.com` with a server token.
    pub fn new(server_token: &str) -> Result<Sender, Error> {
        Sender::with_options(server_token, "https://api.postmarkapp.com", http::Options::default())
    }

    /// A sender for another base URL and HTTP settings.
    pub fn with_options(server_token: &str, base_url: &str, opts: http::Options) -> Result<Sender, Error> {
        let mut auth = Vec::new();
        push_header(&mut auth, "Accept", b"application/json")?;
        push_header(&mut auth, "X-Postmark-Server-Token", server_token.as_bytes())?;
        Ok(Sender { core: Core::new(base_url, opts)?, auth, stream: String::new() })
    }

    /// The message stream to send on (`outbound`, `broadcast`, ...);
    /// empty for the server's default.
    pub fn set_message_stream(&mut self, stream: &str) {
        stream.clone_into(&mut self.stream);
    }

    /// Change the retry policy.
    pub fn set_retry(&mut self, retry: RetryConfig) {
        self.core.retry = retry;
    }

    /// Build the request body for `e` without sending it.
    pub fn build(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<&[u8], Error> {
        let c = &mut self.core;
        let s = Scratch { list: &mut c.scratch, a: &mut c.scratch2, b: &mut c.scratch3 };
        build(e, bcc, &self.stream, &mut c.body, s)?;
        Ok(&c.body)
    }

    /// Send `e` to its To and Cc recipients and to `bcc`. Expects 200.
    pub async fn send(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<(), Error> {
        self.build(e, bcc)?;
        let headers: [&[u8]; 2] = [&self.auth, b"Content-Type: application/json\r\n"];
        self.core.call("postmark", "POST", &[b"/email"], &headers, |s| s == 200).await
    }

    /// Check the token works (`GET /server`, expecting 200).
    pub async fn ping(&mut self) -> Result<(), Error> {
        let headers: [&[u8]; 1] = [&self.auth];
        self.core.call("postmark ping", "GET", &[b"/server"], &headers, |s| s == 200).await
    }
}

/// `"Key":"a, Name <b>",`: the valid addresses, formatted for a header;
/// nothing when there are none.
fn addresses(out: &mut Vec<u8>, k: &str, l: &[&str], s0: &mut Vec<u8>, s1: &mut Vec<u8>, s2: &mut Vec<u8>) {
    s0.clear();
    for a in l {
        let at = s0.len();
        if !s0.is_empty() {
            s0.extend_from_slice(b", ");
        }
        if mailo_addr::format_into(a, s0, s1, s2).is_err() {
            s0.truncate(at);
        }
    }
    if !s0.is_empty() {
        json::field(out, k, s0);
        out.push(b',');
    }
}

/// Scratch buffers for one build.
struct Scratch<'a> {
    list: &'a mut Vec<u8>,
    a: &'a mut Vec<u8>,
    b: &'a mut Vec<u8>,
}

fn build(e: &Email<'_>, bcc: &[&str], stream: &str, out: &mut Vec<u8>, s: Scratch<'_>) -> Result<(), Error> {
    crate::check(e)?;
    crate::has_recipients(e, bcc)?;
    out.clear();
    out.push(b'{');
    addresses(out, "From", &[e.from], s.list, s.a, s.b);
    addresses(out, "To", e.to, s.list, s.a, s.b);
    addresses(out, "Cc", e.cc, s.list, s.a, s.b);
    addresses(out, "Bcc", bcc, s.list, s.a, s.b);
    json::field(out, "Subject", e.subject.as_bytes());
    out.push(b',');
    if !e.text.is_empty() {
        json::field(out, "TextBody", e.text);
        out.push(b',');
    }
    if !e.html.is_empty() {
        json::field(out, "HtmlBody", e.html);
        out.push(b',');
    }
    if !e.reply_to.is_empty() {
        addresses(out, "ReplyTo", &[e.reply_to], s.list, s.a, s.b);
    }
    if !stream.is_empty() {
        json::field(out, "MessageStream", stream.as_bytes());
        out.push(b',');
    }
    let mark = out.len();
    out.extend_from_slice(b"\"Headers\":[");
    let open = out.len();
    custom_headers(e, s.list, |name, value| {
        out.push(b'{');
        json::field(out, "Name", name.as_bytes());
        out.push(b',');
        json::field(out, "Value", value);
        out.extend_from_slice(b"},");
        Ok(())
    })?;
    if out.len() == open {
        out.truncate(mark);
    } else {
        json::uncomma(out);
        out.extend_from_slice(b"],");
    }
    if !e.attachments.is_empty() {
        out.extend_from_slice(b"\"Attachments\":[");
        for a in e.attachments {
            out.push(b'{');
            json::field(out, "Name", a.filename.as_bytes());
            out.push(b',');
            json::base64_field(out, "Content", a.data);
            out.push(b',');
            let ct = if a.content_type.is_empty() { "application/octet-stream" } else { a.content_type };
            json::field(out, "ContentType", ct.as_bytes());
            if !a.content_id.is_empty() {
                out.push(b',');
                json::field(out, "ContentID", a.content_id.as_bytes());
            }
            out.extend_from_slice(b"},");
        }
        json::uncomma(out);
        out.extend_from_slice(b"],");
    }
    json::uncomma(out);
    out.push(b'}');
    Ok(())
}
