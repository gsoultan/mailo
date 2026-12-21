//! SendGrid v3 Mail Send (`POST /v3/mail/send`), the port of gsmail's
//! `sendgrid` package.

use crate::http::{self, push_header};
use crate::{Core, Email, Error, RetryConfig, custom_headers, json};

/// Sends through SendGrid. Keep one per core; it reuses its connection
/// and buffers.
#[derive(Debug)]
pub struct Sender {
    core: Core,
    auth: Vec<u8>,
}

impl Sender {
    /// A sender for `https://api.sendgrid.com` with an API key.
    pub fn new(api_key: &str) -> Result<Sender, Error> {
        Sender::with_options(api_key, "https://api.sendgrid.com", http::Options::default())
    }

    /// A sender for another base URL (an EU subuser endpoint, a test
    /// server) and HTTP settings.
    pub fn with_options(api_key: &str, base_url: &str, opts: http::Options) -> Result<Sender, Error> {
        let mut auth = Vec::new();
        let mut v = b"Bearer ".to_vec();
        v.extend_from_slice(api_key.as_bytes());
        push_header(&mut auth, "Authorization", &v)?;
        Ok(Sender { core: Core::new(base_url, opts)?, auth })
    }

    /// Change the retry policy.
    pub fn set_retry(&mut self, retry: RetryConfig) {
        self.core.retry = retry;
    }

    /// Build the request body for `e` without sending it.
    pub fn build(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<&[u8], Error> {
        let c = &mut self.core;
        build(e, bcc, &mut c.body, &mut c.scratch, &mut c.scratch2)?;
        Ok(&c.body)
    }

    /// Send `e` to its To and Cc recipients and to `bcc`. Expects 2xx.
    pub async fn send(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<(), Error> {
        self.build(e, bcc)?;
        let headers: [&[u8]; 2] = [&self.auth, b"Content-Type: application/json\r\n"];
        self.core.call("sendgrid", "POST", &[b"/v3/mail/send"], &headers, |s| (200..300).contains(&s)).await
    }

    /// Check the key works (`GET /v3/scopes`, expecting 200).
    pub async fn ping(&mut self) -> Result<(), Error> {
        let headers: [&[u8]; 1] = [&self.auth];
        self.core.call("sendgrid ping", "GET", &[b"/v3/scopes"], &headers, |s| s == 200).await
    }
}

/// `{"email":"a@b","name":"Name"}`; the name with quotes and encoding
/// removed.
fn address(out: &mut Vec<u8>, a: &mailo_addr::Address<'_>, s1: &mut Vec<u8>, s2: &mut Vec<u8>) {
    out.push(b'{');
    json::field(out, "email", a.email.as_bytes());
    if !a.name.is_empty() {
        s1.clear();
        a.name_into(s1, s2);
        if !s1.is_empty() {
            out.push(b',');
            json::field(out, "name", s1);
        }
    }
    out.push(b'}');
}

fn list(out: &mut Vec<u8>, k: &str, l: &[&str], s1: &mut Vec<u8>, s2: &mut Vec<u8>) {
    if crate::valid(l).next().is_none() {
        return;
    }
    json::key(out, k);
    out.push(b'[');
    for a in crate::valid(l) {
        address(out, &a, s1, s2);
        out.push(b',');
    }
    json::uncomma(out);
    out.extend_from_slice(b"],");
}

fn build(e: &Email<'_>, bcc: &[&str], out: &mut Vec<u8>, s1: &mut Vec<u8>, s2: &mut Vec<u8>) -> Result<(), Error> {
    crate::check(e)?;
    crate::has_recipients(e, bcc)?;
    if e.text.is_empty() && e.html.is_empty() {
        return Err(Error::Invalid("sendgrid: email has neither text nor HTML body"));
    }
    out.clear();
    out.extend_from_slice(b"{\"personalizations\":[{");
    list(out, "to", e.to, s1, s2);
    list(out, "cc", e.cc, s1, s2);
    list(out, "bcc", bcc, s1, s2);
    json::uncomma(out);
    out.extend_from_slice(b"}],");
    let from = mailo_addr::parse(e.from).map_err(|_| Error::Invalid("invalid From address"))?;
    json::key(out, "from");
    address(out, &from, s1, s2);
    out.push(b',');
    if let Ok(r) = mailo_addr::parse(e.reply_to) {
        json::key(out, "reply_to");
        address(out, &r, s1, s2);
        out.push(b',');
    }
    json::field(out, "subject", e.subject.as_bytes());
    out.extend_from_slice(b",\"content\":[");
    if !e.text.is_empty() {
        out.extend_from_slice(b"{\"type\":\"text/plain\",");
        json::field(out, "value", e.text);
        out.extend_from_slice(b"},");
    }
    if !e.html.is_empty() {
        out.extend_from_slice(b"{\"type\":\"text/html\",");
        json::field(out, "value", e.html);
        out.extend_from_slice(b"},");
    }
    json::uncomma(out);
    out.push(b']');
    if !e.attachments.is_empty() {
        out.extend_from_slice(b",\"attachments\":[");
        for a in e.attachments {
            out.push(b'{');
            json::base64_field(out, "content", a.data);
            if !a.content_type.is_empty() {
                out.push(b',');
                json::field(out, "type", a.content_type.as_bytes());
            }
            out.push(b',');
            json::field(out, "filename", a.filename.as_bytes());
            out.push(b',');
            if a.content_id.is_empty() {
                json::field(out, "disposition", b"attachment");
            } else {
                json::field(out, "disposition", b"inline");
                out.push(b',');
                json::field(out, "content_id", a.content_id.as_bytes());
            }
            out.extend_from_slice(b"},");
        }
        json::uncomma(out);
        out.push(b']');
    }
    let mark = out.len();
    out.extend_from_slice(b",\"headers\":{");
    let open = out.len();
    custom_headers(e, s1, |name, value| {
        json::string(out, name.as_bytes());
        out.push(b':');
        json::string(out, value);
        out.push(b',');
        Ok(())
    })?;
    if out.len() == open {
        out.truncate(mark);
    } else {
        json::uncomma(out);
        out.push(b'}');
    }
    out.push(b'}');
    Ok(())
}
