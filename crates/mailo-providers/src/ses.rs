//! Amazon SES v2 (`POST /v2/email/outbound-emails`), the port of gsmail's
//! `ses` package, without the AWS SDK: requests are signed with
//! [`mailo_aws::Signer`] and credentials come from
//! [`mailo_aws::Provider`] (the AWS default chain).
//!
//! As in gsmail, a message with attachments, custom headers, both a text
//! and an HTML body, or a DKIM signer goes as a raw MIME message rendered
//! by [`mailo_mime::Renderer`]; anything else goes as SES's simple form.

use mailo_aws::{Credentials, Provider, Signer, sigv4};
use mailo_dkim::Signer as Dkim;
use mailo_mime::Renderer;

use crate::http::{self, push_header};
use crate::{Core, Email, Error, RetryConfig, json};

const SEND_PATH: &str = "/v2/email/outbound-emails";
const PING_PATH: &str = "/v2/email/account";

/// Sends through Amazon SES. Keep one per core; it reuses its
/// connection, buffers, signing key and credentials.
pub struct Sender {
    core: Core,
    host: String,
    creds: Provider,
    signer: Signer,
    renderer: Renderer,
    dkim: Option<Dkim>,
    raw: Vec<u8>,
    signed: Vec<u8>,
    headers: Vec<u8>,
}

impl core::fmt::Debug for Sender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sender")
            .field("host", &self.host)
            .field("region", &self.signer.region())
            .finish_non_exhaustive()
    }
}

impl Sender {
    /// A sender for `region` with credentials from the AWS default chain
    /// (environment, profiles, web identity, ECS, EC2). An empty region
    /// is taken from `AWS_REGION` or the profile.
    pub fn new(region: &str) -> Result<Sender, Error> {
        Sender::with_options(region, Provider::chain(), None, http::Options::default())
    }

    /// A sender with fixed keys, like gsmail's `NewSender(region,
    /// accessKey, secretKey, "")`.
    pub fn with_keys(region: &str, access_key_id: &str, secret_access_key: &str) -> Result<Sender, Error> {
        let p = Provider::fixed(Credentials::new(access_key_id, secret_access_key));
        Sender::with_options(region, p, None, http::Options::default())
    }

    /// Full control: the credential provider, another endpoint (a VPC
    /// endpoint, a test server) and HTTP settings.
    pub fn with_options(
        region: &str,
        creds: Provider,
        endpoint: Option<&str>,
        opts: http::Options,
    ) -> Result<Sender, Error> {
        let region = if region.is_empty() { creds.region().unwrap_or_default() } else { region.to_owned() };
        if region.is_empty() || !region.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(Error::Invalid("ses: missing or invalid region"));
        }
        let url = match endpoint {
            Some(u) => u.to_owned(),
            None => format!("https://email.{region}.amazonaws.com"),
        };
        let core = Core::new(&url, opts)?;
        let host = core.http.endpoint().authority();
        Ok(Sender {
            core,
            host,
            creds,
            signer: Signer::new(&region, "ses"),
            renderer: Renderer::new(),
            dkim: None,
            raw: Vec::with_capacity(4096),
            signed: Vec::new(),
            headers: Vec::with_capacity(512),
        })
    }

    /// Sign every message with DKIM before handing it to SES (this
    /// forces the raw form), as gsmail's `DKIMConfig` does.
    pub fn set_dkim(&mut self, dkim: Option<Dkim>) {
        self.dkim = dkim;
    }

    /// Change the retry policy.
    pub fn set_retry(&mut self, retry: RetryConfig) {
        self.core.retry = retry;
    }

    /// Build the request body for `e` without sending it.
    pub fn build(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<&[u8], Error> {
        crate::check(e)?;
        crate::has_recipients(e, bcc)?;
        let raw = !e.attachments.is_empty()
            || (!e.text.is_empty() && !e.html.is_empty())
            || !e.headers.is_empty()
            || self.dkim.is_some();
        let c = &mut self.core;
        let (out, s0, s1, s2) = (&mut c.body, &mut c.scratch, &mut c.scratch2, &mut c.scratch3);
        out.clear();
        out.push(b'{');
        s0.clear();
        if mailo_addr::format_into(e.from, s0, s1, s2).is_err() {
            return Err(Error::Invalid("invalid From address"));
        }
        json::field(out, "FromEmailAddress", s0);
        out.extend_from_slice(b",\"Destination\":{");
        list(out, "ToAddresses", e.to, s0, s1, s2);
        list(out, "CcAddresses", e.cc, s0, s1, s2);
        list(out, "BccAddresses", bcc, s0, s1, s2);
        json::uncomma(out);
        out.extend_from_slice(b"},");
        if !raw && !e.reply_to.is_empty() {
            list(out, "ReplyToAddresses", &[e.reply_to], s0, s1, s2);
        }
        out.extend_from_slice(b"\"Content\":{");
        if raw {
            self.raw.clear();
            self.renderer
                .render_into(e, &mut self.raw)
                .map_err(|_| Error::Invalid("ses: message cannot be rendered"))?;
            let msg: &[u8] = match &mut self.dkim {
                Some(d) => {
                    self.signed.clear();
                    d.sign_into(&self.raw, mailo_time::now(), &mut self.signed)
                        .map_err(|_| Error::Invalid("ses: DKIM signing failed"))?;
                    &self.signed
                }
                None => &self.raw,
            };
            out.extend_from_slice(b"\"Raw\":{");
            json::base64_field(out, "Data", msg);
            out.push(b'}');
        } else {
            out.extend_from_slice(b"\"Simple\":{\"Subject\":{");
            json::field(out, "Data", e.subject.as_bytes());
            out.extend_from_slice(b"},\"Body\":{");
            if !e.text.is_empty() {
                out.extend_from_slice(b"\"Text\":{");
                json::field(out, "Data", e.text);
                out.extend_from_slice(b"},");
            }
            if !e.html.is_empty() {
                out.extend_from_slice(b"\"Html\":{");
                json::field(out, "Data", e.html);
                out.extend_from_slice(b"},");
            }
            json::uncomma(out);
            out.extend_from_slice(b"}}");
        }
        out.extend_from_slice(b"}}");
        if self.raw.capacity() > 4 * 1024 * 1024 {
            self.raw = Vec::with_capacity(4096);
            self.signed = Vec::new();
        }
        Ok(&self.core.body)
    }

    /// Sign the request in `core.body` (empty for GET) into `headers`.
    async fn sign(&mut self, method: &str, path: &str) -> Result<(), Error> {
        let creds = self.creds.credentials().await.map_err(|e| match e {
            e if e.is_transient() => Error::Protocol("AWS credentials are unreachable"),
            _ => Error::Invalid("no usable AWS credentials"),
        })?;
        self.headers.clear();
        let payload: &[u8] = if method == "GET" { &[] } else { &self.core.body };
        let ct: &[(&str, &[u8])] = if method == "GET" { &[] } else { &[("content-type", b"application/json")] };
        let req = sigv4::Request { method, host: &self.host, path, query: "", headers: ct, payload };
        self.signer
            .sign(creds, mailo_time::now(), &req, &mut self.headers)
            .map_err(|_| Error::Invalid("ses: request cannot be signed"))?;
        if method != "GET" {
            push_header(&mut self.headers, "Content-Type", b"application/json")?;
        }
        Ok(())
    }

    /// Send `e` to its To and Cc recipients and to `bcc`. Expects 2xx.
    pub async fn send(&mut self, e: &Email<'_>, bcc: &[&str]) -> Result<(), Error> {
        self.build(e, bcc)?;
        self.sign("POST", SEND_PATH).await?;
        let headers: [&[u8]; 1] = [&self.headers];
        let r = self.core.call("ses", "POST", &[SEND_PATH.as_bytes()], &headers, |s| (200..300).contains(&s)).await;
        self.after(r)
    }

    /// Check the credentials and region work (`GetAccount`, expecting 200).
    pub async fn ping(&mut self) -> Result<(), Error> {
        self.sign("GET", PING_PATH).await?;
        let headers: [&[u8]; 1] = [&self.headers];
        let r = self.core.call("ses ping", "GET", &[PING_PATH.as_bytes()], &headers, |s| s == 200).await;
        self.after(r)
    }

    /// Credentials the service refused (expired or revoked) are fetched
    /// again next time.
    fn after(&mut self, r: Result<(), Error>) -> Result<(), Error> {
        if let Err(Error::Http { status: 403, body, .. }) = &r {
            if body.contains("Expired") || body.contains("InvalidClientTokenId") || body.contains("security token") {
                self.creds.invalidate();
            }
        }
        r
    }
}

/// `"Key":["a","Name <b>"],`, the valid addresses formatted; nothing when
/// there are none.
fn list(out: &mut Vec<u8>, k: &str, l: &[&str], s0: &mut Vec<u8>, s1: &mut Vec<u8>, s2: &mut Vec<u8>) {
    let mark = out.len();
    json::key(out, k);
    out.push(b'[');
    let open = out.len();
    for a in l {
        s0.clear();
        if mailo_addr::format_into(a, s0, s1, s2).is_ok() {
            json::string(out, s0);
            out.push(b',');
        }
    }
    if out.len() == open {
        out.truncate(mark);
        return;
    }
    json::uncomma(out);
    out.extend_from_slice(b"],");
}
