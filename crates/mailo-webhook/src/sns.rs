//! Amazon SNS HTTP(S) deliveries: the envelope SES events arrive in, and
//! the check that a message really came from SNS.
//!
//! [`Verifier::verify`] follows AWS's own validator, as gsmail does:
//!
//! - the `Type` must be `Notification`, `SubscriptionConfirmation` or
//!   `UnsubscribeConfirmation`;
//! - `SignatureVersion` `1` means SHA-1 and `2` SHA-256, nothing else;
//! - the topic must be in the allowed list, when one is set;
//! - the signing certificate URL must be `https://sns.<region>.amazonaws.com`
//!   (or `.com.cn`) with a path ending in `.pem`. It is fetched over TLS
//!   (server certificate checked against the system roots) and its RSA key
//!   kept in a cache of [`MAX_CACHED`] URLs;
//! - the signature is RSA PKCS#1 v1.5 over `name\nvalue\n` for each of
//!   `Message`, `MessageId`, `Subject`, `SubscribeURL`, `Timestamp`,
//!   `Token`, `TopicArn` and `Type` present as a string.
//!
//! The string to sign is hashed as it is unescaped, so a cached check
//! allocates nothing.

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ParsedPublicKey, RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA256};
use std::sync::{Arc, Mutex};

use crate::json::{Str, Value};
use crate::{Error, VerifyError, b64_into};

/// Most signing certificates kept. AWS uses a handful; the bound only stops
/// growth.
pub const MAX_CACHED: usize = 32;

/// Largest certificate accepted.
const MAX_CERT: usize = 64 * 1024;

/// The SNS message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// A published message: for SES, an event.
    Notification,
    /// Confirm the subscription by fetching `SubscribeURL`.
    SubscriptionConfirmation,
    /// The subscription was removed.
    UnsubscribeConfirmation,
    /// Anything else; never verifies.
    Other,
}

/// Fields that enter the signature, in the order they are signed.
const SIGNED: [&str; 8] = ["Message", "MessageId", "Subject", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"];

/// An SNS message as posted to an HTTP(S) endpoint.
#[derive(Debug, Clone, Copy)]
pub struct Envelope<'a> {
    /// `Type`.
    pub kind: MessageType,
    /// `Message`: for SES, the event as JSON text.
    pub message: Str<'a>,
    /// `MessageId`.
    pub message_id: Str<'a>,
    /// `TopicArn`.
    pub topic_arn: Str<'a>,
    /// `Subject`, if present.
    pub subject: Str<'a>,
    /// `Timestamp`.
    pub timestamp: Str<'a>,
    /// `SubscribeURL`, for a subscription confirmation.
    pub subscribe_url: Str<'a>,
    /// `UnsubscribeURL`.
    pub unsubscribe_url: Str<'a>,
    /// `SignatureVersion`.
    pub signature_version: Str<'a>,
    /// `Signature`, base64.
    pub signature: Str<'a>,
    /// `SigningCertURL`.
    pub signing_cert_url: Str<'a>,
    signed: [Option<Str<'a>>; 8],
}

impl<'a> Envelope<'a> {
    /// Read an SNS request body.
    pub fn parse(body: &'a [u8]) -> Result<Envelope<'a>, Error> {
        let v = Value::parse(body)?;
        if !v.is_object() {
            return Err(Error::Shape("SNS message is not an object"));
        }
        let e = Str::EMPTY;
        let mut env = Envelope {
            kind: MessageType::Other,
            message: e,
            message_id: e,
            topic_arn: e,
            subject: e,
            timestamp: e,
            subscribe_url: e,
            unsubscribe_url: e,
            signature_version: e,
            signature: e,
            signing_cert_url: e,
            signed: [None; 8],
        };
        let mut typ = None;
        for (k, val) in v.members() {
            if let Some(i) = SIGNED.iter().position(|n| k.is(n)) {
                if let (Some(slot), Some(s)) = (env.signed.get_mut(i), val.str()) {
                    if slot.is_none() {
                        *slot = Some(s);
                    }
                }
            }
            let s = val.str_or_empty();
            match k.raw() {
                b"Type" => typ = val.str(),
                b"Message" => env.message = s,
                b"MessageId" => env.message_id = s,
                b"TopicArn" => env.topic_arn = s,
                b"Subject" => env.subject = s,
                b"Timestamp" => env.timestamp = s,
                b"SubscribeURL" => env.subscribe_url = s,
                b"UnsubscribeURL" => env.unsubscribe_url = s,
                b"SignatureVersion" => env.signature_version = s,
                b"Signature" => env.signature = s,
                b"SigningCertURL" => env.signing_cert_url = s,
                _ => {}
            }
        }
        let typ = typ.ok_or(Error::Shape("no Type"))?;
        env.kind = if typ.is("Notification") {
            MessageType::Notification
        } else if typ.is("SubscriptionConfirmation") {
            MessageType::SubscriptionConfirmation
        } else if typ.is("UnsubscribeConfirmation") {
            MessageType::UnsubscribeConfirmation
        } else {
            MessageType::Other
        };
        Ok(env)
    }

    /// Append the unescaped `Message` to `out` (for [`ses::events`](crate::ses::events)).
    pub fn message_into(&self, out: &mut Vec<u8>) {
        self.message.unescape_into(out);
    }
}

/// The RSA key of one signing certificate, ready for either hash.
struct Keys {
    sha1: ParsedPublicKey,
    sha256: ParsedPublicKey,
}

struct Cached {
    url: Box<str>,
    keys: Arc<Keys>,
}

/// Checks SNS signatures. Share one per process: the certificate cache is
/// behind a mutex, held only to look up or insert.
pub struct Verifier {
    topics: Vec<Box<str>>,
    opts: mailo_http::Options,
    cache: Mutex<Vec<Cached>>,
    fetch_base: Option<Box<str>>,
}

impl core::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Verifier").field("topics", &self.topics).finish_non_exhaustive()
    }
}

impl Default for Verifier {
    fn default() -> Verifier {
        Verifier::new(&[])
    }
}

impl Verifier {
    /// Accept messages from `topics` (ARNs) only; an empty list accepts any
    /// topic.
    pub fn new(topics: &[&str]) -> Verifier {
        let opts = mailo_http::Options {
            max_body: MAX_CERT,
            timeout: core::time::Duration::from_secs(10),
            ..mailo_http::Options::default()
        };
        Verifier {
            topics: topics.iter().map(|t| Box::from(*t)).collect(),
            opts,
            cache: Mutex::new(Vec::new()),
            fetch_base: None,
        }
    }

    /// HTTP options for certificate fetches (timeout, TLS roots).
    pub fn set_http_options(&mut self, mut opts: mailo_http::Options) {
        opts.max_body = opts.max_body.min(MAX_CERT);
        self.opts = opts;
    }

    /// Fetch certificates from `base` (keeping each URL's path) instead of
    /// the AWS host. For tests.
    #[doc(hidden)]
    pub fn set_fetch_base(&mut self, base: &str) {
        self.fetch_base = Some(Box::from(base));
    }

    /// Cache the certificate for `url` without fetching it (a PEM or DER
    /// X.509 certificate). The URL must pass the same check as a fetched one.
    pub fn add_certificate(&self, url: &str, cert: &[u8]) -> Result<(), VerifyError> {
        cert_url(url)?;
        let keys = keys_from_cert(cert)?;
        self.store(url, keys);
        Ok(())
    }

    /// Check `env`, fetching its signing certificate when it is not cached.
    pub async fn verify(&self, env: &Envelope<'_>) -> Result<(), VerifyError> {
        let (url, sha256) = self.precheck(env)?;
        let keys = match self.cached(url) {
            Some(k) => k,
            None => {
                let k = self.fetch(url).await?;
                self.store(url, Arc::clone(&k));
                k
            }
        };
        check(env, &keys, sha256)
    }

    /// Check `env` with a cached certificate only; never waits.
    /// [`VerifyError::Cert`] when the certificate is not cached.
    pub fn verify_cached(&self, env: &Envelope<'_>) -> Result<(), VerifyError> {
        let (url, sha256) = self.precheck(env)?;
        let keys = self.cached(url).ok_or_else(|| VerifyError::Cert("not cached".into()))?;
        check(env, &keys, sha256)
    }

    /// Everything but the signature: returns the cert URL and whether the
    /// hash is SHA-256.
    fn precheck<'e>(&self, env: &Envelope<'e>) -> Result<(&'e str, bool), VerifyError> {
        if env.signature.is_empty() || env.signing_cert_url.is_empty() {
            return Err(VerifyError::Missing);
        }
        if env.kind == MessageType::Other {
            return Err(VerifyError::Type);
        }
        let sha256 = if env.signature_version.is("1") {
            false
        } else if env.signature_version.is("2") {
            true
        } else {
            return Err(VerifyError::Invalid);
        };
        if !self.topics.is_empty() {
            let topic = env.topic_arn.plain().unwrap_or_default();
            // Compare every entry, in constant time each.
            let mut ok = false;
            for t in &self.topics {
                ok |= aws_lc_rs::constant_time::verify_slices_are_equal(t.as_bytes(), topic).is_ok();
            }
            if !ok {
                return Err(VerifyError::Topic);
            }
        }
        let url =
            env.signing_cert_url.plain().and_then(|u| core::str::from_utf8(u).ok()).ok_or(VerifyError::CertUrl)?;
        cert_url(url)?;
        Ok((url, sha256))
    }

    fn cached(&self, url: &str) -> Option<Arc<Keys>> {
        let cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.iter().find(|c| &*c.url == url).map(|c| Arc::clone(&c.keys))
    }

    fn store(&self, url: &str, keys: Arc<Keys>) {
        let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = cache.iter_mut().find(|c| &*c.url == url) {
            c.keys = keys;
            return;
        }
        if cache.len() >= MAX_CACHED {
            cache.remove(0);
        }
        cache.push(Cached { url: Box::from(url), keys });
    }

    async fn fetch(&self, url: &str) -> Result<Arc<Keys>, VerifyError> {
        let (host, path) = cert_url(url)?;
        let base = match &self.fetch_base {
            Some(b) => mailo_http::Endpoint::parse(b),
            None => mailo_http::Endpoint::parse(&url[..8 + host.len()]),
        }
        .map_err(|e| VerifyError::Cert(e.to_string()))?;
        let mut client = mailo_http::HttpClient::new(base, self.opts.clone());
        let req = mailo_http::Request { method: "GET", path: &[path.as_bytes()], query: &[], headers: &[], body: &[] };
        let reply = client.request(&req).await.map_err(|e| VerifyError::Cert(e.to_string()))?;
        if reply.status != 200 {
            return Err(VerifyError::Cert(format!("HTTP status {}", reply.status)));
        }
        if reply.truncated {
            return Err(VerifyError::Cert("certificate too large".into()));
        }
        keys_from_cert(reply.body)
    }
}

/// Hash the string to sign and check the signature.
fn check(env: &Envelope<'_>, keys: &Keys, sha256: bool) -> Result<(), VerifyError> {
    let mut ctx = digest::Context::new(if sha256 { &digest::SHA256 } else { &digest::SHA1_FOR_LEGACY_USE_ONLY });
    for (name, value) in SIGNED.iter().zip(env.signed.iter()) {
        if let Some(v) = value {
            ctx.update(name.as_bytes());
            ctx.update(b"\n");
            v.chunks(|c| ctx.update(c));
            ctx.update(b"\n");
        }
    }
    let d = ctx.finish();
    let mut sig = [0u8; 1024];
    let n = b64_into(env.signature.raw(), &mut sig).ok_or(VerifyError::Invalid)?;
    let key = if sha256 { &keys.sha256 } else { &keys.sha1 };
    key.verify_digest_sig(&d, sig.get(..n).unwrap_or_default()).map_err(|_| VerifyError::Invalid)
}

/// Check a signing certificate URL; returns its host and path.
fn cert_url(url: &str) -> Result<(&str, &str), VerifyError> {
    let rest = url.strip_prefix("https://").ok_or(VerifyError::CertUrl)?;
    let slash = rest.find('/').ok_or(VerifyError::CertUrl)?;
    let (host, path) = rest.split_at(slash);
    let region = host
        .strip_prefix("sns.")
        .and_then(|h| h.strip_suffix(".amazonaws.com").or_else(|| h.strip_suffix(".amazonaws.com.cn")))
        .ok_or(VerifyError::CertUrl)?;
    if region.is_empty() || !region.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
        return Err(VerifyError::CertUrl);
    }
    if !path.ends_with(".pem") || !mailo_http::valid_path(path.as_bytes()) {
        return Err(VerifyError::CertUrl);
    }
    Ok((host, path))
}

/// Read the RSA key out of a PEM or DER certificate.
fn keys_from_cert(cert: &[u8]) -> Result<Arc<Keys>, VerifyError> {
    let mut der = Vec::new();
    let der: &[u8] = if cert.first() == Some(&0x30) {
        cert
    } else {
        const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
        const END: &[u8] = b"-----END CERTIFICATE-----";
        let bad = || VerifyError::Cert("not a PEM certificate".into());
        let start = mailo_codec::find(BEGIN, cert).ok_or_else(bad)? + BEGIN.len();
        let body = cert.get(start..).unwrap_or_default();
        let end = mailo_codec::find(END, body).ok_or_else(bad)?;
        mailo_codec::base64_decode(body.get(..end).unwrap_or_default(), &mut der).map_err(|_| bad())?;
        &der
    };
    let spki = spki_of(der).ok_or_else(|| VerifyError::Cert("malformed certificate".into()))?;
    let rsa = |alg| {
        ParsedPublicKey::new(alg, spki).map_err(|_| VerifyError::Cert("not an RSA key of 2048 bits or more".into()))
    };
    Ok(Arc::new(Keys {
        sha1: rsa(&RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY)?,
        sha256: rsa(&RSA_PKCS1_2048_8192_SHA256)?,
    }))
}

/// One DER element at the start of `s`: (tag, contents, whole element,
/// rest).
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn tlv(s: &[u8]) -> Option<Tlv<'_>> {
    let tag = *s.first()?;
    let first = *s.get(1)?;
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for &b in s.get(2..2 + n)? {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + n)
    };
    let end = head.checked_add(len)?;
    Some((tag, s.get(head..end)?, s.get(..end)?, s.get(end..)?))
}

/// The `SubjectPublicKeyInfo` element of an X.509 certificate.
fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    let (0x30, body, _, _) = tlv(cert)? else { return None };
    let (0x30, tbs, _, _) = tlv(body)? else { return None };
    let mut rest = tbs;
    // [0] version, if present.
    if rest.first() == Some(&0xA0) {
        rest = tlv(rest)?.3;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        rest = tlv(rest)?.3;
    }
    let (0x30, _, spki, _) = tlv(rest)? else { return None };
    Some(spki)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_urls() {
        let ok = "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-9c6465fa7f48f5cacd23014631ec1136.pem";
        assert_eq!(cert_url(ok).map(|(h, _)| h), Ok("sns.us-east-1.amazonaws.com"));
        assert!(cert_url("https://sns.cn-north-1.amazonaws.com.cn/x.pem").is_ok());
        for bad in [
            "http://sns.us-east-1.amazonaws.com/x.pem",
            "https://sns.us-east-1.amazonaws.com.evil.com/x.pem",
            "https://evil.com/sns.us-east-1.amazonaws.com/x.pem",
            "https://sns..amazonaws.com/x.pem",
            "https://sns.us-east-1.amazonaws.com:8443/x.pem",
            "https://user@sns.us-east-1.amazonaws.com/x.pem",
            "https://sns.us-east-1.amazonaws.com/x.pem?y",
            "https://sns.us-east-1.amazonaws.com/x.crt",
            "https://sns.US-east-1.amazonaws.com/x.pem",
            "https://sns.us-east-1.amazonaws.com",
        ] {
            assert_eq!(cert_url(bad), Err(VerifyError::CertUrl), "{bad}");
        }
    }

    #[test]
    fn der() {
        assert!(tlv(&[0x30, 0x82, 0x01]).is_none());
        assert!(tlv(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_none());
        assert!(spki_of(&[0x30, 0x00]).is_none());
        assert!(spki_of(&[]).is_none());
    }
}
