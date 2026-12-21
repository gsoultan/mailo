//! AWS Signature Version 4: canonical request, string to sign, the HMAC
//! key chain and the `Authorization` header. Reuses its buffers and
//! caches the day's signing key, so signing allocates nothing once warm.

use aws_lc_rs::{digest, hmac};

use crate::Credentials;

/// Most headers signed in one request (beyond `host`, `x-amz-date` and
/// `x-amz-security-token`, which are always added).
pub const MAX_HEADERS: usize = 16;

/// Why a request could not be signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignError(pub &'static str);

impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SignError {}

/// A request to sign. Header names must be lower case; values are
/// trimmed. `path` must already be URI-encoded and `query` canonical
/// (sorted, encoded), as AWS defines them.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// `GET`, `POST`, ...
    pub method: &'a str,
    /// Host (and `:port` if not the default), as sent in `Host`.
    pub host: &'a str,
    /// Canonical URI, such as `/v2/email/outbound-emails`.
    pub path: &'a str,
    /// Canonical query string, or empty.
    pub query: &'a str,
    /// Other headers to sign, such as `("content-type", b"application/json")`.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// The payload.
    pub payload: &'a [u8],
}

/// Signs requests for one region and service.
pub struct Signer {
    region: String,
    service: String,
    /// `yyyymmdd` and access key of the cached signing key.
    key_day: [u8; 8],
    key_id: String,
    key: Option<hmac::Key>,
    canon: Vec<u8>,
    sts: Vec<u8>,
}

impl core::fmt::Debug for Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signer").field("region", &self.region).field("service", &self.service).finish_non_exhaustive()
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex(out: &mut Vec<u8>, b: &[u8]) {
    for &c in b {
        out.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
        out.push(HEX.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
    }
}

fn trim(v: &[u8]) -> &[u8] {
    let s = v.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(v.len());
    let e = v.iter().rposition(|&c| c != b' ' && c != b'\t').map_or(s, |i| i + 1);
    v.get(s..e).unwrap_or_default()
}

fn safe(v: &[u8]) -> bool {
    !v.iter().any(|&c| c == b'\r' || c == b'\n' || c == 0)
}

impl Signer {
    /// A signer for `region` (`us-east-1`) and `service` (`ses`, `sts`).
    pub fn new(region: &str, service: &str) -> Signer {
        Signer {
            region: region.to_owned(),
            service: service.to_owned(),
            key_day: [0; 8],
            key_id: String::new(),
            key: None,
            canon: Vec::with_capacity(1024),
            sts: Vec::with_capacity(256),
        }
    }

    /// The region.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Sign `req` at Unix time `now` and append the header lines to send
    /// with it (`X-Amz-Date`, `X-Amz-Security-Token` when there is a
    /// session token, and `Authorization`), each ending in CRLF.
    pub fn sign(
        &mut self,
        creds: &Credentials,
        now: i64,
        req: &Request<'_>,
        out: &mut Vec<u8>,
    ) -> Result<(), SignError> {
        if req.headers.len() > MAX_HEADERS {
            return Err(SignError("too many headers to sign"));
        }
        if !safe(creds.access_key_id.as_bytes())
            || !safe(creds.session_token.as_deref().unwrap_or("").as_bytes())
            || !safe(req.host.as_bytes())
        {
            return Err(SignError("line break in a credential or host"));
        }
        let mut amz = [0u8; 16];
        mailo_time::write_amz_date(now, &mut amz);
        let day = amz.get(..8).unwrap_or_default();
        let token = creds.session_token.as_deref().filter(|t| !t.is_empty());

        // Every header to sign, sorted by name.
        let mut hs: [(&[u8], &[u8]); MAX_HEADERS + 3] = [(&[], &[]); MAX_HEADERS + 3];
        let mut n = 0usize;
        for (i, (name, value)) in req.headers.iter().enumerate() {
            if !name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') || !safe(value) {
                return Err(SignError("header names must be lower case, values on one line"));
            }
            if let Some(slot) = hs.get_mut(i) {
                *slot = (name.as_bytes(), trim(value));
            }
            n += 1;
        }
        for extra in [
            Some((&b"host"[..], req.host.as_bytes())),
            Some((&b"x-amz-date"[..], &amz[..])),
            token.map(|t| (&b"x-amz-security-token"[..], t.as_bytes())),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(slot) = hs.get_mut(n) {
                *slot = extra;
                n += 1;
            }
        }
        let hs = hs.get_mut(..n).unwrap_or_default();
        hs.sort_unstable_by(|a, b| a.0.cmp(b.0));

        // Canonical request.
        let c = &mut self.canon;
        c.clear();
        c.extend_from_slice(req.method.as_bytes());
        c.push(b'\n');
        c.extend_from_slice(if req.path.is_empty() { b"/" } else { req.path.as_bytes() });
        c.push(b'\n');
        c.extend_from_slice(req.query.as_bytes());
        c.push(b'\n');
        for (name, value) in hs.iter() {
            c.extend_from_slice(name);
            c.push(b':');
            c.extend_from_slice(value);
            c.push(b'\n');
        }
        c.push(b'\n');
        let signed_at = c.len();
        for (i, (name, _)) in hs.iter().enumerate() {
            if i > 0 {
                c.push(b';');
            }
            c.extend_from_slice(name);
        }
        let signed_end = c.len();
        c.push(b'\n');
        hex(c, digest::digest(&digest::SHA256, req.payload).as_ref());

        // String to sign.
        let s = &mut self.sts;
        s.clear();
        s.extend_from_slice(b"AWS4-HMAC-SHA256\n");
        s.extend_from_slice(&amz);
        s.push(b'\n');
        let scope_at = s.len();
        s.extend_from_slice(day);
        s.push(b'/');
        s.extend_from_slice(self.region.as_bytes());
        s.push(b'/');
        s.extend_from_slice(self.service.as_bytes());
        s.extend_from_slice(b"/aws4_request");
        let scope_end = s.len();
        s.push(b'\n');
        hex(s, digest::digest(&digest::SHA256, c).as_ref());

        // The day's signing key, cached.
        if self.key.is_none() || self.key_day != day || self.key_id != creds.access_key_id {
            let mut secret = [0u8; 4 + 128];
            let sk = creds.secret_access_key.as_bytes();
            let len = 4 + sk.len();
            let k0 = secret.get_mut(..len).ok_or(SignError("secret key too long"))?;
            k0.get_mut(..4).unwrap_or_default().copy_from_slice(b"AWS4");
            k0.get_mut(4..).unwrap_or_default().copy_from_slice(sk);
            let k = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k0), day);
            secret.fill(0);
            let k = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k.as_ref()), self.region.as_bytes());
            let k = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k.as_ref()), self.service.as_bytes());
            let k = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k.as_ref()), b"aws4_request");
            self.key = Some(hmac::Key::new(hmac::HMAC_SHA256, k.as_ref()));
            self.key_day.copy_from_slice(day);
            creds.access_key_id.clone_into(&mut self.key_id);
        }
        let key = self.key.as_ref().ok_or(SignError("no signing key"))?;
        let sig = hmac::sign(key, s);

        out.extend_from_slice(b"X-Amz-Date: ");
        out.extend_from_slice(&amz);
        out.extend_from_slice(b"\r\n");
        if let Some(t) = token {
            out.extend_from_slice(b"X-Amz-Security-Token: ");
            out.extend_from_slice(t.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Authorization: AWS4-HMAC-SHA256 Credential=");
        out.extend_from_slice(creds.access_key_id.as_bytes());
        out.push(b'/');
        out.extend_from_slice(s.get(scope_at..scope_end).unwrap_or_default());
        out.extend_from_slice(b", SignedHeaders=");
        out.extend_from_slice(self.canon.get(signed_at..signed_end).unwrap_or_default());
        out.extend_from_slice(b", Signature=");
        hex(out, sig.as_ref());
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}

/// The SHA-256 of `payload`, in lower-case hex (for
/// `x-amz-content-sha256`).
pub fn payload_hash(payload: &[u8], out: &mut Vec<u8>) {
    hex(out, digest::digest(&digest::SHA256, payload).as_ref());
}

/// Append `v` URI-encoded as SigV4 wants it (unreserved characters as
/// they are, everything else `%XX` in upper case).
pub fn uri_encode(v: &[u8], out: &mut Vec<u8>) {
    const UP: &[u8; 16] = b"0123456789ABCDEF";
    for &c in v {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
            out.push(c);
        } else {
            out.push(b'%');
            out.push(UP.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
            out.push(UP.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
        }
    }
}
