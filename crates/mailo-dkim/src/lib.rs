//! DKIM signatures (RFC 6376) with RSA-SHA256 and Ed25519-SHA256
//! (RFC 8463).
//!
//! The body is canonicalized and hashed as a stream, in place: clean runs
//! of lines are hashed straight from the message, so signing reads the
//! body once and copies nothing.
#![forbid(unsafe_code)]

mod canon;
mod key;
mod verify;

pub use canon::Canon;
pub use key::{KeyError, PrivateKey};
pub use verify::{Verified, VerifyError, verify};

use aws_lc_rs::digest;
use mailo_codec::base64_encode;

/// Header fields signed by default, when present. `From` is also
/// "oversigned" (listed once more than it occurs) so a second `From`
/// can't be added in transit.
pub const DEFAULT_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "list-unsubscribe",
    "list-unsubscribe-post",
    "list-id",
];

/// Why signing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// The message has no header block.
    NoHeaders,
    /// The message has no `From` field, which DKIM requires.
    NoFrom,
    /// The crypto library refused to sign.
    Crypto,
}

impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SignError::NoHeaders => "message has no header block",
            SignError::NoFrom => "message has no From field",
            SignError::Crypto => "signing failed",
        })
    }
}

impl core::error::Error for SignError {}

/// Options for a [`Signer`].
#[derive(Debug, Clone)]
pub struct Options {
    /// `d=`: the signing domain.
    pub domain: String,
    /// `s=`: the selector; the key is at `<selector>._domainkey.<domain>`.
    pub selector: String,
    /// Header canonicalization (default relaxed).
    pub header_canon: Canon,
    /// Body canonicalization (default relaxed).
    pub body_canon: Canon,
    /// Lowercase names of fields to sign when present.
    pub headers: Vec<String>,
    /// `x=`: seconds after signing when the signature expires.
    pub expire_after: Option<u64>,
}

impl Options {
    /// Relaxed/relaxed with [`DEFAULT_HEADERS`].
    pub fn new(domain: &str, selector: &str) -> Options {
        Options {
            domain: domain.to_owned(),
            selector: selector.to_owned(),
            header_canon: Canon::Relaxed,
            body_canon: Canon::Relaxed,
            headers: DEFAULT_HEADERS.iter().map(|s| (*s).to_owned()).collect(),
            expire_after: None,
        }
    }
}

/// Signs messages with one key. Reuses its buffers; keep one per core.
#[derive(Debug)]
pub struct Signer {
    key: PrivateKey,
    opts: Options,
    fields: Vec<(usize, usize)>,
    used: Vec<u16>,
    hdr: Vec<u8>,
    canon_buf: Vec<u8>,
    sig: Vec<u8>,
}

/// Split `msg` into the header block (without the blank line) and body.
fn split(msg: &[u8]) -> Option<(&[u8], &[u8])> {
    if msg.starts_with(b"\r\n") {
        return Some((&[], msg.get(2..).unwrap_or_default()));
    }
    if msg.starts_with(b"\n") {
        return Some((&[], msg.get(1..).unwrap_or_default()));
    }
    // Line by line, so the scan ends with the header block.
    let mut pos = 0;
    loop {
        let lf = pos + mailo_codec::find_byte(b'\n', msg.get(pos..)?)?;
        pos = lf + 1;
        let body = match msg.get(pos..)? {
            [b'\n', ..] => pos + 1,
            [b'\r', b'\n', ..] => pos + 2,
            _ => continue,
        };
        return Some((msg.get(..pos)?, msg.get(body..)?));
    }
}

/// Record the (start, end) of every field in a header block; `end`
/// excludes the final line break.
fn fields(hdr: &[u8], out: &mut Vec<(usize, usize)>) {
    out.clear();
    let mut pos = 0usize;
    while pos < hdr.len() {
        let start = pos;
        let mut end;
        loop {
            let rest = hdr.get(pos..).unwrap_or_default();
            match mailo_codec::find_byte(b'\n', rest) {
                Some(i) => {
                    end = pos + i;
                    pos += i + 1;
                }
                None => {
                    end = hdr.len();
                    pos = hdr.len();
                }
            }
            if !matches!(hdr.get(pos), Some(b' ' | b'\t')) {
                break;
            }
        }
        if end > start && hdr.get(end - 1) == Some(&b'\r') {
            end -= 1;
        }
        out.push((start, end));
    }
}

pub(crate) fn field_name(f: &[u8]) -> &[u8] {
    let n = mailo_codec::find_byte(b':', f).map_or(f, |i| f.get(..i).unwrap_or_default());
    let end = n.iter().rposition(|&c| c != b' ' && c != b'\t').map_or(0, |i| i + 1);
    n.get(..end).unwrap_or_default()
}

impl Signer {
    /// A signer for `key` with `opts`.
    pub fn new(key: PrivateKey, opts: Options) -> Signer {
        Signer {
            key,
            opts,
            fields: Vec::new(),
            used: Vec::new(),
            hdr: Vec::new(),
            canon_buf: Vec::new(),
            sig: Vec::new(),
        }
    }

    /// The `DKIM-Signature` field for `msg` (folded, ending with CRLF),
    /// with `t=` set to `now`. Prepend it to the message.
    pub fn signature(&mut self, msg: &[u8], now: i64) -> Result<&[u8], SignError> {
        let (head, body) = split(msg).ok_or(SignError::NoHeaders)?;
        fields(head, &mut self.fields);
        if !self
            .fields
            .iter()
            .any(|&(s, e)| field_name(head.get(s..e).unwrap_or_default()).eq_ignore_ascii_case(b"from"))
        {
            return Err(SignError::NoFrom);
        }

        // Body hash.
        let mut bctx = digest::Context::new(&digest::SHA256);
        canon::body(self.opts.body_canon, body, &mut bctx);
        let bh = bctx.finish();

        // The signature field, with b= empty.
        let alg: &[u8] = match self.key {
            PrivateKey::Rsa(_) => b"rsa-sha256",
            PrivateKey::Ed25519(_) => b"ed25519-sha256",
        };
        let h = &mut self.hdr;
        h.clear();
        h.extend_from_slice(b"DKIM-Signature: v=1; a=");
        h.extend_from_slice(alg);
        h.extend_from_slice(b"; c=");
        h.extend_from_slice(self.opts.header_canon.name());
        h.push(b'/');
        h.extend_from_slice(self.opts.body_canon.name());
        h.extend_from_slice(b"; d=");
        h.extend_from_slice(self.opts.domain.as_bytes());
        h.extend_from_slice(b"; s=");
        h.extend_from_slice(self.opts.selector.as_bytes());
        h.extend_from_slice(b";\r\n\tt=");
        push_int(h, now);
        if let Some(x) = self.opts.expire_after {
            h.extend_from_slice(b"; x=");
            push_int(h, now.saturating_add(i64::try_from(x).unwrap_or(i64::MAX)));
        }
        h.extend_from_slice(b"; h=");

        // Choose fields bottom-up per RFC 6376 §5.4.2.
        self.used.clear();
        self.used.resize(self.fields.len(), 0);
        let mut hctx = digest::Context::new(&digest::SHA256);
        let mut col = 4usize;
        let mut first = true;
        let mut sign_name = |name: &[u8],
                             h: &mut Vec<u8>,
                             ctx: &mut digest::Context,
                             fields: &[(usize, usize)],
                             used: &mut [u16],
                             buf: &mut Vec<u8>,
                             canon: Canon| {
            // Last unused occurrence.
            let hit = fields.iter().enumerate().rev().find(|&(i, &(s, e))| {
                used.get(i) == Some(&0) && field_name(head.get(s..e).unwrap_or_default()).eq_ignore_ascii_case(name)
            });
            if let Some((i, &(s, e))) = hit {
                if let Some(u) = used.get_mut(i) {
                    *u = 1;
                }
                canon::header(canon, head.get(s..e).unwrap_or_default(), buf);
                ctx.update(buf);
                ctx.update(b"\r\n");
            }
            if !first {
                if col + name.len() + 1 > 74 {
                    h.extend_from_slice(b":\r\n\t ");
                    col = 2;
                } else {
                    h.push(b':');
                    col += 1;
                }
            }
            first = false;
            h.extend_from_slice(name);
            col += name.len();
            hit.is_some()
        };
        let canon = self.opts.header_canon;
        for name in &self.opts.headers {
            let present = self
                .fields
                .iter()
                .any(|&(s, e)| field_name(head.get(s..e).unwrap_or_default()).eq_ignore_ascii_case(name.as_bytes()));
            if present {
                // Sign every occurrence, bottom-up.
                let count = self
                    .fields
                    .iter()
                    .filter(|&&(s, e)| {
                        field_name(head.get(s..e).unwrap_or_default()).eq_ignore_ascii_case(name.as_bytes())
                    })
                    .count();
                for _ in 0..count {
                    sign_name(name.as_bytes(), h, &mut hctx, &self.fields, &mut self.used, &mut self.canon_buf, canon);
                }
            }
        }
        // Oversign From: a null entry no extra From can fill.
        sign_name(b"from", h, &mut hctx, &self.fields, &mut self.used, &mut self.canon_buf, canon);

        h.extend_from_slice(b";\r\n\tbh=");
        base64_encode(bh.as_ref(), h);
        h.extend_from_slice(b";\r\n\tb=");

        // The signature field itself, canonicalized without its CRLF.
        canon::header(canon, h, &mut self.canon_buf);
        hctx.update(&self.canon_buf);
        let hh = hctx.finish();

        self.sig.clear();
        match &self.key {
            PrivateKey::Rsa(k) => {
                self.sig.resize(k.public_modulus_len(), 0);
                k.sign_digest(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &hh, &mut self.sig)
                    .map_err(|_| SignError::Crypto)?;
            }
            PrivateKey::Ed25519(k) => {
                let s = k.sign(hh.as_ref());
                self.sig.extend_from_slice(s.as_ref());
            }
        }
        let mark = self.hdr.len();
        base64_encode(&self.sig, &mut self.hdr);
        // Fold the signature value at 72 columns.
        fold_tail(&mut self.hdr, mark, &mut self.canon_buf);
        self.hdr.extend_from_slice(b"\r\n");
        Ok(&self.hdr)
    }

    /// Append `DKIM-Signature` + `msg` to `out`.
    pub fn sign_into(&mut self, msg: &[u8], now: i64, out: &mut Vec<u8>) -> Result<(), SignError> {
        let s = self.signature(msg, now)?;
        out.reserve(s.len() + msg.len());
        out.extend_from_slice(s);
        out.extend_from_slice(msg);
        Ok(())
    }

    /// The DNS TXT record to publish at `<selector>._domainkey.<domain>`.
    pub fn dns_record(&self) -> Result<String, KeyError> {
        self.key.dns_record()
    }
}

fn push_int(out: &mut Vec<u8>, v: i64) {
    let mut buf = [0u8; 20];
    let mut n = v.unsigned_abs();
    let mut i = buf.len();
    loop {
        i -= 1;
        if let Some(b) = buf.get_mut(i) {
            *b = b'0' + (n % 10) as u8;
        }
        n /= 10;
        if n == 0 || i == 0 {
            break;
        }
    }
    if v < 0 {
        out.push(b'-');
    }
    out.extend_from_slice(buf.get(i..).unwrap_or_default());
}

/// Break `buf[from..]` into 72-byte pieces joined by CRLF TAB.
fn fold_tail(buf: &mut Vec<u8>, from: usize, tmp: &mut Vec<u8>) {
    tmp.clear();
    tmp.extend_from_slice(buf.get(from..).unwrap_or_default());
    buf.truncate(from);
    for (i, chunk) in tmp.chunks(72).enumerate() {
        if i > 0 {
            buf.extend_from_slice(b"\r\n\t");
        }
        buf.extend_from_slice(chunk);
    }
}
