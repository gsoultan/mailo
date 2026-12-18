//! Signature verification (RFC 6376 §6).

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, UnparsedPublicKey};

use crate::canon::{self, Canon, Limit};
use crate::{field_name, fields, split};

/// Why a signature did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// No `DKIM-Signature` field.
    NoSignature,
    /// A required tag is missing or malformed.
    Malformed,
    /// Algorithm or version this verifier doesn't support.
    Unsupported,
    /// `x=` is in the past.
    Expired,
    /// `h=` does not include `from`.
    FromNotSigned,
    /// No key record, or the key was revoked (`p=` empty).
    NoKey,
    /// The body hash does not match: the body changed in transit.
    BodyHashMismatch,
    /// The signature does not match the headers.
    BadSignature,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            VerifyError::NoSignature => "no DKIM-Signature field",
            VerifyError::Malformed => "malformed DKIM-Signature",
            VerifyError::Unsupported => "unsupported DKIM version or algorithm",
            VerifyError::Expired => "DKIM signature expired",
            VerifyError::FromNotSigned => "From is not signed",
            VerifyError::NoKey => "no DKIM key, or key revoked",
            VerifyError::BodyHashMismatch => "body hash mismatch",
            VerifyError::BadSignature => "signature mismatch",
        })
    }
}

impl core::error::Error for VerifyError {}

/// The verified signature's domain and selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// `d=`
    pub domain: String,
    /// `s=`
    pub selector: String,
}

/// Iterate `tag=value` pairs, values trimmed, with their byte ranges.
fn tags(v: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], usize, usize)> + '_ {
    let mut pos = 0usize;
    core::iter::from_fn(move || {
        while pos < v.len() {
            let start = pos;
            let rest = v.get(pos..)?;
            let end = mailo_codec::find_byte(b';', rest).map_or(v.len(), |i| pos + i);
            pos = end + 1;
            let item = v.get(start..end)?;
            let eq = mailo_codec::find_byte(b'=', item)?;
            let name = trim(item.get(..eq)?);
            let value_start = start + eq + 1;
            let value = trim(item.get(eq + 1..)?);
            if !name.is_empty() {
                return Some((name, value, value_start, end));
            }
        }
        None
    })
}

fn trim(s: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n');
    let start = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !ws(c)).map_or(start, |i| i + 1);
    s.get(start..end).unwrap_or_default()
}

fn strip_ws(s: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend(s.iter().copied().filter(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n')));
}

/// Verify the first `DKIM-Signature` of `msg`. `lookup(selector, domain)`
/// returns the TXT record at `<selector>._domainkey.<domain>`. `now` is
/// checked against `x=`.
pub fn verify<F>(msg: &[u8], now: i64, lookup: F) -> Result<Verified, VerifyError>
where
    F: FnOnce(&str, &str) -> Option<String>,
{
    let (head, body) = split(msg).ok_or(VerifyError::NoSignature)?;
    let mut fs = Vec::new();
    fields(head, &mut fs);
    let (sig_idx, &(ss, se)) = fs
        .iter()
        .enumerate()
        .find(|&(_, &(s, e))| field_name(head.get(s..e).unwrap_or_default()).eq_ignore_ascii_case(b"dkim-signature"))
        .ok_or(VerifyError::NoSignature)?;
    let sig_field = head.get(ss..se).unwrap_or_default();
    let colon = mailo_codec::find_byte(b':', sig_field).ok_or(VerifyError::Malformed)?;
    let value = sig_field.get(colon + 1..).unwrap_or_default();

    let (mut v, mut a, mut c, mut d, mut s, mut h, mut bh, mut b, mut l, mut x) =
        (None, None, None, None, None, None, None, None, None, None);
    let mut b_range = (0usize, 0usize);
    for (name, val, vs, ve) in tags(value) {
        match name {
            b"v" => v = Some(val),
            b"a" => a = Some(val),
            b"c" => c = Some(val),
            b"d" => d = Some(val),
            b"s" => s = Some(val),
            b"h" => h = Some(val),
            b"bh" => bh = Some(val),
            b"b" => {
                b = Some(val);
                b_range = (colon + 1 + vs, colon + 1 + ve);
            }
            b"l" => l = Some(val),
            b"x" => x = Some(val),
            _ => {}
        }
    }
    if v != Some(b"1".as_slice()) {
        return Err(VerifyError::Unsupported);
    }
    let (a, d, s, h, bh, b) = match (a, d, s, h, bh, b) {
        (Some(a), Some(d), Some(s), Some(h), Some(bh), Some(b)) => (a, d, s, h, bh, b),
        _ => return Err(VerifyError::Malformed),
    };
    let rsa = if a.eq_ignore_ascii_case(b"rsa-sha256") {
        true
    } else if a.eq_ignore_ascii_case(b"ed25519-sha256") {
        false
    } else {
        return Err(VerifyError::Unsupported);
    };
    let (hc, bc) = match c {
        None => (Canon::Simple, Canon::Simple),
        Some(c) => match mailo_codec::find_byte(b'/', c) {
            Some(i) => (
                Canon::parse(c.get(..i).unwrap_or_default()).ok_or(VerifyError::Malformed)?,
                Canon::parse(c.get(i + 1..).unwrap_or_default()).ok_or(VerifyError::Malformed)?,
            ),
            None => (Canon::parse(c).ok_or(VerifyError::Malformed)?, Canon::Simple),
        },
    };
    if let Some(x) = x {
        let x: i64 = core::str::from_utf8(x).ok().and_then(|x| x.parse().ok()).ok_or(VerifyError::Malformed)?;
        if x < now {
            return Err(VerifyError::Expired);
        }
    }
    let mut hnames = Vec::new();
    strip_ws(h, &mut hnames);
    if !hnames.split(|&c| c == b':').any(|n| n.eq_ignore_ascii_case(b"from")) {
        return Err(VerifyError::FromNotSigned);
    }

    // Body hash.
    let mut bctx = digest::Context::new(&digest::SHA256);
    match l {
        Some(l) => {
            let left: u64 = core::str::from_utf8(l).ok().and_then(|l| l.parse().ok()).ok_or(VerifyError::Malformed)?;
            canon::body(bc, body, &mut Limit { inner: &mut bctx, left });
        }
        None => canon::body(bc, body, &mut bctx),
    }
    let mut want_bh = Vec::new();
    let mut tmp = Vec::new();
    strip_ws(bh, &mut tmp);
    mailo_codec::base64_decode(&tmp, &mut want_bh).map_err(|_| VerifyError::Malformed)?;
    if bctx.finish().as_ref() != want_bh.as_slice() {
        return Err(VerifyError::BodyHashMismatch);
    }

    // Header hash.
    let mut hctx = digest::Context::new(&digest::SHA256);
    let mut used = vec![false; fs.len()];
    if let Some(u) = used.get_mut(sig_idx) {
        *u = true;
    }
    let mut buf = Vec::new();
    for name in hnames.split(|&c| c == b':') {
        let hit = fs.iter().enumerate().rev().find(|&(i, &(s, e))| {
            used.get(i) == Some(&false) && field_name(head.get(s..e).unwrap_or_default()).eq_ignore_ascii_case(name)
        });
        if let Some((i, &(s, e))) = hit {
            if let Some(u) = used.get_mut(i) {
                *u = true;
            }
            canon::header(hc, head.get(s..e).unwrap_or_default(), &mut buf);
            hctx.update(&buf);
            hctx.update(b"\r\n");
        }
    }
    // The signature field with the b= value removed.
    let mut stripped = Vec::with_capacity(sig_field.len());
    stripped.extend_from_slice(sig_field.get(..b_range.0).unwrap_or_default());
    // RFC 6376 §3.5: the b= value, including surrounding whitespace, is
    // treated as the empty string.
    stripped.extend_from_slice(sig_field.get(b_range.1..).unwrap_or_default());
    canon::header(hc, &stripped, &mut buf);
    hctx.update(&buf);
    let hh = hctx.finish();

    let ds = core::str::from_utf8(d).map_err(|_| VerifyError::Malformed)?;
    let sel = core::str::from_utf8(s).map_err(|_| VerifyError::Malformed)?;
    let record = lookup(sel, ds).ok_or(VerifyError::NoKey)?;
    let mut p = None;
    let mut k_ok = true;
    for (name, val, _, _) in tags(record.as_bytes()) {
        match name {
            b"p" => p = Some(val),
            b"k" => k_ok = val.eq_ignore_ascii_case(if rsa { b"rsa" } else { b"ed25519" }),
            _ => {}
        }
    }
    let p = p.filter(|p| !p.is_empty()).ok_or(VerifyError::NoKey)?;
    if !k_ok {
        return Err(VerifyError::Unsupported);
    }
    let mut key = Vec::new();
    strip_ws(p, &mut tmp);
    mailo_codec::base64_decode(&tmp, &mut key).map_err(|_| VerifyError::NoKey)?;
    let mut sig = Vec::new();
    strip_ws(b, &mut tmp);
    mailo_codec::base64_decode(&tmp, &mut sig).map_err(|_| VerifyError::Malformed)?;
    let ok = if rsa {
        UnparsedPublicKey::new(&RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &key).verify_digest(&hh, &sig).is_ok()
    } else {
        UnparsedPublicKey::new(&ED25519, &key).verify(hh.as_ref(), &sig).is_ok()
    };
    if ok { Ok(Verified { domain: ds.to_owned(), selector: sel.to_owned() }) } else { Err(VerifyError::BadSignature) }
}
