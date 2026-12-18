//! Signing keys.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, RsaKeyPair};

/// A DKIM signing key.
pub enum PrivateKey {
    /// RSA, 1024–8192 bits (2048 recommended, RFC 8301).
    Rsa(RsaKeyPair),
    /// Ed25519 (RFC 8463).
    Ed25519(Ed25519KeyPair),
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print key material.
        match self {
            PrivateKey::Rsa(k) => write!(f, "PrivateKey::Rsa({} bits)", k.public_modulus_len() * 8),
            PrivateKey::Ed25519(_) => f.write_str("PrivateKey::Ed25519"),
        }
    }
}

/// Why a key could not be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// No PEM block, or a block of an unsupported type.
    NotPem,
    /// The PEM body is not valid base64.
    BadBase64,
    /// The DER is not an RSA or Ed25519 private key, or the key is
    /// rejected (too small, inconsistent).
    Rejected,
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            KeyError::NotPem => "no supported PEM private key block",
            KeyError::BadBase64 => "PEM body is not valid base64",
            KeyError::Rejected => "private key rejected",
        })
    }
}

impl core::error::Error for KeyError {}

/// Find the first `-----BEGIN <label>-----` block and decode its body.
fn pem_block(pem: &[u8]) -> Result<(&[u8], Vec<u8>), KeyError> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    let b = mailo_codec::find(BEGIN, pem).ok_or(KeyError::NotPem)?;
    let after = pem.get(b + BEGIN.len()..).ok_or(KeyError::NotPem)?;
    let le = mailo_codec::find(b"-----", after).ok_or(KeyError::NotPem)?;
    let label = after.get(..le).ok_or(KeyError::NotPem)?;
    let body = after.get(le + 5..).ok_or(KeyError::NotPem)?;
    let end = mailo_codec::find(b"-----END ", body).ok_or(KeyError::NotPem)?;
    let mut der = Vec::new();
    mailo_codec::base64_decode(body.get(..end).unwrap_or_default(), &mut der).map_err(|_| KeyError::BadBase64)?;
    Ok((label, der))
}

impl PrivateKey {
    /// Load a PEM key: `RSA PRIVATE KEY` (PKCS#1) or `PRIVATE KEY`
    /// (PKCS#8, RSA or Ed25519).
    pub fn from_pem(pem: &[u8]) -> Result<PrivateKey, KeyError> {
        let (label, der) = pem_block(pem)?;
        match label {
            b"RSA PRIVATE KEY" => PrivateKey::from_pkcs1_der(&der),
            b"PRIVATE KEY" => PrivateKey::from_pkcs8_der(&der),
            _ => Err(KeyError::NotPem),
        }
    }

    /// Load a PKCS#1 `RSAPrivateKey`.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<PrivateKey, KeyError> {
        RsaKeyPair::from_der(der).map(PrivateKey::Rsa).map_err(|_| KeyError::Rejected)
    }

    /// Load a PKCS#8 RSA or Ed25519 key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<PrivateKey, KeyError> {
        if let Ok(k) = RsaKeyPair::from_pkcs8(der) {
            return Ok(PrivateKey::Rsa(k));
        }
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map(PrivateKey::Ed25519).map_err(|_| KeyError::Rejected)
    }

    /// The `p=` value: base64 SubjectPublicKeyInfo for RSA, the raw 32-byte
    /// key for Ed25519 (RFC 8463 §4.2).
    pub fn public_key_b64(&self) -> Result<String, KeyError> {
        let mut out = Vec::new();
        match self {
            PrivateKey::Rsa(k) => {
                let der = k.public_key().as_der().map_err(|_| KeyError::Rejected)?;
                mailo_codec::base64_encode(der.as_ref(), &mut out);
            }
            PrivateKey::Ed25519(k) => mailo_codec::base64_encode(k.public_key().as_ref(), &mut out),
        }
        String::from_utf8(out).map_err(|_| KeyError::Rejected)
    }

    /// The TXT record for `<selector>._domainkey.<domain>`.
    pub fn dns_record(&self) -> Result<String, KeyError> {
        let k = match self {
            PrivateKey::Rsa(_) => "rsa",
            PrivateKey::Ed25519(_) => "ed25519",
        };
        Ok(format!("v=DKIM1; k={k}; p={}", self.public_key_b64()?))
    }
}
