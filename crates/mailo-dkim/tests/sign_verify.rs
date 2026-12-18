//! DKIM sign/verify round trips, tampering, expiry and key loading.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{Ed25519KeyPair, RsaKeyPair};
use mailo_dkim::{Canon, Options, PrivateKey, Signer, VerifyError, verify};

const NOW: i64 = 1_797_596_436;

fn rsa() -> Option<PrivateKey> {
    let k = RsaKeyPair::generate(KeySize::Rsa2048).ok()?;
    let der = k.as_der().ok()?;
    PrivateKey::from_pkcs8_der(der.as_ref()).ok()
}

fn ed() -> Option<PrivateKey> {
    let doc = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).ok()?;
    PrivateKey::from_pkcs8_der(doc.as_ref()).ok()
}

fn msg() -> Vec<u8> {
    let mut m = b"From: Alice <a@example.com>\r\nTo: b@example.net\r\nSubject: hello   there\r\n  folded\r\nDate: Fri, 18 Dec 2026 12:20:36 +0000\r\nX-Unsigned: 1\r\n\r\n".to_vec();
    for i in 0..200 {
        m.extend_from_slice(format!("line {i} with  some\tspacing  \r\n").as_bytes());
    }
    m.extend_from_slice(b"aGVsbG8gd29ybGQ=\r\n\r\n\r\n");
    m
}

fn sign(key: PrivateKey, hc: Canon, bc: Canon, m: &[u8]) -> (Vec<u8>, String) {
    let mut o = Options::new("example.com", "s1");
    o.header_canon = hc;
    o.body_canon = bc;
    let mut s = Signer::new(key, o);
    let rec = s.dns_record().unwrap_or_default();
    let mut out = Vec::new();
    assert_eq!(s.sign_into(m, NOW, &mut out), Ok(()));
    (out, rec)
}

#[test]
fn round_trips_all_canon_and_keys() {
    for make in [rsa as fn() -> Option<PrivateKey>, ed] {
        for hc in [Canon::Simple, Canon::Relaxed] {
            for bc in [Canon::Simple, Canon::Relaxed] {
                let Some(k) = make() else { panic!("keygen") };
                let (signed, rec) = sign(k, hc, bc, &msg());
                let r = verify(&signed, NOW, |s, d| (s == "s1" && d == "example.com").then(|| rec.clone()));
                assert!(r.is_ok(), "{hc:?}/{bc:?}: {r:?}\n{}", String::from_utf8_lossy(&signed[..600]));
                for line in signed.split(|&c| c == b'\n').take(8) {
                    assert!(line.len() <= 80, "{}", String::from_utf8_lossy(line));
                }
            }
        }
    }
}

#[test]
fn detects_tampering() {
    let Some(k) = rsa() else { panic!("keygen") };
    let (signed, rec) = sign(k, Canon::Relaxed, Canon::Relaxed, &msg());
    let look = |_: &str, _: &str| Some(rec.clone());
    let s = String::from_utf8_lossy(&signed).to_string();

    let body = s.replace("line 7 with", "line 8 with");
    assert_eq!(verify(body.as_bytes(), NOW, look), Err(VerifyError::BodyHashMismatch));
    let subj = s.replace("hello   there", "hullo there");
    assert_eq!(verify(subj.as_bytes(), NOW, look), Err(VerifyError::BadSignature));
    // A second From prepended: oversigning catches it.
    let extra = s.replacen("From: Alice", "From: Mallory <m@evil.example>\r\nFrom: Alice", 1);
    assert_eq!(verify(extra.as_bytes(), NOW, look), Err(VerifyError::BadSignature));
    // Unsigned header changes don't matter; relaxed whitespace changes don't either.
    let ok = s.replace("X-Unsigned: 1", "X-Unsigned: 2").replace("hello   there", "hello there");
    assert!(verify(ok.as_bytes(), NOW, look).is_ok());
    assert_eq!(verify(&signed, NOW, |_, _| None), Err(VerifyError::NoKey));
    assert_eq!(verify(&signed, NOW, |_, _| Some("v=DKIM1; p=".into())), Err(VerifyError::NoKey));
    assert_eq!(verify(&msg(), NOW, look), Err(VerifyError::NoSignature));
}

#[test]
fn expiry() {
    let Some(k) = ed() else { panic!("keygen") };
    let mut o = Options::new("example.com", "s1");
    o.expire_after = Some(60);
    let mut s = Signer::new(k, o);
    let rec = s.dns_record().unwrap_or_default();
    let mut out = Vec::new();
    assert_eq!(s.sign_into(&msg(), NOW, &mut out), Ok(()));
    assert!(verify(&out, NOW + 30, |_, _| Some(rec.clone())).is_ok());
    assert_eq!(verify(&out, NOW + 61, |_, _| Some(rec.clone())), Err(VerifyError::Expired));
}

#[test]
fn pem_loading() {
    let Some(k) = rsa() else { panic!("keygen") };
    let _ = k;
    let kp = RsaKeyPair::generate(KeySize::Rsa2048).ok();
    let der = kp.as_ref().and_then(|k| k.as_der().ok());
    let mut b64 = Vec::new();
    mailo_codec::base64_encode_mime(der.as_ref().map(|d| d.as_ref()).unwrap_or_default(), &mut b64);
    let pem =
        format!("junk\n-----BEGIN PRIVATE KEY-----\n{}-----END PRIVATE KEY-----\n", String::from_utf8_lossy(&b64));
    assert!(PrivateKey::from_pem(pem.as_bytes()).is_ok());
    assert!(PrivateKey::from_pem(b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----").is_err());
    assert!(PrivateKey::from_pem(b"nothing").is_err());
}

#[test]
fn no_from_is_refused() {
    let Some(k) = ed() else { panic!("keygen") };
    let mut s = Signer::new(k, Options::new("example.com", "s1"));
    assert_eq!(s.signature(b"To: x@y.z\r\n\r\nbody", NOW).err(), Some(mailo_dkim::SignError::NoFrom));
    assert_eq!(s.signature(b"no header block", NOW).err(), Some(mailo_dkim::SignError::NoHeaders));
}
