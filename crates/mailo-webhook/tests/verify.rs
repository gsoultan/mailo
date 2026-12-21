//! Signature checks for all four providers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, missing_docs)]

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair};
use mailo_webhook::{VerifyError, mailgun, postmark, sendgrid, sns};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn b64(b: &[u8]) -> String {
    let mut out = Vec::new();
    mailo_codec::base64_encode(b, &mut out);
    String::from_utf8(out).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn mailgun_hmac() {
    let key = "key-3ax6xnjp29jd6fds4gc373sgvjxteol0";
    let ts = "1529006854";
    let token = "a8ce0edb2dd8301dee6c2405235584e45aa91d1e9f979f3de0";
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()), format!("{ts}{token}").as_bytes());
    let sig = hex(tag.as_ref());
    let v = mailgun::Verifier::new(key);
    let now = 1_529_006_900;
    assert_eq!(v.verify(ts.as_bytes(), token.as_bytes(), sig.as_bytes(), now), Ok(()));
    assert_eq!(v.verify(ts.as_bytes(), token.as_bytes(), sig.to_uppercase().as_bytes(), now), Ok(()));
    let body = format!(
        r#"{{"signature": {{"timestamp": "{ts}", "token": "{token}", "signature": "{sig}"}}, "event-data": {{"event": "delivered"}}}}"#
    );
    assert_eq!(v.verify_body(body.as_bytes(), now), Ok(()));
    assert_eq!(v.verify_body(body.as_bytes(), now + 301), Err(VerifyError::Expired));
    assert_eq!(v.verify_body(body.as_bytes(), now - 400), Err(VerifyError::Expired));
    let mut wrong = sig.clone().into_bytes();
    wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
    assert_eq!(v.verify(ts.as_bytes(), token.as_bytes(), &wrong, now), Err(VerifyError::Invalid));
    assert_eq!(v.verify(ts.as_bytes(), b"other", sig.as_bytes(), now), Err(VerifyError::Invalid));
    assert_eq!(v.verify(ts.as_bytes(), token.as_bytes(), &sig.as_bytes()[..10], now), Err(VerifyError::Invalid));
    assert_eq!(v.verify(b"", token.as_bytes(), sig.as_bytes(), now), Err(VerifyError::Missing));
    assert_eq!(v.verify(b"-1", token.as_bytes(), sig.as_bytes(), now), Err(VerifyError::Invalid));
    assert_eq!(v.verify_body(b"{}", now), Err(VerifyError::Missing));
    assert_eq!(mailgun::Verifier::new("").verify_body(body.as_bytes(), now), Err(VerifyError::NoKey));
    let mut wide = mailgun::Verifier::new(key);
    wide.set_tolerance(Duration::from_secs(3600));
    assert_eq!(wide.verify_body(body.as_bytes(), now + 3000), Ok(()));
}

/// The P-256 SubjectPublicKeyInfo prefix, before the 65-byte point.
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[test]
fn sendgrid_ecdsa() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let mut spki = P256_SPKI.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    let v = sendgrid::Verifier::new(&b64(&spki)).unwrap();

    let body = br#"[{"email":"example@test.com","event":"processed","timestamp":1600112492}]"#;
    let ts = "1600112502";
    let mut msg = ts.as_bytes().to_vec();
    msg.extend_from_slice(body);
    let sig = b64(pair.sign(&rng, &msg).unwrap().as_ref());
    let now = 1_600_112_510;
    assert_eq!(v.verify(sig.as_bytes(), ts.as_bytes(), body, now), Ok(()));
    assert_eq!(v.verify(sig.as_bytes(), ts.as_bytes(), &body[..body.len() - 1], now), Err(VerifyError::Invalid));
    assert_eq!(v.verify(sig.as_bytes(), b"1600112503", body, now), Err(VerifyError::Invalid));
    assert_eq!(v.verify(sig.as_bytes(), ts.as_bytes(), body, now + 1000), Err(VerifyError::Expired));
    assert_eq!(v.verify(b"", ts.as_bytes(), body, now), Err(VerifyError::Missing));
    assert_eq!(v.verify(b"!!", ts.as_bytes(), body, now), Err(VerifyError::Invalid));
    assert_eq!(v.verify(sig.as_bytes(), b"16001125x2", body, now), Err(VerifyError::Invalid));
    assert!(matches!(sendgrid::Verifier::new(""), Err(VerifyError::NoKey)));
    assert!(matches!(sendgrid::Verifier::new("AAAA"), Err(VerifyError::BadKey)));
    // Then the events parse.
    assert_eq!(sendgrid::events(body).unwrap().count(), 1);
}

#[test]
fn postmark_basic() {
    let v = postmark::Verifier::new("user", "p@ss:word");
    let good = format!("Basic {}", b64(b"user:p@ss:word"));
    assert_eq!(v.verify(good.as_bytes()), Ok(()));
    assert_eq!(v.verify(format!("basic  {}  ", b64(b"user:p@ss:word")).as_bytes()), Ok(()));
    assert_eq!(v.verify(format!("Basic {}", b64(b"user:wrong")).as_bytes()), Err(VerifyError::Invalid));
    assert_eq!(v.verify(format!("Bearer {}", b64(b"user:p@ss:word")).as_bytes()), Err(VerifyError::Invalid));
    assert_eq!(v.verify(b""), Err(VerifyError::Missing));
    assert_eq!(v.verify(b"Basic"), Err(VerifyError::Invalid));
    assert_eq!(postmark::Verifier::new("", "").verify(good.as_bytes()), Err(VerifyError::NoKey));
}

const CERT_URL: &str = "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-test.pem";

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A signed SNS message, its fields in a scrambled order.
fn signed(version: &str, fields: &[(&str, &str)]) -> Vec<u8> {
    let key = RsaKeyPair::from_pkcs8(include_bytes!("data/test-sns-key.pk8")).unwrap();
    let mut order: Vec<_> = fields.to_vec();
    order.sort_by(|a, b| a.0.cmp(b.0));
    let mut canon = String::new();
    for (k, v) in &order {
        if ["Message", "MessageId", "Subject", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"].contains(k) {
            canon.push_str(&format!("{k}\n{v}\n"));
        }
    }
    assert_eq!(version, "2", "aws-lc-rs cannot sign with SHA-1: version 1 is a fixture");
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), canon.as_bytes(), &mut sig).unwrap();
    let mut body = String::from("{\n");
    for (k, v) in fields.iter().rev() {
        body.push_str(&format!("  {} : {},\n", json_str(k), json_str(v)));
    }
    body.push_str(&format!(
        "  \"SignatureVersion\" : \"{version}\",\n  \"Signature\" : \"{}\",\n  \"SigningCertURL\" : \"{CERT_URL}\"\n}}",
        b64(&sig)
    ));
    body.into_bytes()
}

const MESSAGE: &str = r#"{"notificationType":"Bounce","bounce":{"bounceType":"Permanent","bouncedRecipients":[{"emailAddress":"jane@example.com"}]},"mail":{"messageId":"m\u00e9"}}"#;

fn notification(version: &str) -> Vec<u8> {
    if version == "1" {
        // The same message, signed with `openssl dgst -sha1 -sign`.
        return include_bytes!("data/sns-v1.json").to_vec();
    }
    signed(
        version,
        &[
            ("Type", "Notification"),
            ("MessageId", "22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324"),
            ("TopicArn", "arn:aws:sns:us-west-2:123456789012:MyTopic"),
            ("Subject", "Amazon SES Email Event Notification"),
            ("Message", MESSAGE),
            ("Timestamp", "2026-12-14T00:54:06.655Z"),
            ("UnsubscribeURL", "https://sns.us-west-2.amazonaws.com/?Action=Unsubscribe"),
        ],
    )
}

#[test]
fn sns_signatures() {
    let v = sns::Verifier::new(&["arn:aws:sns:us-west-2:123456789012:MyTopic"]);
    v.add_certificate(CERT_URL, include_bytes!("data/test-sns.pem")).unwrap();
    for version in ["1", "2"] {
        let body = notification(version);
        let env = sns::Envelope::parse(&body).unwrap();
        assert_eq!(v.verify_cached(&env), Ok(()), "version {version}");
        assert_eq!(kinetio::block_on(v.verify(&env)), Ok(()));
        // The verified message then yields its events.
        let mut msg = Vec::new();
        env.message_into(&mut msg);
        assert_eq!(msg, MESSAGE.as_bytes());
        assert!(mailo_webhook::ses::events(&msg).unwrap().next().unwrap().is_hard_bounce());
    }

    // A subscription confirmation signs SubscribeURL and Token as well.
    let confirm = signed(
        "2",
        &[
            ("Type", "SubscriptionConfirmation"),
            ("MessageId", "165545c9-2a5c-472c-8df2-7ff2be2b3b1b"),
            (
                "Token",
                "2336412f37fb687f5d51e6e241d09c805a5a57b30d712f794cc5f6a988666d92768dd60a747ba6f3beb71854e285d6ad02428b09ceece29417f1f02d609c582afbacc99c583a916b9981dd2728f4ae6fdb82efd087cc3b7849e05798d2d2785c03b0879594eeac82c01f235d0e717736",
            ),
            ("TopicArn", "arn:aws:sns:us-west-2:123456789012:MyTopic"),
            (
                "Message",
                "You have chosen to subscribe to the topic arn:aws:sns:us-west-2:123456789012:MyTopic.\nTo confirm the subscription, visit the SubscribeURL included in this message.",
            ),
            (
                "SubscribeURL",
                "https://sns.us-west-2.amazonaws.com/?Action=ConfirmSubscription&TopicArn=arn:aws:sns:us-west-2:123456789012:MyTopic&Token=2336412f37",
            ),
            ("Timestamp", "2012-04-26T20:45:04.751Z"),
        ],
    );
    let env = sns::Envelope::parse(&confirm).unwrap();
    assert_eq!(env.kind, sns::MessageType::SubscriptionConfirmation);
    assert_eq!(v.verify_cached(&env), Ok(()));

    // Tampering anywhere in a signed field fails.
    let body = notification("2");
    let tampered = String::from_utf8(body.clone()).unwrap().replace("jane@example.com", "john@example.com");
    assert_eq!(v.verify_cached(&sns::Envelope::parse(tampered.as_bytes()).unwrap()), Err(VerifyError::Invalid));
    // Claiming the other hash fails.
    let swapped = String::from_utf8(body.clone())
        .unwrap()
        .replace("\"SignatureVersion\" : \"2\"", "\"SignatureVersion\" : \"1\"");
    assert_eq!(v.verify_cached(&sns::Envelope::parse(swapped.as_bytes()).unwrap()), Err(VerifyError::Invalid));
    let v3 = String::from_utf8(body.clone())
        .unwrap()
        .replace("\"SignatureVersion\" : \"2\"", "\"SignatureVersion\" : \"3\"");
    assert_eq!(v.verify_cached(&sns::Envelope::parse(v3.as_bytes()).unwrap()), Err(VerifyError::Invalid));
    // Topic allow-list.
    let other = sns::Verifier::new(&["arn:aws:sns:us-west-2:123456789012:Other"]);
    other.add_certificate(CERT_URL, include_bytes!("data/test-sns.pem")).unwrap();
    assert_eq!(other.verify_cached(&sns::Envelope::parse(&body).unwrap()), Err(VerifyError::Topic));
    // Cert URL checks.
    let evil = String::from_utf8(body.clone())
        .unwrap()
        .replace("sns.us-west-2.amazonaws.com/Simple", "evil.example.com/Simple");
    assert_eq!(v.verify_cached(&sns::Envelope::parse(evil.as_bytes()).unwrap()), Err(VerifyError::CertUrl));
    // Type check.
    let typ = String::from_utf8(body.clone()).unwrap().replace("\"Notification\"", "\"Mystery\"");
    assert_eq!(v.verify_cached(&sns::Envelope::parse(typ.as_bytes()).unwrap()), Err(VerifyError::Type));
    // Uncached cert: the sync check says so.
    let fresh = sns::Verifier::new(&[]);
    assert!(matches!(fresh.verify_cached(&sns::Envelope::parse(&body).unwrap()), Err(VerifyError::Cert(_))));
    assert_eq!(
        fresh.add_certificate("https://evil.example.com/x.pem", include_bytes!("data/test-sns.pem")),
        Err(VerifyError::CertUrl)
    );
    assert!(matches!(fresh.add_certificate(CERT_URL, b"junk"), Err(VerifyError::Cert(_))));
}

/// A real AWS SNS signing certificate parses (its key is what we verify with).
#[test]
fn aws_certificate_parses() {
    let v = sns::Verifier::new(&[]);
    assert_eq!(v.add_certificate(CERT_URL, include_bytes!("data/aws-sns.pem")), Ok(()));
}

/// A cache miss fetches the certificate once; later checks use the cache.
#[test]
fn sns_fetches_and_caches() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let pem = include_bytes!("data/test-sns.pem");
        write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nContent-Length: {}\r\n\r\n", pem.len())
            .unwrap();
        s.write_all(pem).unwrap();
        String::from_utf8(req).unwrap()
    });
    let mut v = sns::Verifier::new(&[]);
    v.set_fetch_base(&format!("http://127.0.0.1:{port}"));
    let body = notification("2");
    let env = sns::Envelope::parse(&body).unwrap();
    assert_eq!(kinetio::block_on(v.verify(&env)), Ok(()));
    let req = server.join().unwrap();
    assert!(req.starts_with("GET /SimpleNotificationService-test.pem HTTP/1.1\r\n"), "{req}");
    // The listener is gone: a second fetch would fail.
    assert_eq!(kinetio::block_on(v.verify(&env)), Ok(()));
    assert_eq!(v.verify_cached(&env), Ok(()));
}

/// A fetch that gets an error status is refused and not cached.
#[test]
fn sns_fetch_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).unwrap();
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    let mut v = sns::Verifier::new(&[]);
    v.set_fetch_base(&format!("http://127.0.0.1:{port}"));
    let body = notification("1");
    let env = sns::Envelope::parse(&body).unwrap();
    assert!(matches!(kinetio::block_on(v.verify(&env)), Err(VerifyError::Cert(_))));
    server.join().unwrap();
    assert!(matches!(v.verify_cached(&env), Err(VerifyError::Cert(_))));
}
