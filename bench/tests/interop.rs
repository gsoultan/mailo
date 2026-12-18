//! mailo's output read by other implementations, and theirs by mailo.
use aws_lc_rs::encoding::AsDer;
use mail_auth::headers::HeaderWriter;
use mailo::{dkim, mime};

#[test]
fn mail_parser_reads_mailo_messages() {
    let atts = [
        mime::Attachment { filename: "a.txt", data: b"Some data", ..Default::default() },
        mime::Attachment {
            filename: "r\u{e9}sum\u{e9}.pdf",
            content_type: "application/pdf",
            data: &[0, 1, 2, 255],
            ..Default::default()
        },
        mime::Attachment { filename: "logo.png", content_type: "image/png", data: b"\x89PNG", content_id: "logo@x" },
    ];
    let e = mime::Email {
        from: "\u{c9}milie <e@example.com>",
        to: &["\"Doe, John\" <j@example.com>", "k@example.com"],
        subject: "Caf\u{e9} \u{2014} r\u{e9}union with a long subject line that has to be folded somewhere",
        text: "plain \u{e9}".as_bytes(),
        html: b"<p>hi <img src=\"cid:logo@x\"></p>",
        attachments: &atts,
        ..Default::default()
    };
    let mut r = mime::Renderer::new();
    let raw = r.render(&e).unwrap().to_vec();
    let m = mail_parser::MessageParser::default().parse(&raw).unwrap();
    assert_eq!(m.subject(), Some(e.subject));
    let from = m.from().unwrap().first().unwrap();
    assert_eq!(from.name(), Some("\u{c9}milie"));
    assert_eq!(from.address(), Some("e@example.com"));
    let to: Vec<_> =
        m.to().unwrap().mailboxes().map(|a| (a.name().map(str::to_owned), a.address().map(str::to_owned))).collect();
    assert_eq!(to[0], (Some("Doe, John".into()), Some("j@example.com".into())));
    assert_eq!(to[1].1.as_deref(), Some("k@example.com"));
    assert_eq!(m.body_text(0).as_deref(), Some("plain \u{e9}"));
    assert_eq!(m.body_html(0).as_deref(), Some("<p>hi <img src=\"cid:logo@x\"></p>"));
    let names: Vec<_> =
        m.attachments().map(|a| (a.attachment_name().map(str::to_owned), a.decoded().to_vec())).collect();
    assert!(names.contains(&(Some("a.txt".into()), b"Some data".to_vec())), "{names:?}");
    assert!(names.contains(&(Some("r\u{e9}sum\u{e9}.pdf".into()), vec![0, 1, 2, 255])), "{names:?}");
}

#[test]
fn mailo_reads_lettre_and_mail_builder_messages() {
    use lettre::message::{Attachment, MultiPart, SinglePart};
    let m = lettre::Message::builder()
        .from("\u{c9}milie <e@example.com>".parse().unwrap())
        .to("Doe <j@example.com>".parse().unwrap())
        .subject("Caf\u{e9}")
        .multipart(
            MultiPart::mixed()
                .multipart(MultiPart::alternative_plain_html("plain \u{e9}".to_string(), "<p>hi</p>".to_string()))
                .singlepart(Attachment::new("a.txt".into()).body(b"Some data".to_vec(), "text/plain".parse().unwrap())),
        )
        .unwrap();
    let raw = m.formatted();
    let mut x = mime::Extracted::new();
    x.read(&raw).unwrap();
    assert_eq!(x.subject(), "Caf\u{e9}");
    assert_eq!(x.to().next(), Some(("Doe", "j@example.com")));
    assert_eq!(x.text(), "plain \u{e9}".as_bytes());
    assert_eq!(x.html(), b"<p>hi</p>");
    let a: Vec<_> = x.attachments().collect();
    assert_eq!((a[0].filename, a[0].data), ("a.txt", &b"Some data"[..]));
    let _ = SinglePart::plain(String::new());

    let raw = mail_builder::MessageBuilder::new()
        .from(("\u{c9}milie", "e@example.com"))
        .to(vec![("Doe, John", "j@example.com")])
        .subject("Caf\u{e9}")
        .text_body("plain \u{e9}")
        .html_body("<p>hi</p>")
        .attachment("application/pdf", "r\u{e9}sum\u{e9}.pdf", &[1u8, 2, 3][..])
        .write_to_vec()
        .unwrap();
    x.read(&raw).unwrap();
    assert_eq!(x.subject(), "Caf\u{e9}");
    assert_eq!(x.from(), "\u{c9}milie <e@example.com>");
    assert_eq!(x.to().next(), Some(("Doe, John", "j@example.com")));
    assert_eq!(x.text(), "plain \u{e9}".as_bytes());
    assert_eq!(x.html(), b"<p>hi</p>");
    let a: Vec<_> = x.attachments().collect();
    assert_eq!((a[0].filename, a[0].data), ("r\u{e9}sum\u{e9}.pdf", &[1u8, 2, 3][..]));
}

#[test]
fn mailo_verifies_mail_auth_signatures() {
    let msg = b"From: Alice <a@example.com>\r\nTo: b@example.net\r\nSubject: hello  there\r\n\r\nline  one \r\nline two\r\n\r\n";
    let rsa = aws_lc_rs::signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let der = rsa.as_der().unwrap().as_ref().to_vec();
    let record = dkim::PrivateKey::from_pkcs8_der(&der).unwrap().dns_record().unwrap();
    for (hc, bc) in [
        (mail_auth::dkim::Canonicalization::Relaxed, mail_auth::dkim::Canonicalization::Relaxed),
        (mail_auth::dkim::Canonicalization::Simple, mail_auth::dkim::Canonicalization::Simple),
        (mail_auth::dkim::Canonicalization::Relaxed, mail_auth::dkim::Canonicalization::Simple),
    ] {
        #[allow(deprecated)]
        let k = mail_auth::crypto::RsaKey::<mail_auth::crypto::Sha256>::from_pkcs8_der(&der).unwrap();
        let sig = mail_auth::dkim::DkimSigner::from_key(k)
            .domain("example.com")
            .selector("s1")
            .headers(["From", "To", "Subject"])
            .header_canonicalization(hc)
            .body_canonicalization(bc)
            .sign(msg)
            .unwrap();
        let mut signed = sig.to_header().into_bytes();
        signed.extend_from_slice(msg);
        let r = dkim::verify(&signed, 0, |s, d| (s == "s1" && d == "example.com").then(|| record.clone()));
        assert!(r.is_ok(), "{r:?}: {}", String::from_utf8_lossy(&signed));
    }
    let ed = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let record = dkim::PrivateKey::from_pkcs8_der(ed.as_ref()).unwrap().dns_record().unwrap();
    let k = mail_auth::crypto::Ed25519Key::from_pkcs8_maybe_unchecked_der(ed.as_ref()).unwrap();
    let sig = mail_auth::dkim::DkimSigner::from_key(k)
        .domain("example.com")
        .selector("s1")
        .headers(["From", "To"])
        .sign(msg)
        .unwrap();
    let mut signed = sig.to_header().into_bytes();
    signed.extend_from_slice(msg);
    let r = dkim::verify(&signed, 0, |_, _| Some(record.clone()));
    assert!(r.is_ok(), "{r:?}: {} {:?}", String::from_utf8_lossy(&signed), record);
}

#[test]
fn ed25519_mail_auth_many_keys() {
    let msg = b"From: Alice <a@example.com>\r\nTo: b@example.net\r\nSubject: hello  there\r\n\r\nline  one \r\nline two\r\n\r\n";
    for _ in 0..300 {
        let ed = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let record = dkim::PrivateKey::from_pkcs8_der(ed.as_ref()).unwrap().dns_record().unwrap();
        let k = mail_auth::crypto::Ed25519Key::from_pkcs8_maybe_unchecked_der(ed.as_ref()).unwrap();
        let sig = mail_auth::dkim::DkimSigner::from_key(k)
            .domain("example.com")
            .selector("s1")
            .headers(["From", "To"])
            .sign(msg)
            .unwrap();
        let mut signed = sig.to_header().into_bytes();
        signed.extend_from_slice(msg);
        let r = dkim::verify(&signed, 0, |_, _| Some(record.clone()));
        assert!(r.is_ok(), "{r:?}: {} {:?}", String::from_utf8_lossy(&signed), record);
    }
}

#[test]
fn mail_builder_encoding_for_long_ascii_line() {
    let body = "x".repeat(4096);
    let mut out = Vec::new();
    mail_builder::MessageBuilder::new()
        .from("a@example.com")
        .to("b@example.com")
        .body(mail_builder::mime::MimePart::new("text/plain; charset=utf-8", body.as_str()))
        .write_to(&mut out)
        .unwrap();
    let s = String::from_utf8(out).unwrap();
    // It must not emit a 4096-byte line (RFC 5322 limit is 998).
    assert!(s.split("\r\n").all(|l| l.len() <= 998), "{}", &s[..400]);
    println!("{}", &s[..s.find("\r\n\r\n").unwrap()]);
}
