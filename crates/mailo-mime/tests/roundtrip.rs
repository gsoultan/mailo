//! Render, then parse back, every message shape.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use mailo_mime::{Attachment, Email, Extracted, RenderError, Renderer};

fn round(e: &Email<'_>) -> (String, Extracted) {
    let mut r = Renderer::new();
    let raw = r.render(e).map(<[u8]>::to_vec).unwrap_or_default();
    for line in raw.split(|&c| c == b'\n') {
        assert!(line.len() <= 998, "line too long");
        assert!(!line.contains(&b'\r') || line.ends_with(b"\r"), "bare CR");
    }
    assert!(raw.windows(2).filter(|w| w[1] == b'\n').all(|w| w[0] == b'\r'), "bare LF");
    let mut x = Extracted::new();
    assert_eq!(x.read(&raw), Ok(()));
    (String::from_utf8(raw).unwrap_or_default(), x)
}

#[test]
fn text_only() {
    let e = Email {
        from: "Sender Name <sender@example.com>",
        to: &["a@example.com", "b@example.com"],
        cc: &["c@example.com"],
        subject: "Benchmark subject line",
        text: &[b'x'; 4096],
        date: Some(1_797_596_436),
        ..Email::default()
    };
    let (raw, x) = round(&e);
    assert!(raw.starts_with("From: Sender Name <sender@example.com>\r\nTo: a@example.com, b@example.com\r\nCc: c@example.com\r\nSubject: Benchmark subject line\r\nMIME-Version: 1.0\r\nDate: Fri, 18 Dec 2026 12:20:36 +0000\r\nMessage-ID: <"), "{raw}");
    assert!(raw.contains(
        "@example.com>\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\neHh4"
    ));
    assert_eq!(x.from(), "Sender Name <sender@example.com>");
    assert_eq!(x.subject(), "Benchmark subject line");
    assert_eq!(x.to().count(), 2);
    assert_eq!(x.cc().next(), Some(("", "c@example.com")));
    assert_eq!(x.text(), &[b'x'; 4096][..]);
    assert!(x.html().is_empty());
}

#[test]
fn alternative_related_mixed() {
    let atts = [
        Attachment { filename: "a.txt", data: b"Some data", ..Attachment::default() },
        Attachment {
            filename: "r\u{e9}sum\u{e9}.pdf",
            content_type: "application/pdf",
            data: &[0, 1, 2, 255],
            ..Attachment::default()
        },
        Attachment { filename: "logo.png", content_type: "image/png", data: b"\x89PNG", content_id: "logo@x" },
    ];
    let e = Email {
        from: "\u{c9}milie <e@example.com>",
        to: &["\"Doe, John\" <j@example.com>"],
        subject: "Caf\u{e9} \u{2014} r\u{e9}union",
        text: b"plain",
        html: b"<p>hi <img src=\"cid:logo@x\"></p>",
        headers: &[("X-Tag", "v1"), ("List-Unsubscribe", "<mailto:u@example.com>")],
        attachments: &atts,
        ..Email::default()
    };
    let (raw, x) = round(&e);
    assert!(raw.contains("multipart/mixed"));
    assert!(raw.contains("multipart/related"));
    assert!(raw.contains("multipart/alternative"));
    assert_eq!(x.subject(), "Caf\u{e9} \u{2014} r\u{e9}union");
    assert_eq!(x.to().next(), Some(("Doe, John", "j@example.com")));
    assert!(x.from().starts_with("\u{c9}milie"));
    assert_eq!(x.text(), b"plain");
    assert_eq!(x.html(), e.html);
    let got: Vec<_> = x
        .attachments()
        .map(|a| (a.filename.to_string(), a.content_type.to_string(), a.content_id.to_string(), a.data.to_vec()))
        .collect();
    assert_eq!(got.len(), 3, "{raw}");
    assert!(got.contains(&("a.txt".into(), "application/octet-stream".into(), "".into(), b"Some data".to_vec())));
    assert!(got.contains(&("r\u{e9}sum\u{e9}.pdf".into(), "application/pdf".into(), "".into(), vec![0, 1, 2, 255])));
    assert!(got.contains(&("logo.png".into(), "image/png".into(), "logo@x".into(), b"\x89PNG".to_vec())));
}

#[test]
fn custom_date_and_id_replace_generated() {
    let e = Email {
        from: "a@example.com",
        headers: &[("Date", "Mon, 1 Jan 2024 00:00:00 +0000"), ("Message-ID", "<fixed@example.com>")],
        ..Email::default()
    };
    let (raw, _) = round(&e);
    assert_eq!(raw.matches("Date:").count(), 1);
    assert_eq!(raw.matches("Message-ID:").count(), 1);
    assert!(raw.contains("<fixed@example.com>"));
}

#[test]
fn refuses_injection() {
    let mut r = Renderer::new();
    let base = Email { from: "a@example.com", ..Email::default() };
    let bad = [
        Email { subject: "hi\r\nBcc: x@y.z", ..base },
        Email { from: "a@example.com\r\nBcc: x@y.z", ..base },
        Email { headers: &[("X-A", "v\nBcc: x@y.z")], ..base },
        Email { headers: &[("Bad Name", "v")], ..base },
        Email { headers: &[("Content-Type", "text/html")], ..base },
        Email { headers: &[("Bcc", "x@y.z")], ..base },
        Email { headers: &[("DKIM-Signature", "v=1")], ..base },
        Email { reply_to: "nope", ..base },
        Email { from: "\"x\r\nBcc: x@y.z\" <a@example.com>", ..base },
        Email { reply_to: "\"x\r\nBcc: x@y.z\" <a@example.com>", ..base },
    ];
    let want = [
        RenderError::HeaderInjection,
        RenderError::InvalidFrom(mailo_addr::AddrError::IllegalChar),
        RenderError::HeaderInjection,
        RenderError::InvalidHeaderName,
        RenderError::ReservedHeader,
        RenderError::ReservedHeader,
        RenderError::ReservedHeader,
        RenderError::InvalidReplyTo(mailo_addr::AddrError::Malformed),
        RenderError::InvalidFrom(mailo_addr::AddrError::IllegalChar),
        RenderError::InvalidReplyTo(mailo_addr::AddrError::IllegalChar),
    ];
    for (e, w) in bad.iter().zip(want) {
        assert_eq!(r.render(e).err(), Some(w));
    }
    let atts = [Attachment { filename: "a\r\nb", ..Attachment::default() }];
    assert_eq!(r.render(&Email { attachments: &atts, ..base }).err(), Some(RenderError::HeaderInjection));
    let atts = [Attachment { content_type: "text/html\"; x", ..Attachment::default() }];
    assert_eq!(r.render(&Email { attachments: &atts, ..base }).err(), Some(RenderError::InvalidContentType));
    // Invalid To entries are skipped, not fatal (gsmail behaviour).
    let ok = r
        .render(&Email { to: &["bad\r\n", "\"x\r\nBcc: x@y.z\" <b@example.com>", "good@example.com"], ..base })
        .map(<[u8]>::to_vec);
    assert!(ok.is_ok_and(|v| String::from_utf8_lossy(&v).contains("To: good@example.com\r\n")));
}

#[test]
fn parses_foreign_multipart() {
    let raw = b"From: x@y.z\r\nContent-Type: multipart/mixed; boundary=\"XYZ\"\r\n\r\npreamble\r\n--XYZ\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9=\r\n!\r\n--XYZ\r\nContent-Type: application/octet-stream; name=\"n.bin\"\r\n\r\nraw-data\r\n--XYZ--\r\nepilogue";
    let mut x = Extracted::new();
    assert_eq!(x.read(raw), Ok(()));
    assert_eq!(x.text(), "caf\u{e9}!".as_bytes());
    let a: Vec<_> = x.attachments().collect();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].filename, "n.bin");
    assert_eq!(a[0].data, b"raw-data");
}

#[test]
fn nesting_is_bounded() {
    let mut raw = b"From: x@y.z\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n".to_vec();
    for i in 1..200 {
        raw.extend_from_slice(
            format!("--b{}\r\nContent-Type: multipart/mixed; boundary=b{}\r\n\r\n", i - 1, i).as_bytes(),
        );
    }
    let mut x = Extracted::new();
    assert_eq!(x.read(&raw), Ok(()));
}
