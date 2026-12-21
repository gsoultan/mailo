//! DSN and ARF reports as real MTAs and mailbox providers send them.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use mailo_bounce::{Class, Error, Report, parse, parse_arf, parse_dsn, unfold};

const POSTFIX: &[u8] = b"Return-Path: <>\r\n\
Date: Mon, 14 Dec 2026 10:00:00 +0000 (UTC)\r\n\
From: MAILER-DAEMON@mx.example.net (Mail Delivery System)\r\n\
Subject: Undelivered Mail Returned to Sender\r\n\
To: sender@example.com\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/report; report-type=delivery-status;\r\n\
\tboundary=\"8A1B2C3D4E.1700000000/mx.example.net\"\r\n\
\r\n\
This is a MIME-encapsulated message.\r\n\
\r\n\
--8A1B2C3D4E.1700000000/mx.example.net\r\n\
Content-Description: Notification\r\n\
Content-Type: text/plain; charset=us-ascii\r\n\
\r\n\
I'm sorry to have to inform you that your message could not\r\n\
be delivered to one or more recipients.\r\n\
\r\n\
--8A1B2C3D4E.1700000000/mx.example.net\r\n\
Content-Description: Delivery report\r\n\
Content-Type: message/delivery-status\r\n\
\r\n\
Reporting-MTA: dns; mx.example.net\r\n\
X-Postfix-Queue-ID: 8A1B2C3D4E\r\n\
Arrival-Date: Mon, 14 Dec 2026 09:59:58 +0000 (UTC)\r\n\
\r\n\
Final-Recipient: rfc822; nobody@example.org\r\n\
Original-Recipient: rfc822;Nobody@example.org\r\n\
Action: failed\r\n\
Status: 5.1.1\r\n\
Remote-MTA: dns; mail.example.org\r\n\
Diagnostic-Code: smtp; 550 5.1.1 <nobody@example.org>: Recipient address\r\n\
\x20   rejected: User unknown in virtual mailbox table\r\n\
\r\n\
Final-Recipient: rfc822; full@example.org\r\n\
Action: delayed\r\n\
Status: 4.2.2\r\n\
Diagnostic-Code: smtp; 452 4.2.2 Mailbox full\r\n\
Will-Retry-Until: Mon, 19 Dec 2026 09:59:58 +0000 (UTC)\r\n\
\r\n\
--8A1B2C3D4E.1700000000/mx.example.net\r\n\
Content-Description: Undelivered Message Headers\r\n\
Content-Type: text/rfc822-headers\r\n\
\r\n\
Message-ID: <abc.123@example.com>\r\n\
From: Sender <sender@example.com>\r\n\
To: nobody@example.org, full@example.org\r\n\
Subject: Hello\r\n\
\r\n\
--8A1B2C3D4E.1700000000/mx.example.net--\r\n";

#[test]
fn postfix_dsn() {
    let mut scratch = Vec::new();
    let d = parse_dsn(POSTFIX, &mut scratch).unwrap();
    assert_eq!(d.reporting_mta, b"dns; mx.example.net");
    assert_eq!(d.arrival_date, b"Mon, 14 Dec 2026 09:59:58 +0000 (UTC)");
    assert_eq!(d.original.message_id, b"<abc.123@example.com>");
    assert_eq!(d.original.to, b"nobody@example.org, full@example.org");
    assert_eq!(d.original.subject, b"Hello");

    let all: Vec<_> = d.recipients().collect();
    assert_eq!(all.len(), 2);
    let r = all[0];
    assert_eq!(r.address, b"nobody@example.org");
    assert_eq!(r.original_address, b"Nobody@example.org");
    assert_eq!(r.status, b"5.1.1");
    assert_eq!(r.remote_mta, b"dns; mail.example.org");
    assert!(r.failed());
    assert_eq!(r.class(), Class::Hard);
    let mut text = Vec::new();
    unfold(r.diagnostic, &mut text);
    assert_eq!(
        text,
        b"smtp; 550 5.1.1 <nobody@example.org>: Recipient address    rejected: User unknown in virtual mailbox table"
    );

    let r = all[1];
    assert_eq!(r.address, b"full@example.org");
    assert!(!r.failed());
    assert_eq!(r.class(), Class::Soft);
    assert_eq!(r.retry_until, b"Mon, 19 Dec 2026 09:59:58 +0000 (UTC)");
    assert_eq!(d.first(), Some(all[0]));

    match parse(POSTFIX, &mut scratch).unwrap() {
        Report::Bounce(d) => assert_eq!(d.first().unwrap().status, b"5.1.1"),
        Report::Complaint(_) => panic!("not a complaint"),
    }
    assert_eq!(parse_arf(POSTFIX, &mut scratch).unwrap_err(), Error::NotAReport);
}

/// Exchange-style: LF line ends, the report nested in multipart/mixed, the
/// delivery status base64-encoded and the original as message/rfc822.
#[test]
fn nested_encoded_lf() {
    let status = b"Reporting-MTA: dns;EX01.corp.example\n\nFinal-Recipient: rfc822;gone@corp.example\nAction: failed\nStatus: 5.4.1\nDiagnostic-Code: smtp;550 5.4.1 Recipient address rejected: Access denied\n";
    let mut b64 = Vec::new();
    mailo_codec::base64_encode_mime(status, &mut b64);
    let mut raw = Vec::new();
    raw.extend_from_slice(
        b"From: postmaster@corp.example\nTo: a@example.com\nSubject: Undeliverable: Hi\nContent-Type: multipart/mixed; boundary=outer\n\n--outer\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"inner\"\n\n--inner\nContent-Type: text/plain\n\nDelivery has failed.\n--inner\nContent-Type: message/delivery-status\nContent-Transfer-Encoding: base64\n\n",
    );
    raw.extend_from_slice(&b64);
    raw.extend_from_slice(
        b"\n--inner\nContent-Type: message/rfc822\n\nMessage-ID: <x@example.com>\nTo: gone@corp.example\nFrom: a@example.com\nSubject: Hi\n\nbody\n--inner--\n--outer--\n",
    );
    let mut scratch = Vec::new();
    let d = parse_dsn(&raw, &mut scratch).unwrap();
    let r = d.first().unwrap();
    assert_eq!(r.address, b"gone@corp.example");
    assert_eq!(r.status, b"5.4.1");
    assert_eq!(r.diagnostic, b"smtp;550 5.4.1 Recipient address rejected: Access denied");
    assert_eq!(r.class(), Class::Hard);
    assert_eq!(d.reporting_mta, b"dns;EX01.corp.example");
    assert_eq!(d.original.message_id, b"<x@example.com>");
    assert_eq!(d.original.from, b"a@example.com");
    assert_eq!(d.recipients().count(), 1);
}

/// RFC 6533 global form.
#[test]
fn global_delivery_status() {
    let raw = b"From: m@example.net\r\nContent-Type: multipart/report; report-type=global-delivery-status; boundary=b\r\n\r\n--b\r\nContent-Type: message/global-delivery-status\r\n\r\nReporting-MTA: dns; m.example.net\r\n\r\nFinal-Recipient: utf-8; \xd0\xb8\xd0\xbc\xd1\x8f@example.org\r\nAction: failed\r\nStatus: 5.1.10\r\n\r\n--b--\r\n";
    let mut scratch = Vec::new();
    let d = parse_dsn(raw, &mut scratch).unwrap();
    assert_eq!(d.first().unwrap().address, "имя@example.org".as_bytes());
}

const ARF: &[u8] = b"From: <abusedesk@example.com>\r\n\
Date: Thu, 8 Mar 2005 17:40:36 EDT\r\n\
Subject: FW: Earn money\r\n\
To: <abuse@example.net>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/report; report-type=feedback-report;\r\n\
\x20    boundary=\"part1_13d.2e68ed54_boundary\"\r\n\
\r\n\
--part1_13d.2e68ed54_boundary\r\n\
Content-Type: text/plain; charset=\"US-ASCII\"\r\n\
Content-Transfer-Encoding: 7bit\r\n\
\r\n\
This is an email abuse report for an email message received from IP\r\n\
192.0.2.1 on Thu, 8 Mar 2005 14:00:00 EDT.\r\n\
\r\n\
--part1_13d.2e68ed54_boundary\r\n\
Content-Type: message/feedback-report\r\n\
\r\n\
Feedback-Type: abuse\r\n\
User-Agent: SomeGenerator/1.0\r\n\
Version: 1\r\n\
Original-Mail-From: <somespammer@example.net>\r\n\
Original-Rcpt-To: <user@example.com>\r\n\
Arrival-Date: Thu, 8 Mar 2005 14:00:00 EDT\r\n\
Reporting-MTA: dns; mail.example.com\r\n\
Source-IP: 192.0.2.1\r\n\
Authentication-Results: mail.example.com;\r\n\
\x20              spf=fail smtp.mail=somespammer@example.com\r\n\
Reported-Domain: example.net\r\n\
\r\n\
--part1_13d.2e68ed54_boundary\r\n\
Content-Type: message/rfc822\r\n\
Content-Disposition: inline\r\n\
\r\n\
From: <somespammer@example.net>\r\n\
Received: from mailserver.example.net (mailserver.example.net\r\n\
\x20       [192.0.2.1]) by example.com with ESMTP id M63d4137594e46;\r\n\
\x20       Thu, 08 Mar 2005 14:00:00 -0400\r\n\
To: <Undisclosed Recipients>\r\n\
Subject: Earn money\r\n\
MIME-Version: 1.0\r\n\
Content-type: text/plain\r\n\
Message-ID: 8787KJKJ3K4J3K4J3K4J3.mail@example.net\r\n\
Date: Thu, 02 Sep 2004 12:31:03 -0500\r\n\
\r\n\
Spam Spam Spam\r\n\
--part1_13d.2e68ed54_boundary--\r\n";

#[test]
fn rfc5965_example() {
    let mut scratch = Vec::new();
    let a = parse_arf(ARF, &mut scratch).unwrap();
    assert_eq!(a.feedback_type, b"abuse");
    assert_eq!(a.user_agent, b"SomeGenerator/1.0");
    assert_eq!(a.version, b"1");
    assert_eq!(a.original_mail_from, b"<somespammer@example.net>");
    assert_eq!(a.original_rcpt_to, b"<user@example.com>");
    assert_eq!(a.arrival_date, b"Thu, 8 Mar 2005 14:00:00 EDT");
    assert_eq!(a.source_ip, b"192.0.2.1");
    assert_eq!(a.reported_domain, b"example.net");
    assert_eq!(a.original.message_id, b"8787KJKJ3K4J3K4J3K4J3.mail@example.net");
    assert_eq!(a.original.to, b"<Undisclosed Recipients>");
    assert_eq!(a.recipient(), b"<user@example.com>");
    assert!(matches!(parse(ARF, &mut scratch).unwrap(), Report::Complaint(_)));
    assert_eq!(parse_dsn(ARF, &mut scratch).unwrap_err(), Error::NotAReport);
}

/// Yahoo/AOL-style feedback loop: no Original-Rcpt-To, so the recipient
/// comes from the original's To (gsmail's behaviour).
#[test]
fn arf_recipient_from_original() {
    let raw = b"From: fbl@example.com\r\nContent-Type: multipart/report; report-type=feedback-report; boundary=z\r\n\r\n--z\r\nContent-Type: message/feedback-report\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nFeedback-Type: abuse\r\nUser-Agent: Yahoo!-Mail-Feedback/2.0\r\nVersion: 0.1\r\n\r\n--z\r\nContent-Type: message/rfc822\r\n\r\nTo: victim@example.com\r\nMessage-ID: <m1@example.org>\r\n\r\nhi\r\n--z--\r\n";
    let mut scratch = Vec::new();
    let a = parse_arf(raw, &mut scratch).unwrap();
    assert_eq!(a.feedback_type, b"abuse");
    assert_eq!(a.version, b"0.1");
    assert_eq!(a.recipient(), b"victim@example.com");
    assert_eq!(a.original.message_id, b"<m1@example.org>");
}

#[test]
fn errors() {
    let mut scratch = Vec::new();
    assert_eq!(parse_dsn(b" folded: start", &mut scratch).unwrap_err(), Error::NotAMessage);
    assert_eq!(parse_dsn(b"Subject: hi\r\n\r\nbody", &mut scratch).unwrap_err(), Error::NotAReport);
    let no_rcpt = b"Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; x\r\n\r\n--b--\r\n";
    assert_eq!(parse_dsn(no_rcpt, &mut scratch).unwrap_err(), Error::NoRecipient);
    let bad = b"Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!!\r\n--b--\r\n";
    assert_eq!(parse_dsn(bad, &mut scratch).unwrap_err(), Error::Decode);
    // A delivery status that is the whole message (some MTAs send it bare).
    let bare = b"Content-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; x\r\n\r\nFinal-Recipient: rfc822; a@b.c\r\nStatus: 5.0.0\r\n";
    assert_eq!(parse_dsn(bare, &mut scratch).unwrap().first().unwrap().address, b"a@b.c");
}
