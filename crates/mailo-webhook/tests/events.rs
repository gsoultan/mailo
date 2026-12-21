//! Event payloads in the shapes the providers document.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use mailo_webhook::{Class, Event, Kind, Str, mailgun, postmark, sendgrid, ses, sns};

fn s(v: Str<'_>) -> String {
    let mut out = Vec::new();
    v.unescape_into(&mut out);
    String::from_utf8(out).unwrap()
}

const SENDGRID: &[u8] = br#"[
  {"email":"example@test.com","timestamp":1513299569,"smtp-id":"<14c5d75ce93.dfd.64b469@ismtpd-555>","event":"processed","category":"cat facts","sg_event_id":"rbtnWrG1DVDGGGFHFyun0A==","sg_message_id":"14c5d75ce93.dfd.64b469.filter0001.16648.5515E0B88.000000000000000000000"},
  {"email":"example@test.com","timestamp":1513299569,"event":"deferred","response":"400 try again later","attempt":"5","sg_message_id":"m2"},
  {"email":"example@test.com","timestamp":1513299569,"event":"delivered","response":"250 OK","sg_message_id":"m3"},
  {"email":"bad@test.com","timestamp":1513299570,"event":"bounce","reason":"500 unknown recipient","status":"5.0.0","type":"bounce","sg_message_id":"m4"},
  {"email":"blocked@test.com","timestamp":1513299571,"event":"bounce","reason":"421 try later","status":"4.0.0","type":"blocked","sg_message_id":"m5"},
  {"email":"example@test.com","timestamp":1513299569,"event":"open","sg_machine_open":false,"useragent":"Mozilla/4.0 (compatible; MSIE 6.1; Windows XP; .NET CLR 1.1.4322; .NET CLR 2.0.50727)","ip":"255.255.255.255","sg_message_id":"m6"},
  {"email":"example@test.com","timestamp":1513299569,"event":"click","useragent":"Mozilla","ip":"255.255.255.255","url":"http://www.sendgrid.com/?a=1\u0026b=2","sg_message_id":"m7"},
  {"email":"example@test.com","timestamp":1513299569,"event":"spamreport","sg_message_id":"m8"},
  {"email":"example@test.com","timestamp":1513299569,"event":"unsubscribe","sg_message_id":"m9"},
  {"email":"example@test.com","timestamp":1513299569,"event":"group_unsubscribe","asm_group_id":10,"sg_message_id":"m10"},
  {"email":"example@test.com","timestamp":1513299569,"event":"group_resubscribe","sg_message_id":"m11"},
  {"email":"example@test.com","timestamp":1513299569,"event":"dropped","reason":"Bounced Address","status":"5.0.0","sg_message_id":"m12"},
  "not an object",
  {"email":"example@test.com","timestamp":1513299569,"event":"something_new"}
]"#;

#[test]
fn sendgrid_events() {
    let all: Vec<Event<'_>> = sendgrid::events(SENDGRID).unwrap().collect();
    let kinds: Vec<Kind> = all.iter().map(|e| e.kind).collect();
    use Kind::*;
    assert_eq!(
        kinds,
        [
            Processed,
            Deferred,
            Delivered,
            Bounce,
            Bounce,
            Open,
            Click,
            Complaint,
            Unsubscribe,
            Unsubscribe,
            Resubscribe,
            Dropped,
            Other
        ]
    );
    let p = &all[0];
    assert_eq!(s(p.recipient), "example@test.com");
    assert_eq!(p.timestamp, 1_513_299_569);
    assert_eq!(s(p.message_id), "14c5d75ce93.dfd.64b469.filter0001.16648.5515E0B88.000000000000000000000");
    assert_eq!(p.raw.get("category").unwrap().str().unwrap().raw(), b"cat facts");
    assert_eq!(s(all[1].reason), "400 try again later");
    assert_eq!(all[1].class, Some(Class::Soft));
    let hard = &all[3];
    assert!(hard.is_hard_bounce());
    assert_eq!(s(hard.reason), "500 unknown recipient");
    assert_eq!(s(hard.status), "5.0.0");
    assert_eq!(all[4].class, Some(Class::Soft));
    assert!(!all[4].is_hard_bounce());
    assert_eq!(s(all[5].ip), "255.255.255.255");
    assert!(s(all[5].user_agent).starts_with("Mozilla/4.0"));
    assert_eq!(s(all[6].url), "http://www.sendgrid.com/?a=1&b=2");
    assert_eq!(s(all[7].feedback_type), "abuse");
    assert!(sendgrid::events(b"{}").is_err());
    assert!(sendgrid::events(b"[").is_err());
}

#[test]
fn mailgun_events() {
    let failed = br#"{
      "signature": {"timestamp": "1529006854", "token": "a8ce0edb2dd8301dee6c2405235584e45aa91d1e9f979f3de0", "signature": "d2271d12299f6592d9d44cd9d250f0704e4674c30d79d07c47a66f95ce71cf55"},
      "event-data": {
        "event": "failed", "id": "G9Bn5sl1TC6nu79C8C0bwg", "timestamp": 1521233195.375624, "log-level": "error",
        "severity": "permanent", "reason": "suppress-bounce", "recipient": "alice@example.com", "recipient-domain": "example.com",
        "message": {"headers": {"to": "Alice <alice@example.com>", "message-id": "20130503192659.13651.20287@sandbox.mailgun.org", "from": "Bob <bob@sandbox.mailgun.org>", "subject": "Test permanent_fail webhook"}, "attachments": [], "size": 111},
        "delivery-status": {"attempt-no": 1, "message": "", "code": 605, "description": "Not delivering to previously bounced address", "session-seconds": 0.0},
        "user-variables": {"my_var_1": "Mailgun Variable #1"}
      }
    }"#;
    let e = mailgun::event(failed).unwrap();
    assert_eq!(e.kind, Kind::Bounce);
    assert!(e.is_hard_bounce());
    assert_eq!(s(e.recipient), "alice@example.com");
    assert_eq!(s(e.message_id), "20130503192659.13651.20287@sandbox.mailgun.org");
    assert_eq!(e.timestamp, 1_521_233_195);
    assert_eq!(e.code, 605);
    assert_eq!(s(e.reason), "Not delivering to previously bounced address");
    assert_eq!(s(e.raw.path(&["user-variables", "my_var_1"]).unwrap().str().unwrap()), "Mailgun Variable #1");

    let temp = br#"{"event-data": {"event": "failed", "severity": "temporary", "recipient": "b@example.com", "timestamp": 1521233195,
        "delivery-status": {"code": 452, "enhanced-code": "4.2.2", "message": "4.2.2 Mailbox full"}}}"#;
    let e = mailgun::event(temp).unwrap();
    assert_eq!((e.kind, e.class), (Kind::Deferred, Some(Class::Soft)));
    assert_eq!((s(e.status), s(e.reason)), ("4.2.2".into(), "4.2.2 Mailbox full".into()));

    // No severity: the SMTP code decides (gsmail's rule).
    let old = br#"{"event-data": {"event": "failed", "recipient": "c@example.com", "delivery-status": {"code": 550}}}"#;
    assert!(mailgun::event(old).unwrap().is_hard_bounce());

    let click = br#"{"event-data": {"event": "clicked", "recipient": "d@example.com", "url": "https://example.com/x", "ip": "50.56.129.169",
        "client-info": {"client-type": "browser", "user-agent": "Mozilla/5.0"}, "timestamp": 1521243339.873676}}"#;
    let e = mailgun::event(click).unwrap();
    assert_eq!(
        (e.kind, s(e.url), s(e.ip), s(e.user_agent)),
        (Kind::Click, "https://example.com/x".into(), "50.56.129.169".into(), "Mozilla/5.0".into())
    );
    for (name, kind) in [
        ("accepted", Kind::Processed),
        ("delivered", Kind::Delivered),
        ("rejected", Kind::Dropped),
        ("complained", Kind::Complaint),
        ("opened", Kind::Open),
        ("unsubscribed", Kind::Unsubscribe),
        ("stored", Kind::Other),
    ] {
        let body = format!(r#"{{"event-data": {{"event": "{name}"}}}}"#);
        assert_eq!(mailgun::event(body.as_bytes()).unwrap().kind, kind, "{name}");
    }
    assert!(mailgun::event(b"{}").is_err());
}

#[test]
fn postmark_events() {
    let bounce = br#"{
      "RecordType": "Bounce", "MessageStream": "outbound", "ID": 4323372036854775807, "Type": "HardBounce", "TypeCode": 1,
      "Name": "Hard bounce", "Tag": "Invitation", "MessageID": "883953f4-6105-42a2-a16a-77a8eac79483",
      "Metadata": {"a_key": "a_value"}, "ServerID": 23, "Description": "The server was unable to deliver your message (ex: unknown user, mailbox not found).",
      "Details": "smtp;550 5.1.1 The email account that you tried to reach does not exist.", "Email": "john@example.com",
      "From": "sender@example.com", "BouncedAt": "2019-11-05T16:33:54.9070259Z", "DumpAvailable": true, "Inactive": true, "CanActivate": true,
      "Subject": "Test subject", "Content": "Return-Path: <>"
    }"#;
    let e = postmark::event(bounce).unwrap();
    assert!(e.is_hard_bounce());
    assert_eq!(s(e.recipient), "john@example.com");
    assert_eq!(s(e.message_id), "883953f4-6105-42a2-a16a-77a8eac79483");
    assert_eq!(e.timestamp, 1_572_971_634);
    assert_eq!(s(e.reason), "smtp;550 5.1.1 The email account that you tried to reach does not exist.");
    assert_eq!(s(e.status), "HardBounce");

    let soft = br#"{"RecordType": "Bounce", "Type": "Transient", "Email": "x@example.com", "Description": "Delayed"}"#;
    let e = postmark::event(soft).unwrap();
    assert_eq!((e.kind, e.class, s(e.reason)), (Kind::Bounce, Some(Class::Soft), "Delayed".into()));

    let delivery = br#"{"RecordType": "Delivery", "ServerID": 23, "MessageStream": "outbound", "MessageID": "00000000-0000-0000-0000-000000000000",
      "Recipient": "john@example.com", "Tag": "welcome-email", "DeliveredAt": "2014-08-01T13:28:10.2735393-04:00",
      "Details": "Test delivery webhook details", "Metadata": {}}"#;
    let e = postmark::event(delivery).unwrap();
    assert_eq!((e.kind, e.timestamp), (Kind::Delivered, 1_406_914_090));

    let open = br#"{"RecordType": "Open", "FirstOpen": true, "Recipient": "john@example.com", "MessageID": "m", "ReceivedAt": "2019-11-05T16:33:54Z",
      "UserAgent": "Mozilla/5.0", "Geo": {"IP": "188.2.95.4", "City": "Novi Sad"}}"#;
    let e = postmark::event(open).unwrap();
    assert_eq!((e.kind, s(e.ip), s(e.user_agent)), (Kind::Open, "188.2.95.4".into(), "Mozilla/5.0".into()));

    let click = br#"{"RecordType": "Click", "Recipient": "john@example.com", "OriginalLink": "https://example.com", "ReceivedAt": "2017-10-25T15:21:11Z"}"#;
    assert_eq!(s(postmark::event(click).unwrap().url), "https://example.com");

    let spam = br#"{"RecordType": "SpamComplaint", "Type": "SpamComplaint", "Email": "john@example.com", "BouncedAt": "2019-11-05T16:33:54Z"}"#;
    let e = postmark::event(spam).unwrap();
    assert_eq!(
        (e.kind, s(e.recipient), s(e.feedback_type)),
        (Kind::Complaint, "john@example.com".into(), "abuse".into())
    );

    let unsub = br#"{"RecordType": "SubscriptionChange", "Recipient": "john@example.com", "SuppressSending": true, "SuppressionReason": "ManualSuppression", "ChangedAt": "2020-02-01T10:53:34.416071Z"}"#;
    assert_eq!(postmark::event(unsub).unwrap().kind, Kind::Unsubscribe);
    let resub = br#"{"RecordType": "SubscriptionChange", "Recipient": "john@example.com", "SuppressSending": false}"#;
    assert_eq!(postmark::event(resub).unwrap().kind, Kind::Resubscribe);
    assert!(postmark::event(b"[]").is_err());
}

/// An SES bounce wrapped in its SNS envelope, as it reaches the endpoint.
const SNS_BOUNCE: &[u8] = br#"{
  "Type" : "Notification",
  "MessageId" : "22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324",
  "TopicArn" : "arn:aws:sns:us-west-2:123456789012:MyTopic",
  "Subject" : "My First Message",
  "Message" : "{\"notificationType\":\"Bounce\",\"bounce\":{\"feedbackId\":\"0100\",\"bounceType\":\"Permanent\",\"bounceSubType\":\"General\",\"bouncedRecipients\":[{\"emailAddress\":\"jane@example.com\",\"action\":\"failed\",\"status\":\"5.1.1\",\"diagnosticCode\":\"smtp; 550 5.1.1 user unknown\"},{\"emailAddress\":\"richard@example.com\",\"action\":\"failed\",\"status\":\"5.1.1\",\"diagnosticCode\":\"smtp; 550 5.1.1 user unknown\"}],\"timestamp\":\"2016-01-27T14:59:38.237Z\",\"remoteMtaIp\":\"127.0.2.0\",\"reportingMTA\":\"dsn; a8-70.smtp-out.amazonses.com\"},\"mail\":{\"timestamp\":\"2016-01-27T14:59:38.237Z\",\"messageId\":\"0000014644fe5ef6-9a483358-9170-4cb4-a269-f5dcdf415321-000000\",\"source\":\"john@example.com\",\"destination\":[\"jane@example.com\",\"mary@example.com\",\"richard@example.com\"]}}",
  "Timestamp" : "2012-05-02T00:54:06.655Z",
  "SignatureVersion" : "1",
  "Signature" : "EXAMPLEw6JRN...",
  "SigningCertURL" : "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-f3ecfb7224c7233fe7bb5f59f96de52f.pem",
  "UnsubscribeURL" : "https://sns.us-west-2.amazonaws.com/?Action=Unsubscribe&SubscriptionArn=arn:aws:sns:us-west-2:123456789012:MyTopic:c9135db0-26c4-47ec-8998-413945fb5a96"
}"#;

#[test]
fn ses_through_sns() {
    let env = sns::Envelope::parse(SNS_BOUNCE).unwrap();
    assert_eq!(env.kind, sns::MessageType::Notification);
    assert_eq!(s(env.topic_arn), "arn:aws:sns:us-west-2:123456789012:MyTopic");
    assert_eq!(s(env.signature_version), "1");
    let mut msg = Vec::new();
    env.message_into(&mut msg);
    let all: Vec<_> = ses::events(&msg).unwrap().collect();
    assert_eq!(all.len(), 2);
    for (e, who) in all.iter().zip(["jane@example.com", "richard@example.com"]) {
        assert!(e.is_hard_bounce());
        assert_eq!(s(e.recipient), who);
        assert_eq!(s(e.status), "5.1.1");
        assert_eq!(s(e.reason), "smtp; 550 5.1.1 user unknown");
        assert_eq!(s(e.message_id), "0000014644fe5ef6-9a483358-9170-4cb4-a269-f5dcdf415321-000000");
        assert_eq!(e.timestamp, 1_453_906_778);
        assert_eq!(s(e.name), "Bounce");
    }
}

#[test]
fn ses_kinds() {
    let complaint = br#"{"notificationType":"Complaint","complaint":{"userAgent":"AnyCompany Feedback Loop (V0.01)","complainedRecipients":[{"emailAddress":"richard@example.com"}],"complaintFeedbackType":"abuse","arrivalDate":"2016-01-27T14:59:38.237Z","timestamp":"2016-01-27T14:59:38.237Z","feedbackId":"x"},"mail":{"timestamp":"2016-01-27T14:59:38.237Z","messageId":"m1","destination":["jane@example.com","mary@example.com","richard@example.com"]}}"#;
    let all: Vec<_> = ses::events(complaint).unwrap().collect();
    assert_eq!(all.len(), 1);
    assert_eq!(
        (all[0].kind, s(all[0].recipient), s(all[0].feedback_type)),
        (Kind::Complaint, "richard@example.com".into(), "abuse".into())
    );
    assert_eq!(s(all[0].user_agent), "AnyCompany Feedback Loop (V0.01)");

    let delivery = br#"{"notificationType":"Delivery","mail":{"timestamp":"2016-01-27T14:59:38.237Z","messageId":"m2","destination":["jane@example.com"]},"delivery":{"timestamp":"2016-01-27T14:59:38.237Z","recipients":["jane@example.com"],"processingTimeMillis":546,"reportingMTA":"a8-70.smtp-out.amazonses.com","smtpResponse":"250 ok:  Message 64111812 accepted","remoteMtaIp":"127.0.2.0"}}"#;
    let all: Vec<_> = ses::events(delivery).unwrap().collect();
    assert_eq!(
        (all.len(), all[0].kind, s(all[0].reason)),
        (1, Kind::Delivered, "250 ok:  Message 64111812 accepted".into())
    );

    let transient = br#"{"eventType":"Bounce","bounce":{"bounceType":"Transient","bounceSubType":"MailboxFull","bouncedRecipients":[{"emailAddress":"full@example.com"}],"timestamp":"2017-08-05T00:41:02.669Z"},"mail":{"messageId":"m3"}}"#;
    let e = ses::events(transient).unwrap().next().unwrap();
    assert_eq!((e.kind, e.class), (Kind::Bounce, Some(Class::Soft)));

    let open = br#"{"eventType":"Open","mail":{"timestamp":"2017-08-09T21:59:49.927Z","messageId":"m4","destination":["recipient@example.com","other@example.com"]},"open":{"ipAddress":"192.0.2.1","timestamp":"2017-08-09T22:00:19.652Z","userAgent":"Mozilla/5.0"}}"#;
    let all: Vec<_> = ses::events(open).unwrap().collect();
    assert_eq!(all.len(), 1, "an open is one event, not one per destination");
    assert_eq!(
        (all[0].kind, s(all[0].recipient), s(all[0].ip)),
        (Kind::Open, "recipient@example.com".into(), "192.0.2.1".into())
    );
    assert_eq!(all[0].timestamp, 1_502_316_019);

    let click = br#"{"eventType":"Click","click":{"ipAddress":"192.0.2.1","link":"http://docs.aws.amazon.com/ses/latest/DeveloperGuide/send-email-smtp.html","timestamp":"2017-08-09T23:51:25.570Z","userAgent":"Mozilla/5.0"},"mail":{"messageId":"m5","destination":["recipient@example.com"]}}"#;
    let e = ses::events(click).unwrap().next().unwrap();
    assert_eq!(
        (e.kind, s(e.url)),
        (Kind::Click, "http://docs.aws.amazon.com/ses/latest/DeveloperGuide/send-email-smtp.html".into())
    );

    let send =
        br#"{"eventType":"Send","mail":{"messageId":"m6","destination":["a@example.com","b@example.com"]},"send":{}}"#;
    assert_eq!(ses::events(send).unwrap().map(|e| e.kind).collect::<Vec<_>>(), [Kind::Processed, Kind::Processed]);
    let reject = br#"{"eventType":"Reject","mail":{"messageId":"m7","destination":["a@example.com"]},"reject":{"reason":"Bad content"}}"#;
    let e = ses::events(reject).unwrap().next().unwrap();
    assert_eq!((e.kind, s(e.reason)), (Kind::Dropped, "Bad content".into()));
    let delay = br#"{"eventType":"DeliveryDelay","mail":{"messageId":"m8"},"deliveryDelay":{"timestamp":"2020-06-16T00:15:40.641Z","delayType":"InternalFailure","delayedRecipients":[{"emailAddress":"r@example.com","status":"4.4.1","diagnosticCode":"smtp; 421 4.4.1 Unable to connect"}]}}"#;
    let e = ses::events(delay).unwrap().next().unwrap();
    assert_eq!(
        (e.kind, e.class, s(e.status), s(e.reason)),
        (Kind::Deferred, Some(Class::Soft), "4.4.1".into(), "smtp; 421 4.4.1 Unable to connect".into())
    );
    let render = br#"{"eventType":"Rendering Failure","mail":{"messageId":"m9","destination":["a@example.com","b@example.com"]},"failure":{"errorMessage":"Attribute 'attributeName' is not present in the rendering data.","templateName":"MyTemplate"}}"#;
    let all: Vec<_> = ses::events(render).unwrap().collect();
    assert_eq!((all.len(), all[0].kind), (1, Kind::Dropped));
    let sub = br#"{"eventType":"Subscription","mail":{"messageId":"m10","destination":["a@example.com"]},"subscription":{"contactList":"L","timestamp":"2022-01-12T01:00:17.910Z"}}"#;
    assert_eq!(ses::events(sub).unwrap().next().unwrap().kind, Kind::Unsubscribe);
    // No recipient list at all: still one event.
    let bare = br#"{"notificationType":"Bounce","bounce":{"bounceType":"Permanent"},"mail":{"messageId":"m11"}}"#;
    let all: Vec<_> = ses::events(bare).unwrap().collect();
    assert_eq!((all.len(), all[0].is_hard_bounce()), (1, true));
    let other = br#"{"notificationType":"AmazonSnsSubscriptionSucceeded","message":"x"}"#;
    assert_eq!(ses::events(other).unwrap().next().unwrap().kind, Kind::Other);
    assert!(ses::events(b"{}").is_err());
    assert!(sns::Envelope::parse(b"{}").is_err());
}
