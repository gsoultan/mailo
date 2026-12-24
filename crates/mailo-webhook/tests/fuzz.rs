//! Mutated webhook bodies never panic. Iterations: MAILO_FUZZ_ITERS
//! (default 20000).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

const SEEDS: &[&[u8]] = &[
    br#"[{"email":"a@b.c","timestamp":1513299570,"event":"bounce","type":"blocked","sg_message_id":"m4"},{"event":"click","url":"http://x/?a=1\u0026b=2\ud83d\ude00"}]"#,
    br#"{"signature": {"timestamp": "1529006854", "token": "t", "signature": "00ff"}, "event-data": {"event": "failed", "severity": "temporary", "timestamp": 1.5e9, "message": {"headers": {"message-id": "m"}}, "delivery-status": {"code": 452, "enhanced-code": "4.2.2"}}}"#,
    br#"{"RecordType": "Bounce", "Type": "HardBounce", "Email": "a@b.c", "BouncedAt": "2019-11-05T16:33:54.9070259-04:00", "Geo": {"IP": "1.2.3.4"}, "SuppressSending": true}"#,
    br#"{"notificationType":"Bounce","bounce":{"bounceType":"Permanent","bouncedRecipients":[{"emailAddress":"a@b.c","status":"5.1.1"},"x"],"timestamp":"2016-01-27T14:59:38.237Z"},"mail":{"messageId":"m","destination":["a@b.c"]}}"#,
    br#"{"eventType":"Open","open":{"ipAddress":"1.2.3.4"},"mail":{"destination":["a@b.c","d@e.f"]}}"#,
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn mutate(rng: &mut Rng, buf: &mut Vec<u8>) {
    let interesting = b"{}[]\",:\\u0dD8\x00\xff 1-.eE";
    for _ in 0..1 + rng.below(6) {
        let at = rng.below(buf.len() + 1);
        match rng.below(4) {
            0 if !buf.is_empty() => {
                let at = at.min(buf.len() - 1);
                buf[at] = interesting[rng.below(interesting.len())];
            }
            1 if !buf.is_empty() => {
                let end = (at + rng.below(8)).min(buf.len());
                buf.drain(at.min(end)..end);
            }
            2 => buf.insert(at, interesting[rng.below(interesting.len())]),
            _ => {
                let from = rng.below(buf.len());
                let end = (from + rng.below(24)).min(buf.len());
                let chunk: Vec<u8> = buf[from..end].to_vec();
                let at = at.min(buf.len());
                buf.splice(at..at, chunk);
            }
        }
    }
}

#[test]
fn no_panic() {
    let iters: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let sns_seed = include_bytes!("data/sns-v1.json");
    let sns = mailo_webhook::sns::Verifier::new(&[]);
    sns.add_certificate(
        "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-test.pem",
        include_bytes!("data/test-sns.pem"),
    )
    .unwrap();
    let mailgun = mailo_webhook::mailgun::Verifier::new("k");
    let mut valid = 0usize;
    for i in 0..iters {
        let seed: &[u8] = if i % 6 == 5 { sns_seed } else { SEEDS[i % SEEDS.len()] };
        buf.clear();
        buf.extend_from_slice(seed);
        mutate(&mut rng, &mut buf);
        let mut touch = |e: mailo_webhook::Event<'_>| {
            out.clear();
            e.recipient.unescape_into(&mut out);
            e.reason.unescape_into(&mut out);
            e.url.unescape_into(&mut out);
            let _ = (e.is_hard_bounce(), e.recipient.is("a@b.c"), e.raw.members().count());
        };
        if let Ok(it) = mailo_webhook::sendgrid::events(&buf) {
            valid += 1;
            it.for_each(&mut touch);
        }
        if let Ok(e) = mailo_webhook::mailgun::event(&buf) {
            touch(e);
        }
        let _ = mailgun.verify_body(&buf, 1_529_006_854);
        if let Ok(e) = mailo_webhook::postmark::event(&buf) {
            touch(e);
        }
        if let Ok(it) = mailo_webhook::ses::events(&buf) {
            it.for_each(&mut touch);
        }
        if let Ok(env) = mailo_webhook::sns::Envelope::parse(&buf) {
            let _ = sns.verify_cached(&env);
            let mut msg = Vec::new();
            env.message_into(&mut msg);
            if let Ok(it) = mailo_webhook::ses::events(&msg) {
                it.for_each(&mut touch);
            }
        }
        let _ = mailo_webhook::parse_iso8601(&buf[..buf.len().min(40)]);
    }
    assert!(valid > 0 || iters < 100, "some mutations should stay valid JSON");
}
