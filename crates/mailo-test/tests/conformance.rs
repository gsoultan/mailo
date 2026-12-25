//! Every sender mailo ships, against the conformance suite, and proof that
//! the suite notices a bad one.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use mailo_providers::{http::Options, mailgun, postmark, sendgrid, ses};
use mailo_send::{Error, Outgoing, Receipt, RetryConfig, Sender, SmtpSender};
use mailo_smtp::{Pool, PoolConfig, Security};
use mailo_test::conformance::{self, Harness, Sent, SentAttachment, Unsupported};
use mailo_test::{FakeSmtp, Fault, Reply, Request};

/// Just enough JSON to read what the senders write.
#[derive(Debug, Clone)]
enum Json {
    Str(String),
    List(Vec<Json>),
    Map(Vec<(String, Json)>),
    Other,
}

static NOTHING: Json = Json::Other;

impl Json {
    fn parse(b: &[u8]) -> Json {
        let s: Vec<char> = std::str::from_utf8(b).unwrap().chars().collect();
        let mut at = 0;
        let v = Json::value(&s, &mut at);
        assert_eq!(at, s.len(), "text after the JSON value");
        v
    }

    fn value(s: &[char], at: &mut usize) -> Json {
        let c = s[*at];
        match c {
            '"' => Json::Str(Json::string(s, at)),
            '[' | '{' => {
                *at += 1;
                let (mut list, mut map) = (Vec::new(), Vec::new());
                while !matches!(s[*at], ']' | '}') {
                    if c == '{' {
                        let k = Json::string(s, at);
                        assert_eq!(s[*at], ':');
                        *at += 1;
                        map.push((k, Json::value(s, at)));
                    } else {
                        list.push(Json::value(s, at));
                    }
                    if s[*at] == ',' {
                        *at += 1;
                        assert!(!matches!(s[*at], ']' | '}'), "trailing comma");
                    }
                }
                *at += 1;
                if c == '{' { Json::Map(map) } else { Json::List(list) }
            }
            _ => {
                while s.get(*at).is_some_and(|c| c.is_ascii_alphanumeric() || "+-.".contains(*c)) {
                    *at += 1;
                }
                Json::Other
            }
        }
    }

    fn string(s: &[char], at: &mut usize) -> String {
        assert_eq!(s[*at], '"');
        *at += 1;
        let mut out = String::new();
        while s[*at] != '"' {
            let mut c = s[*at];
            if c == '\\' {
                *at += 1;
                c = match s[*at] {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'u' => {
                        let hex: String = s[*at + 1..*at + 5].iter().collect();
                        *at += 4;
                        char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap()
                    }
                    c => c,
                };
            }
            out.push(c);
            *at += 1;
        }
        *at += 1;
        out
    }

    fn get(&self, k: &str) -> &Json {
        match self {
            Json::Map(m) => m.iter().find(|(n, _)| n == k).map_or(&NOTHING, |(_, v)| v),
            _ => &NOTHING,
        }
    }

    fn list(&self) -> &[Json] {
        if let Json::List(l) = self { l } else { &[] }
    }

    fn str(&self) -> String {
        if let Json::Str(s) = self { s.clone() } else { String::new() }
    }

    /// `{name: value}` pairs under other key names.
    fn pairs(&self, k: &str, v: &str) -> Vec<(String, String)> {
        self.list().iter().map(|h| (h.get(k).str(), h.get(v).str())).collect()
    }
}

fn bare(l: &str) -> Vec<String> {
    mailo_addr::parse_list(l).map(|a| a.unwrap().email.to_owned()).collect()
}

fn file(filename: String, content_id: String, inline: bool) -> SentAttachment {
    SentAttachment { filename, inline, content_id: content_id.trim_start_matches("cid:").to_owned() }
}

fn harness<S, N, D>(new_sender: N, decode: D) -> Harness<N, D>
where
    N: Fn(&str, RetryConfig) -> S,
    D: Fn(&Request) -> Sent,
{
    Harness { new_sender, decode, success: Reply::new(200).body("{}"), unsupported: Unsupported::default() }
}

#[test]
fn sendgrid_conforms() {
    let mut h = harness(
        |url: &str, retry| {
            let mut s = sendgrid::Sender::with_options("key", url, Options::default()).unwrap();
            s.set_retry(retry);
            s
        },
        |r: &Request| {
            assert_eq!((r.method.as_str(), r.target.as_str()), ("POST", "/v3/mail/send"));
            let j = Json::parse(&r.body);
            let p = &j.get("personalizations").list()[0];
            let who = |k| p.get(k).list().iter().map(|a| a.get("email").str()).collect();
            let content = |t: &str| {
                j.get("content")
                    .list()
                    .iter()
                    .find(|c| c.get("type").str() == t)
                    .map_or_else(String::new, |c| c.get("value").str())
            };
            let headers = if let Json::Map(m) = j.get("headers") {
                m.iter().map(|(k, v)| (k.clone(), v.str())).collect()
            } else {
                vec![]
            };
            Sent {
                from: j.get("from").get("email").str(),
                to: who("to"),
                cc: who("cc"),
                bcc: who("bcc"),
                subject: j.get("subject").str(),
                text: content("text/plain"),
                html: content("text/html"),
                headers,
                attachments: j
                    .get("attachments")
                    .list()
                    .iter()
                    .map(|a| {
                        file(a.get("filename").str(), a.get("content_id").str(), a.get("disposition").str() == "inline")
                    })
                    .collect(),
            }
        },
    );
    h.success = Reply::new(202);
    kinetio::block_on(conformance::http(&h));
}

#[test]
fn postmark_conforms() {
    let h = harness(
        |url: &str, retry| {
            let mut s = postmark::Sender::with_options("token", url, Options::default()).unwrap();
            s.set_retry(retry);
            s
        },
        |r: &Request| {
            assert_eq!((r.method.as_str(), r.target.as_str()), ("POST", "/email"));
            let j = Json::parse(&r.body);
            Sent {
                from: j.get("From").str(),
                to: bare(&j.get("To").str()),
                cc: bare(&j.get("Cc").str()),
                bcc: bare(&j.get("Bcc").str()),
                subject: j.get("Subject").str(),
                text: j.get("TextBody").str(),
                html: j.get("HtmlBody").str(),
                headers: j.get("Headers").pairs("Name", "Value"),
                attachments: j
                    .get("Attachments")
                    .list()
                    .iter()
                    .map(|a| {
                        // Postmark has no disposition: a ContentID makes it inline.
                        let id = a.get("ContentID").str();
                        file(a.get("Name").str(), id.clone(), !id.is_empty())
                    })
                    .collect(),
            }
        },
    );
    kinetio::block_on(conformance::http(&h));
}

#[test]
fn mailgun_conforms() {
    let h = harness(
        |url: &str, retry| {
            let mut s = mailgun::Sender::with_options("mg.example.com", "key", url, Options::default()).unwrap();
            s.set_retry(retry);
            s
        },
        |r: &Request| {
            assert_eq!((r.method.as_str(), r.target.as_str()), ("POST", "/mg.example.com/messages"));
            // A multipart form is a MIME message without a header.
            let mut raw = format!("Content-Type: {}\r\n\r\n", r.header("content-type").unwrap()).into_bytes();
            raw.extend_from_slice(&r.body);
            let mut sent = Sent::default();
            for part in mailo_mime::parse(&raw).unwrap().parts() {
                let d = part.disposition().unwrap();
                let param = |k| String::from_utf8(d.param(k).unwrap_or_default().to_vec()).unwrap();
                let v = String::from_utf8(part.raw_body().to_vec()).unwrap();
                match param("name").as_str() {
                    "from" => sent.from = v,
                    "to" => sent.to.push(v),
                    "cc" => sent.cc.push(v),
                    "bcc" => sent.bcc.push(v),
                    "subject" => sent.subject = v,
                    "text" => sent.text = v,
                    "html" => sent.html = v,
                    // Mailgun uses the file name as the Content-ID.
                    "inline" => sent.attachments.push(file(param("filename"), param("filename"), true)),
                    "attachment" => sent.attachments.push(file(param("filename"), String::new(), false)),
                    k => sent.headers.push((k.strip_prefix("h:").unwrap().to_owned(), v)),
                }
            }
            sent
        },
    );
    kinetio::block_on(conformance::http(&h));
}

fn ses_sender(url: &str, retry: RetryConfig) -> ses::Sender {
    let keys = mailo_aws::Provider::fixed(mailo_aws::Credentials {
        access_key_id: "AKID".into(),
        secret_access_key: "secret".into(),
        session_token: None,
        expires: None,
    });
    let mut s = ses::Sender::with_options("eu-west-1", keys, Some(url), Options::default()).unwrap();
    s.set_retry(retry);
    s
}

fn ses_decode(r: &Request) -> Sent {
    assert_eq!((r.method.as_str(), r.target.as_str()), ("POST", "/v2/email/outbound-emails"));
    let j = Json::parse(&r.body);
    let to = |k| -> Vec<String> { j.get("Destination").get(k).list().iter().flat_map(|a| bare(&a.str())).collect() };
    let (raw, simple) = (j.get("Content").get("Raw").get("Data").str(), j.get("Content").get("Simple"));
    if !raw.is_empty() {
        let mut m = Vec::new();
        mailo_codec::base64_decode(raw.as_bytes(), &mut m).unwrap();
        let everyone = [to("ToAddresses"), to("CcAddresses"), to("BccAddresses")].concat();
        return Sent::from_message(&m, &everyone).unwrap();
    }
    let body = |k| simple.get("Body").get(k).get("Data").str();
    Sent {
        from: bare(&j.get("FromEmailAddress").str()).concat(),
        to: to("ToAddresses"),
        cc: to("CcAddresses"),
        bcc: to("BccAddresses"),
        subject: simple.get("Subject").get("Data").str(),
        text: body("Text"),
        html: body("Html"),
        headers: simple.get("Headers").pairs("Name", "Value"),
        attachments: vec![],
    }
}

#[test]
fn ses_conforms() {
    kinetio::block_on(conformance::http(&harness(ses_sender, ses_decode)));
}

fn smtp_sender(host: &str, port: u16, retry: RetryConfig) -> SmtpSender {
    let mut c = mailo_smtp::Config::new(host, port);
    c.security = Security::None;
    SmtpSender::new(Pool::new(c, PoolConfig::default())).retry(retry)
}

#[test]
fn smtp_conforms() {
    kinetio::block_on(conformance::smtp(smtp_sender));
}

/// A sender with the mistakes the suite exists for.
struct Careless(SmtpSender);

impl Sender for Careless {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        let mut m = *m;
        m.email.headers = &[];
        m.bcc = &[];
        self.0.send(&m).await.map_err(|e| Error::transient(e.to_string()))
    }
    async fn ping(&mut self) -> Result<(), Error> {
        self.0.ping().await
    }
}

#[test]
fn the_suite_catches_a_careless_sender() {
    let r = std::panic::catch_unwind(|| {
        kinetio::block_on(conformance::smtp(|h, p, r| Careless(smtp_sender(h, p, r))));
    });
    let what = *r.unwrap_err().downcast::<String>().unwrap();
    for line in [
        "delivers to every recipient: Bcc is []",
        "forwards custom headers: List-Unsubscribe is None",
        "refuses an illegal header name: the send succeeded",
        "refuses a message without recipients: the error says that trying again may help",
        "gives up on a permanent reply: wrongly classified",
    ] {
        assert!(what.contains(line), "{line:?} is not in {what}");
    }
}

fn mail<'a>(to: &'a [&'a str]) -> Outgoing<'a> {
    let email = mailo_send::Email { from: "Me <me@example.com>", to, subject: "x", text: b"hi", ..Default::default() };
    Outgoing { email, bcc: &[] }
}

#[test]
fn smtp_sender_reports_rejected_recipients_and_signs() {
    kinetio::block_on(async {
        let f = FakeSmtp::start().unwrap();
        f.refuse("gone@example.com");
        let pair = aws_lc_rs::signature::Ed25519KeyPair::generate().unwrap();
        let der = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::Pkcs8V1Der<'_>>::as_der(&pair).unwrap();
        let key = mailo_dkim::PrivateKey::from_pkcs8_der(der.as_ref()).unwrap();
        let mut s = smtp_sender(f.host(), f.port(), RetryConfig::none())
            .dkim(mailo_dkim::Signer::new(key, mailo_dkim::Options::new("example.com", "sel")));
        let to = ["a@example.com", "Gone <gone@example.com>", "not an address"];
        for _ in 0..2 {
            let r = s.send(&mail(&to)).await.unwrap();
            let seen: Vec<_> = r.rejected.iter().map(|r| (r.address.as_str(), r.code, r.is_permanent())).collect();
            assert_eq!(seen, [("not an address", 0, true), ("gone@example.com", 550, true)]);
        }
        let d = f.deliveries();
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].to, ["a@example.com"]);
        assert!(d[1].message.starts_with(b"DKIM-Signature:"));
        assert_eq!(f.connections(), 1, "the pool reuses the connection");
        s.ping().await.unwrap();

        // Nobody valid to send to.
        assert!(matches!(s.send(&mail(&["nope"])).await, Err(Error::NoRecipients)));
    });
}

#[test]
fn smtp_retries_until_the_server_recovers() {
    kinetio::block_on(async {
        // The first attempt fails, the fault clears, the second arrives.
        let f = FakeSmtp::start().unwrap();
        f.set_fault(Fault::Transient);
        let cfg = RetryConfig { initial_interval: std::time::Duration::from_millis(60), ..RetryConfig::default() };
        let mut s = smtp_sender(f.host(), f.port(), cfg);
        let to = ["a@example.com"];
        let m = mail(&to);
        let (r, ()) = kinetio::join!(s.send(&m), async {
            while f.rcpt_attempts() == 0 {
                kinetio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            f.set_fault(Fault::None);
        });
        assert_eq!(r.unwrap(), Receipt::default());
        assert_eq!((f.rcpt_attempts(), f.deliveries().len()), (2, 1));
    });
}
