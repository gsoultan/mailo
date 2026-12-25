//! The checks a mailo sender must pass.
//!
//! Every provider integration has the same few decisions to get wrong:
//! dropping custom headers, repeating a request that can never succeed,
//! sending a `cid:` image as a plain attachment, hiding the provider's own
//! explanation. Run [`http`] or [`smtp`] against a sender in a test, and
//! forgetting one of them fails it. They are ports of gsmail's
//! `providertest` suite.
//!
//! Both run every check and then panic with the list of failures.

use std::cell::Cell;
use std::fmt::Display;
use std::time::{Duration, Instant};

use mailo_mime::{Extracted, ParseError};
use mailo_send::{Attachment, Email, Error, Outgoing, RetryConfig, Retryable, Sender};

use crate::{Delivery, FakeHttp, FakeSmtp, Fault, Reply, Request};

/// An attachment as it went out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SentAttachment {
    /// Its file name.
    pub filename: String,
    /// Whether it is part of the HTML body rather than a file to save.
    pub inline: bool,
    /// Its Content-ID, without angle brackets.
    pub content_id: String,
}

/// A message as it went out, whatever the format it went out in. Recipients
/// are bare addresses.
///
/// Leave a field empty only if the request did not have it: the checks read
/// that as the sender having lost it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sent {
    /// The sender's address.
    pub from: String,
    /// `To`.
    pub to: Vec<String>,
    /// `Cc`.
    pub cc: Vec<String>,
    /// Recipients in the envelope (or the API's Bcc field) only.
    pub bcc: Vec<String>,
    /// The subject, decoded.
    pub subject: String,
    /// The `text/plain` body.
    pub text: String,
    /// The `text/html` body.
    pub html: String,
    /// Custom header fields: those the format has no other place for.
    pub headers: Vec<(String, String)>,
    /// Attachments and inline parts.
    pub attachments: Vec<SentAttachment>,
}

/// Header fields that are not custom ones.
const STANDARD: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "reply-to",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "dkim-signature",
];

impl Sent {
    /// Read a rendered message. `recipients` is its envelope; those named
    /// in no header become [`bcc`](Sent::bcc).
    pub fn from_message<S: AsRef<str>>(message: &[u8], recipients: &[S]) -> Result<Sent, ParseError> {
        let mut x = Extracted::new();
        x.read(message)?;
        let (mut to, mut cc, mut bcc) = (Vec::new(), Vec::new(), Vec::new());
        for r in recipients.iter().map(AsRef::as_ref) {
            let list = match r {
                _ if x.to().any(|(_, a)| a == r) => &mut to,
                _ if x.cc().any(|(_, a)| a == r) => &mut cc,
                _ => &mut bcc,
            };
            list.push(r.to_owned());
        }
        let mut headers = Vec::new();
        for h in mailo_mime::parse(message)?.headers() {
            let h = h?;
            let name = String::from_utf8_lossy(h.name).into_owned();
            if !STANDARD.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                headers.push((name, String::from_utf8_lossy(h.value).into_owned()));
            }
        }
        Ok(Sent {
            from: mailo_addr::parse(x.from()).map_or_else(|_| x.from().to_owned(), |a| a.email.to_owned()),
            to,
            cc,
            bcc,
            subject: x.subject().to_owned(),
            text: String::from_utf8_lossy(x.text()).into_owned(),
            html: String::from_utf8_lossy(x.html()).into_owned(),
            headers,
            attachments: x
                .attachments()
                .map(|a| SentAttachment {
                    filename: a.filename.to_owned(),
                    inline: !a.content_id.is_empty(),
                    content_id: a.content_id.to_owned(),
                })
                .collect(),
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Things a provider's API may have no way to express. Set one only then:
/// it turns the checks for it off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unsupported {
    /// Custom header fields.
    pub headers: bool,
    /// Attachments.
    pub attachments: bool,
    /// The difference between inline parts and attachments.
    pub inline: bool,
}

/// What [`http`] needs to know about a sender.
#[derive(Debug, Clone)]
pub struct Harness<N, D> {
    /// Makes a sender for this base URL with this retry policy.
    pub new_sender: N,
    /// Reads a request the sender made.
    pub decode: D,
    /// What the API answers when all is well.
    pub success: Reply,
    /// What the API cannot express.
    pub unsupported: Unsupported,
}

const RETRIES: u32 = 3;

fn fast(max_retries: u32) -> RetryConfig {
    RetryConfig {
        max_retries,
        initial_interval: Duration::from_millis(1),
        max_interval: Duration::from_millis(2),
        ..RetryConfig::default()
    }
}

/// Collects failures under the name of the check that found them.
#[derive(Default)]
struct Checks {
    name: &'static str,
    failed: Vec<String>,
}

impl Checks {
    fn that(&mut self, ok: bool, what: impl Display) {
        if !ok {
            self.failed.push(format!("{}: {what}", self.name));
        }
    }

    fn finish(self) {
        assert!(
            self.failed.is_empty(),
            "the sender fails {} checks:\n  {}",
            self.failed.len(),
            self.failed.join("\n  ")
        );
    }

    /// The error a send must have ended in.
    fn error<T>(&mut self, r: Result<T, Error>) -> Option<Error> {
        self.that(r.is_err(), "the send succeeded");
        r.err()
    }

    /// Whether the message went out. [`RESERVED`] may be refused instead.
    fn accepted<T>(&mut self, check: &str, r: Result<T, Error>) -> bool {
        match r {
            Ok(_) => return true,
            Err(e) if check == RESERVED => self.that(!e.is_retryable(), format!("the refusal is not permanent: {e}")),
            Err(e) => self.that(false, format!("the send failed: {e}")),
        }
        false
    }

    fn permanent<T>(&mut self, r: Result<T, Error>) {
        if let Some(e) = self.error(r) {
            self.that(!e.is_retryable(), format!("the error says that trying again may help: {e}"));
        }
    }
}

const BASIC: Outgoing<'static> = Outgoing {
    email: Email {
        from: "sender@example.com",
        to: &["a@example.com"],
        cc: &[],
        reply_to: "",
        subject: "conformance",
        text: b"hello",
        html: b"",
        headers: &[],
        attachments: &[],
        date: None,
    },
    bcc: &[],
    envelope: mailo_send::Envelope { from: None, to: &[] },
};

const ILLEGAL_HEADER: &[(&str, &str)] = &[("X-Bad\r\nBcc", "attacker@evil.test")];

type Check = fn(&mut Checks, &Sent, Unsupported);

/// The check whose message a sender may also refuse, as SMTP does.
const RESERVED: &str = "keeps custom headers from replacing the message's own";

/// The messages both suites send, and what must arrive.
fn messages() -> [(&'static str, Outgoing<'static>, Check); 6] {
    let with = |f: fn(&mut Outgoing<'static>)| {
        let mut m = BASIC;
        f(&mut m);
        m
    };
    [
        ("delivers a basic message", BASIC, |c, s, _| {
            c.that(s.from == "sender@example.com", format!("From is {:?}", s.from));
            c.that(s.to == ["a@example.com"], format!("To is {:?}", s.to));
            c.that(s.subject == "conformance", format!("the subject is {:?}", s.subject));
            c.that(s.text.trim_end() == "hello", format!("the text is {:?}", s.text));
            c.that(s.html.is_empty(), format!("there is an HTML body: {:?}", s.html));
        }),
        (
            "delivers to every recipient",
            with(|m| {
                m.email.to = &["a@example.com", "b@example.com"];
                m.email.cc = &["c@example.com"];
                m.bcc = &["d@example.com"];
            }),
            |c, s, _| {
                c.that(s.to == ["a@example.com", "b@example.com"], format!("To is {:?}", s.to));
                c.that(s.cc == ["c@example.com"], format!("Cc is {:?}", s.cc));
                c.that(s.bcc == ["d@example.com"], format!("Bcc is {:?}", s.bcc));
            },
        ),
        (
            // Guessing the type from the content turns "<p1>" into markup.
            "keeps text and HTML apart",
            with(|m| {
                m.email.text = b"Please review <p1> pricing before Friday.";
                m.email.html = b"<p>Please review pricing.</p>";
            }),
            |c, s, _| {
                c.that(s.text.contains("<p1>"), format!("the text is {:?}", s.text));
                c.that(s.html.contains("<p>Please review"), format!("the HTML is {:?}", s.html));
                c.that(!s.html.contains("<p1>"), "the text was sent as HTML");
            },
        ),
        (
            "forwards custom headers",
            with(|m| m.email.headers = &[("List-Unsubscribe", "<https://x.test/u>"), ("X-Campaign", "spring")]),
            |c, s, no| {
                for (k, v) in [("List-Unsubscribe", "<https://x.test/u>"), ("X-Campaign", "spring")] {
                    c.that(no.headers || s.header(k) == Some(v), format!("{k} is {:?}", s.header(k)));
                }
            },
        ),
        (
            RESERVED,
            with(|m| {
                m.email.headers = &[("Subject", "hijacked"), ("From", "attacker@evil.test"), ("X-Kept", "yes")];
            }),
            |c, s, no| {
                for k in ["Subject", "From", "To", "Cc", "Bcc"] {
                    c.that(s.header(k).is_none(), format!("{k} was forwarded as a custom header"));
                }
                c.that(no.headers || s.header("X-Kept") == Some("yes"), "a legitimate header was dropped too");
                c.that(s.subject == "conformance", format!("the subject became {:?}", s.subject));
                c.that(s.from == "sender@example.com", format!("From became {:?}", s.from));
            },
        ),
        (
            "marks cid: images inline",
            with(|m| {
                m.email.html = b"<img src=\"cid:logo\">";
                m.email.attachments = &[
                    Attachment { filename: "logo.png", content_type: "image/png", data: b"x", content_id: "logo" },
                    Attachment { filename: "doc.pdf", content_type: "application/pdf", data: b"y", content_id: "" },
                ];
            }),
            |c, s, no| {
                if no.attachments {
                    return;
                }
                c.that(s.attachments.len() == 2, format!("{} attachments arrived", s.attachments.len()));
                for (name, inline) in [("logo.png", true), ("doc.pdf", false)] {
                    match s.attachments.iter().find(|a| a.filename == name) {
                        Some(a) => c.that(no.inline || a.inline == inline, format!("{name}: inline is {}", a.inline)),
                        None => c.that(false, format!("{name} is missing")),
                    }
                }
            },
        ),
    ]
}

/// Check a sender that calls an HTTP API.
///
/// # Panics
///
/// If the sender fails a check, with every failure listed.
pub async fn http<S, N, D>(h: &Harness<N, D>)
where
    S: Sender,
    N: Fn(&str, RetryConfig) -> S,
    D: Fn(&Request) -> Sent,
{
    let mut c = Checks::default();
    // Start an API that gives `replies` in turn, then the last one forever.
    let start = |replies: Vec<Reply>, max_retries: u32| {
        let at = Cell::new(0usize);
        let api = FakeHttp::start(move |_| {
            let i = at.get().min(replies.len().saturating_sub(1));
            at.set(i + 1);
            replies.get(i).cloned().unwrap_or(Reply::close())
        });
        api.map(|api| {
            let s = (h.new_sender)(&api.url(), fast(max_retries));
            (api, s)
        })
    };
    macro_rules! start {
        ($replies:expr, $retries:expr) => {
            match start($replies, $retries) {
                Ok(x) => x,
                Err(e) => return assert!(false, "cannot start the fake API: {e}"),
            }
        };
    }

    for (name, m, check) in messages() {
        c.name = name;
        let (api, mut s) = start!(vec![h.success.clone()], RETRIES);
        if !c.accepted(name, s.send(&m).await) {
            c.that(api.requests().is_empty(), "a request was made");
            continue;
        }
        match api.requests().as_slice() {
            [r] => check(&mut c, &(h.decode)(r), h.unsupported),
            other => c.that(false, format!("{} requests were made", other.len())),
        }
    }

    c.name = "refuses an illegal header name";
    if !h.unsupported.headers {
        let (api, mut s) = start!(vec![h.success.clone()], RETRIES);
        let mut m = BASIC;
        m.email.headers = ILLEGAL_HEADER;
        c.permanent(s.send(&m).await);
        c.that(api.requests().is_empty(), "a request was made");
    }

    c.name = "refuses a message without recipients";
    let (api, mut s) = start!(vec![h.success.clone()], RETRIES);
    let mut m = BASIC;
    m.email.to = &[];
    c.permanent(s.send(&m).await);
    c.that(api.connections() == 0, "a connection was opened");

    c.name = "refuses a separate envelope";
    let (api, mut s) = start!(vec![h.success.clone()], RETRIES);
    let mut m = BASIC;
    m.envelope.to = &["other@example.com"];
    c.permanent(s.send(&m).await);
    c.that(api.requests().is_empty(), "a request was made");

    c.name = "gives up on a permanent status, with the API's explanation";
    for status in [400, 401, 403, 404, 422] {
        let detail = "recipient address is on the suppression list";
        let body = format!(r#"{{"ErrorCode":406,"Message":"{detail}"}}"#);
        let (api, mut s) = start!(vec![Reply::new(status).body(body)], RETRIES);
        let r = s.send(&BASIC).await;
        let said = r.as_ref().err().map(ToString::to_string).unwrap_or_default();
        c.permanent(r);
        c.that(said.contains(detail), format!("status {status}: the error is only {said:?}"));
        c.that(api.requests().len() == 1, format!("status {status}: {} requests", api.requests().len()));
    }

    c.name = "retries a transient status";
    for status in [408, 429, 500, 502, 503] {
        let (api, mut s) = start!(vec![Reply::new(status)], RETRIES);
        if let Some(e) = c.error(s.send(&BASIC).await) {
            c.that(e.is_retryable(), format!("status {status}: the error says that trying again is useless"));
        }
        let n = api.requests().len();
        c.that(n == RETRIES as usize + 1, format!("status {status}: {n} requests"));
    }

    c.name = "succeeds when a retry does";
    let (api, mut s) = start!(vec![Reply::new(503), Reply::close(), h.success.clone()], RETRIES);
    if let Err(e) = s.send(&BASIC).await {
        c.that(false, format!("the send failed: {e}"));
    }
    let seen = api.requests();
    c.that(seen.len() == 3, format!("{} requests", seen.len()));

    c.name = "waits as long as Retry-After says";
    let (_api, mut s) = start!(vec![Reply::new(429).header("Retry-After", "1"), h.success.clone()], RETRIES);
    let begun = Instant::now();
    if let Err(e) = s.send(&BASIC).await {
        c.that(false, format!("the send failed: {e}"));
    }
    c.that(begun.elapsed() >= Duration::from_millis(900), format!("it waited {:?} of 1 s", begun.elapsed()));

    c.name = "tries once when retries are off";
    let (api, mut s) = start!(vec![Reply::new(503)], 0);
    c.error(s.send(&BASIC).await);
    c.that(api.requests().len() == 1, format!("{} requests", api.requests().len()));

    c.name = "works again after a send was cancelled";
    let (_api, mut s) = start!(vec![Reply::silent(), h.success.clone()], 0);
    let cut = kinetio::time::timeout(Duration::from_millis(50), s.send(&BASIC)).await;
    c.that(cut.is_err(), "the send ended without an answer");
    if let Err(e) = s.send(&BASIC).await {
        c.that(false, format!("the next send failed: {e}"));
    }

    c.finish();
}

/// Check a sender that speaks SMTP. `new_sender` makes one for a host and
/// port, without TLS or login, with the given retry policy.
///
/// # Panics
///
/// If the sender fails a check, with every failure listed.
pub async fn smtp<S: Sender>(new_sender: impl Fn(&str, u16, RetryConfig) -> S) {
    let mut c = Checks::default();
    macro_rules! start {
        ($fault:expr, $retries:expr) => {
            match FakeSmtp::start() {
                Ok(server) => {
                    server.set_fault($fault);
                    let s = new_sender(server.host(), server.port(), fast($retries));
                    (server, s)
                }
                Err(e) => return assert!(false, "cannot start the fake server: {e}"),
            }
        };
    }

    for (name, m, check) in messages() {
        c.name = name;
        let (server, mut s) = start!(Fault::None, RETRIES);
        let accepted = c.accepted(name, s.send(&m).await);
        let got = server.deliveries();
        if !accepted {
            c.that(got.is_empty(), "a message was delivered");
            continue;
        }
        let [Delivery { from, to, message }] = got.as_slice() else {
            c.that(false, format!("{} messages arrived", got.len()));
            continue;
        };
        c.that(from == "sender@example.com", format!("MAIL FROM is {from:?}"));
        match Sent::from_message(message, to) {
            Ok(sent) => check(&mut c, &sent, Unsupported::default()),
            Err(e) => c.that(false, format!("the message cannot be read: {e}")),
        }
        if let Ok(parsed) = mailo_mime::parse(message) {
            c.that(parsed.header("Bcc").is_none(), "Bcc recipients are named in the message");
            for field in ["Date", "Message-ID"] {
                c.that(parsed.header(field).is_some_and(|v| !v.is_empty()), format!("{field} is missing"));
            }
        }
    }

    c.name = "refuses an illegal header name";
    let (server, mut s) = start!(Fault::None, RETRIES);
    let mut m = BASIC;
    m.email.headers = ILLEGAL_HEADER;
    c.permanent(s.send(&m).await);
    c.that(server.deliveries().is_empty(), "a message was delivered");

    c.name = "refuses a message without recipients";
    let (server, mut s) = start!(Fault::None, RETRIES);
    let mut m = BASIC;
    m.email.to = &[];
    c.permanent(s.send(&m).await);
    c.that(server.connections() == 0, "a connection was opened");

    c.name = "delivers to the envelope when there is one";
    let (server, mut s) = start!(Fault::None, RETRIES);
    let mut m = BASIC;
    m.bcc = &["hidden@example.com"];
    m.envelope = mailo_send::Envelope { from: Some("bounce+1@example.com"), to: &["Only <only@example.com>"] };
    if let Err(e) = s.send(&m).await {
        c.that(false, format!("the send failed: {e}"));
    }
    m.envelope = mailo_send::Envelope { from: Some(""), to: &[] };
    if let Err(e) = s.send(&m).await {
        c.that(false, format!("the send with a null return path failed: {e}"));
    }
    let got: Vec<_> = server.deliveries().into_iter().map(|d| (d.from, d.to)).collect();
    let want = [("bounce+1@example.com", vec!["only@example.com"]), ("", vec!["a@example.com", "hidden@example.com"])];
    c.that(
        got.len() == 2 && got.iter().zip(&want).all(|(g, w)| g.0 == w.0 && g.1 == w.1),
        format!("the envelopes were {got:?}"),
    );

    for (name, fault, retries, want) in [
        ("gives up on a permanent reply", Fault::Permanent, RETRIES, 1),
        ("retries a transient reply", Fault::Transient, RETRIES, RETRIES as usize + 1),
        ("tries once when retries are off", Fault::Transient, 0, 1),
    ] {
        c.name = name;
        let (server, mut s) = start!(fault, retries);
        if let Some(e) = c.error(s.send(&BASIC).await) {
            c.that(e.is_retryable() == (fault == Fault::Transient), format!("wrongly classified: {e}"));
        }
        c.that(server.rcpt_attempts() == want, format!("{} attempts, not {want}", server.rcpt_attempts()));
    }

    c.name = "works again after a send was cancelled";
    let (server, mut s) = start!(Fault::Silent, 0);
    let cut = kinetio::time::timeout(Duration::from_millis(50), s.send(&BASIC)).await;
    c.that(cut.is_err(), "the send ended without an answer");
    server.set_fault(Fault::None);
    if let Err(e) = s.send(&BASIC).await {
        c.that(false, format!("the next send failed: {e}"));
    }
    c.that(server.deliveries().len() == 1, format!("{} messages arrived", server.deliveries().len()));

    c.finish();
}
