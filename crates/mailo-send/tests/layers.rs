//! Suppression, one-click and the background worker, over a test sender.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::fmt;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use kinetio::time::{sleep, timeout};
use mailo_send::*;

/// Records what it is given; the subject picks the behaviour.
#[derive(Clone, Default)]
struct Fake {
    sent: Rc<RefCell<Vec<OwnedMessage>>>,
    made: Rc<Cell<usize>>,
    busy: Rc<Cell<usize>>,
    peak: Rc<Cell<usize>>,
}

impl Sender for Fake {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        self.busy.set(self.busy.get() + 1);
        self.peak.set(self.peak.get().max(self.busy.get()));
        let r = match m.email.subject {
            "slow" => {
                sleep(Duration::from_millis(20)).await;
                Ok(())
            }
            "hang" => std::future::pending().await,
            "panic" => panic!("boom"),
            "fail" => Err(Error::permanent("no")),
            _ => Ok(()),
        };
        self.busy.set(self.busy.get() - 1);
        r?;
        self.sent.borrow_mut().push(OwnedMessage::from(m));
        Ok(Receipt::default())
    }
    async fn ping(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

fn msg(subject: &str) -> OwnedMessage {
    OwnedMessage { subject: subject.into(), to: vec!["a@example.com".into()], ..Default::default() }
}

fn mail<'a>(to: &'a [&'a str], cc: &'a [&'a str]) -> Email<'a> {
    Email { from: "me@example.com", to, cc, ..Email::default() }
}

#[derive(Debug)]
struct Down;
impl fmt::Display for Down {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("list is down")
    }
}
impl std::error::Error for Down {}
struct Broken;
impl Suppressor for Broken {
    type Error = Down;
    async fn suppressed(&self, _: &str) -> Result<bool, Down> {
        Err(Down)
    }
}

#[test]
fn normalised_addresses() {
    for a in ["alice@example.com", " Alice@EXAMPLE.com ", "Alice <ALICE@example.com>", "\"A, B\" <alice@Example.com>"] {
        assert_eq!(normalize_address(a), "alice@example.com", "{a}");
    }
    assert_eq!(normalize_address("  Not An Address "), "not an address");
}

#[test]
fn suppressed_recipients_are_removed_everywhere() {
    kinetio::block_on(async {
        let list = Arc::new(SuppressionList::new());
        list.add("Bad <BAD@example.com>", Reason::Complaint);
        list.add("cc@example.com", Reason::Manual);
        let fake = Fake::default();
        let dropped = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&dropped);
        let mut s =
            Suppress::new(fake.clone(), Arc::clone(&list)).on_suppressed(move |a| log.borrow_mut().push(a.to_owned()));

        let to = ["ok@example.com", "bad@Example.com"];
        let email = mail(&to, &["CC@example.com"]);
        s.send(&Outgoing { email, bcc: &["B <bad@example.com>", "b@example.com"], ..Outgoing::default() })
            .await
            .unwrap();
        {
            let sent = fake.sent.borrow();
            assert_eq!(sent[0].to, ["ok@example.com"]);
            assert!(sent[0].cc.is_empty());
            assert_eq!(sent[0].bcc, ["b@example.com"]);
        }
        assert_eq!(*dropped.borrow(), ["bad@Example.com", "CC@example.com", "B <bad@example.com>"]);

        // Nobody left: nothing is sent, and retrying is pointless.
        let e = s.send(&Outgoing::from(mail(&["bad@example.com"], &[]))).await.unwrap_err();
        assert!(matches!(e, Error::AllSuppressed) && !e.is_retryable());
        assert_eq!(fake.sent.borrow().len(), 1);

        // Taken off the list, the address gets mail again.
        assert_eq!(list.remove("BAD@example.com").unwrap().reason, Reason::Complaint);
        s.send(&Outgoing::from(mail(&["bad@example.com"], &[]))).await.unwrap();
        assert_eq!(fake.sent.borrow().len(), 2);
    });
}

#[test]
fn a_broken_list_stops_mail_unless_told_otherwise() {
    kinetio::block_on(async {
        let fake = Fake::default();
        let m = Outgoing::from(mail(&["a@example.com"], &[]));
        let e = Suppress::new(fake.clone(), Broken).send(&m).await.unwrap_err();
        assert!(e.is_retryable() && e.downcast_ref::<Down>().is_some());
        assert!(fake.sent.borrow().is_empty());
        Suppress::new(fake.clone(), Broken).allow_on_error().send(&m).await.unwrap();
        assert_eq!(fake.sent.borrow().len(), 1);
    });
}

#[test]
fn one_click_is_required() {
    kinetio::block_on(async {
        let fake = Fake::default();
        let mut s = RequireOneClick::new(fake.clone());
        let email = mail(&["a@example.com"], &[]);
        let e = s.send(&Outgoing::from(email)).await.unwrap_err();
        assert!(matches!(e, Error::OneClickRequired) && !e.is_retryable());
        let h = OneClick::new(&["https://example.com/u"]).unwrap();
        s.send(&Outgoing::from(Email { headers: &h.headers(), ..email })).await.unwrap();
        assert_eq!(fake.sent.borrow().len(), 1);
    });
}

type Done = Rc<RefCell<Vec<(String, Result<Receipt, Error>)>>>;

fn start(capacity: usize, workers: usize) -> (Fake, Done, Background) {
    let fake = Fake::default();
    let done: Done = Rc::default();
    let (f, d) = (fake.clone(), Rc::clone(&done));
    let bg = Background::start(
        BackgroundConfig { capacity, workers },
        move || {
            f.made.set(f.made.get() + 1);
            f.clone()
        },
        move |m, r| d.borrow_mut().push((m.subject, r)),
    );
    (fake, done, bg)
}

#[test]
fn stop_sends_what_is_queued() {
    kinetio::block_on(async {
        let (fake, done, mut bg) = start(100, 3);
        let q = bg.queue();
        for _ in 0..30 {
            q.try_send(msg("slow")).unwrap();
        }
        bg.stop().await;
        assert_eq!(fake.sent.borrow().len(), 30);
        assert_eq!(fake.peak.get(), 3);
        assert_eq!(done.borrow().len(), 30);
        assert!(matches!(q.try_send(msg("late")), Err(QueueError::Stopped(m)) if m.subject == "late"));
        assert!(matches!(q.send(msg("late")).await, Err(QueueError::Stopped(_))));
        bg.stop().await; // again is harmless
    });
}

#[test]
fn a_full_queue_refuses_or_waits() {
    kinetio::block_on(async {
        let (fake, _done, mut bg) = start(2, 1);
        let q = bg.queue();
        q.try_send(msg("slow")).unwrap();
        q.try_send(msg("slow")).unwrap();
        let e = q.try_send(msg("third")).unwrap_err();
        assert!(matches!(&e, QueueError::Full(_)));
        assert_eq!(e.into_message().subject, "third");
        // send waits for room instead.
        timeout(Duration::from_secs(5), q.send(msg("fourth"))).await.unwrap().unwrap();
        bg.stop().await;
        assert_eq!(fake.sent.borrow().len(), 3);
    });
}

#[test]
fn stopping_releases_a_waiting_send() {
    kinetio::block_on(async {
        let (_fake, _done, mut bg) = start(1, 1);
        let q = bg.queue();
        q.try_send(msg("hang")).unwrap();
        sleep(Duration::from_millis(5)).await; // the worker takes it
        q.try_send(msg("queued")).unwrap();
        let q2 = q.clone();
        let waiting = kinetio::spawn(async move { q2.send(msg("waiting")).await });
        sleep(Duration::from_millis(5)).await;
        let left = bg.stop_now().await;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].subject, "queued");
        assert!(matches!(waiting.await.unwrap(), Err(QueueError::Stopped(m)) if m.subject == "waiting"));
    });
}

#[test]
fn stop_now_after_a_stop_that_timed_out() {
    kinetio::block_on(async {
        let (_fake, done, mut bg) = start(10, 2);
        let q = bg.queue();
        for s in ["hang", "hang", "a", "b"] {
            q.try_send(msg(s)).unwrap();
        }
        assert!(timeout(Duration::from_millis(30), bg.stop()).await.is_err());
        let left = timeout(Duration::from_secs(5), bg.stop_now()).await.unwrap();
        assert_eq!(left.iter().map(|m| m.subject.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        let done = done.borrow();
        assert_eq!(done.len(), 2);
        assert!(done.iter().all(|(s, r)| s == "hang" && matches!(r, Err(Error::Interrupted))));
    });
}

#[test]
fn failures_are_reported_and_a_panic_does_not_stop_the_worker() {
    kinetio::block_on(async {
        let (fake, done, mut bg) = start(10, 1);
        let q = bg.queue();
        for s in ["fail", "panic", "ok"] {
            q.try_send(msg(s)).unwrap();
        }
        bg.stop().await;
        let done = done.borrow();
        assert!(matches!(&done[0], (s, Err(Error::Transport { .. })) if s == "fail"));
        assert!(matches!(&done[1], (s, Err(Error::Panicked(w))) if s == "panic" && w == "boom"));
        assert!(matches!(&done[2], (s, Ok(_)) if s == "ok"));
        assert_eq!(fake.made.get(), 2, "the panicked sender is replaced");
    });
}

#[test]
fn dropping_stops_the_workers() {
    kinetio::block_on(async {
        let (fake, _done, bg) = start(10, 1);
        let q = bg.queue();
        q.try_send(msg("slow")).unwrap();
        drop(bg);
        assert!(q.is_stopped() && q.is_empty());
        assert!(q.try_send(msg("late")).is_err());
        sleep(Duration::from_millis(40)).await;
        assert!(fake.sent.borrow().is_empty());
    });
}

#[cfg(feature = "bounce")]
#[test]
fn bounces_and_complaints_reach_the_list() {
    let dsn = |action: &str, status: &str| {
        format!(
            "From: MAILER-DAEMON@mx.example\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n\
             --b\r\nContent-Type: message/delivery-status\r\n\r\n\
             Reporting-MTA: dns; mx.example\r\nArrival-Date: Fri, 25 Dec 2026 12:00:00 +0000\r\n\r\n\
             Final-Recipient: rfc822; Gone@Example.com\r\nAction: {action}\r\nStatus: {status}\r\n\
             Diagnostic-Code: smtp; 550 no\r\n such user\r\n\r\n--b--\r\n"
        )
    };
    let list = SuppressionList::new();
    let mut scratch = Vec::new();
    for (action, status, want) in [("delayed", "4.4.1", 0), ("failed", "4.2.2", 0), ("failed", "5.1.1", 1)] {
        let raw = dsn(action, status);
        let d = mailo_bounce::parse_dsn(raw.as_bytes(), &mut scratch).unwrap();
        assert_eq!(list.record_dsn(&d), want, "{action} {status}");
    }
    let e = list.get("gone@example.com").unwrap();
    assert_eq!((e.reason, e.at), (Reason::HardBounce, 1_798_200_000));
    assert!(e.detail.contains("550 no such user"), "{}", e.detail);

    let arf = |kind: &str| {
        format!(
            "From: fbl@isp.example\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=feedback-report; boundary=b\r\n\r\n\
             --b\r\nContent-Type: message/feedback-report\r\n\r\n\
             Feedback-Type: {kind}\r\nVersion: 1\r\nOriginal-Rcpt-To: <cross@example.com>\r\n\r\n--b--\r\n"
        )
    };
    let raw = arf("not-spam");
    assert!(!list.record_arf(&mailo_bounce::parse_arf(raw.as_bytes(), &mut scratch).unwrap()));
    let raw = arf("abuse");
    assert!(list.record_arf(&mailo_bounce::parse_arf(raw.as_bytes(), &mut scratch).unwrap()));
    assert_eq!(list.get("cross@example.com").unwrap().detail, "abuse");
    assert_eq!(list.len(), 2);
}

#[cfg(feature = "webhook")]
#[test]
fn webhook_events_reach_the_list() {
    let list = SuppressionList::new();
    let body = br#"[
        {"email":"hard@example.com","event":"bounce","type":"bounce","reason":"550 \"gone\"","timestamp":1798200000},
        {"email":"open@example.com","event":"open","timestamp":1},
        {"email":"unsub@example.com","event":"unsubscribe","timestamp":1},
        {"email":"spam@example.com","event":"spamreport","timestamp":1}
    ]"#;
    let n = mailo_webhook::sendgrid::events(body).unwrap().filter(|e| list.record_event(e)).count();
    assert_eq!(n, 2);
    let e = list.get("hard@example.com").unwrap();
    assert_eq!((e.reason, e.at, e.detail.as_str()), (Reason::HardBounce, 1_798_200_000, "550 \"gone\""));
    assert_eq!(list.get("spam@example.com").unwrap().reason, Reason::Complaint);
}

/// Fails every message with the error `0` makes, counting them.
struct Refuses(fn() -> Error, Rc<Cell<usize>>);
impl Sender for Refuses {
    async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> {
        self.1.set(self.1.get() + 1);
        Err((self.0)())
    }
    async fn ping(&mut self) -> Result<(), Error> {
        Err((self.0)())
    }
}

#[test]
fn failover_moves_on_only_when_it_helps() {
    kinetio::block_on(async {
        let m = Outgoing::from(mail(&["a@example.com"], &[]));
        let hits = Rc::new(Cell::new(0));
        let down = |e| Refuses(e, Rc::clone(&hits));
        let ok = Fake::default();

        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        let mut s = Failover::new((down(|| Error::transient("busy")), ok.clone()))
            .on_fail(move |i, e| log.borrow_mut().push(format!("{i} {e}")));
        s.send(&m).await.unwrap();
        s.ping().await.unwrap();
        assert_eq!(*seen.borrow(), ["0 busy"]);
        assert_eq!(ok.sent.borrow().len(), 1);

        // The message's fault: nobody else is asked, and the error is plain.
        let mut s = Failover::new((down(|| Error::permanent("bad address")), ok.clone()));
        assert!(matches!(s.send(&m).await, Err(Error::Transport { retryable: false, .. })));
        assert_eq!(ok.sent.borrow().len(), 1);
        let mut s = Failover::new((down(|| Error::permanent("key revoked")), ok.clone())).when(|_| true);
        s.send(&m).await.unwrap();

        // Everything down: all errors, in order.
        hits.set(0);
        let mut s = Failover::new(vec![down(|| Error::transient("one")), down(|| Error::transient("two"))]);
        let e = s.send(&m).await.unwrap_err();
        assert_eq!((e.to_string().as_str(), hits.get()), ("every sender failed: one; two", 2));
        assert!(e.is_retryable() && e.retry_after().is_none());
        assert_eq!(s.ping().await.unwrap_err().to_string(), "every sender failed: one; two");

        let mut s = Failover::new(Vec::<Fake>::new());
        let e = s.send(&m).await.unwrap_err();
        assert!(matches!(e, Error::NoSenders) && !e.is_retryable());
        assert!(matches!(s.ping().await, Err(Error::NoSenders)));

        // Types picked at run time.
        let mut s = Failover::new([BoxSender::new(down(|| Error::transient("x"))), BoxSender::new(ok.clone())]);
        s.send(&m).await.unwrap();
        assert_eq!(ok.sent.borrow().len(), 3);
    });
}

#[test]
fn failover_errors_keep_their_details() {
    let after = |s| Error::Transport { retryable: true, retry_after: Some(Duration::from_secs(s)), source: "x".into() };
    let e = Error::Failover(vec![after(9), after(3)]);
    assert_eq!(e.retry_after(), Some(Duration::from_secs(3)));
    // One that named no delay may be back at once.
    assert_eq!(Error::Failover(vec![after(9), Error::transient("x")]).retry_after(), None);
    let e = Error::Failover(vec![after(9), Error::permanent(std::io::Error::other("disk"))]);
    assert!(!e.is_retryable() && e.retry_after().is_none());
    assert_eq!(e.downcast_ref::<std::io::Error>().unwrap().to_string(), "disk");
}

#[test]
fn rate_limit_paces_sends_and_not_pings() {
    kinetio::block_on(async {
        let bucket = Rc::new(TokenBucket::new(Duration::from_millis(20), 2));
        let fake = Fake::default();
        let mut s = RateLimited::new(fake.clone(), Rc::clone(&bucket));
        let m = Outgoing::from(mail(&["a@example.com"], &[]));
        let t = std::time::Instant::now();
        for _ in 0..5 {
            s.send(&m).await.unwrap();
        }
        assert!(t.elapsed() >= Duration::from_millis(59), "{:?}", t.elapsed());
        for _ in 0..100 {
            s.ping().await.unwrap();
        }
        // Giving up costs the others nothing. The turn is an hour away, so it
        // cannot come while a slow machine gives up twenty times.
        let hour = Duration::from_secs(3600);
        let b = TokenBucket::new(hour, 1);
        b.wait().await.unwrap();
        for _ in 0..20 {
            assert!(timeout(Duration::from_millis(1), b.wait()).await.is_err());
        }
        assert!(b.try_take().unwrap_err() <= hour);
    });
}

#[test]
fn log_lines() {
    kinetio::block_on(async {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let log = |e: &LogEntry<'_>| {
            // The duration differs from run to run.
            let line = e.to_string();
            let (a, b) = line.split_once(" duration=").unwrap();
            lines.borrow_mut().push(format!("{a} {}", b.split_once(' ').unwrap().1));
        };
        let mut s = Logged::new(Fake::default(), log);
        let mut email = mail(&["a@example.com", "\"B\" <b@example.com>"], &["c@example.com"]);
        email.text = b"hello";
        s.send(&Outgoing::from(email)).await.unwrap();
        email.subject = "hang";
        assert!(timeout(Duration::from_millis(5), s.send(&Outgoing::from(email))).await.is_err());
        s.ping().await.unwrap();
        let mut s = s.verbose();
        email.subject = "fail";
        s.send(&Outgoing::from(email)).await.unwrap_err();
        email.subject = "x\r\nsend recipients=0 \u{1b}[2J";
        s.send(&Outgoing::from(email)).await.unwrap();
        assert_eq!(
            *lines.borrow(),
            [
                "send recipients=3 attachments=0 bytes=5 result=success",
                "send recipients=3 attachments=0 bytes=5 result=cancelled",
                "send recipients=3 attachments=0 bytes=5 result=permanent from=\"me@example.com\" \
                 to=[\"a@example.com\", \"\\\"B\\\" <b@example.com>\"] subject=\"fail\" error=\"no\"",
                "send recipients=3 attachments=0 bytes=5 result=success from=\"me@example.com\" \
                 to=[\"a@example.com\", \"\\\"B\\\" <b@example.com>\"] \
                 subject=\"x\\r\\nsend recipients=0 \\u{1b}[2J\"",
            ]
        );
    });
}

#[test]
fn panics_become_errors() {
    kinetio::block_on(async {
        let mut s = CatchPanic::new(Fake::default());
        let email = Email { subject: "panic", ..mail(&["a@example.com"], &[]) };
        let e = s.send(&Outgoing::from(email)).await.unwrap_err();
        assert!(matches!(&e, Error::Panicked(m) if m == "boom") && !e.is_retryable());
        s.send(&Outgoing::from(mail(&["a@example.com"], &[]))).await.unwrap();
    });
}

#[test]
fn suppression_checks_the_envelope() {
    kinetio::block_on(async {
        let list = SuppressionList::new();
        list.add("bad@example.com", Reason::Complaint);
        let fake = Fake::default();
        let mut s = Suppress::new(fake.clone(), Arc::new(list));
        let email = mail(&["everyone@example.com"], &[]);
        let to = |to| Outgoing {
            email,
            envelope: Envelope { from: Some("bounce+1@example.com"), to },
            ..Outgoing::default()
        };
        s.send(&to(&["Bad <BAD@example.com>", "ok@example.com"])).await.unwrap();
        // Never falls back to the headers.
        assert!(matches!(s.send(&to(&["bad@example.com"])).await, Err(Error::AllSuppressed)));
        let sent = fake.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].envelope_to, ["ok@example.com"]);
        assert_eq!(sent[0].envelope_from.as_deref(), Some("bounce+1@example.com"));
        assert_eq!(sent[0].to, ["everyone@example.com"]);
    });
}

#[test]
fn a_function_as_suppression_list() {
    kinetio::block_on(async {
        let fake = Fake::default();
        let list = SuppressFn(async |a: &str| match a {
            "down@example.com" => Err(Down),
            a => Ok(a.starts_with("bad")),
        });
        let mut s = Suppress::new(fake.clone(), list);
        s.send(&Outgoing::from(mail(&["BAD@example.com", "ok@example.com"], &[]))).await.unwrap();
        assert_eq!(fake.sent.borrow()[0].to, ["ok@example.com"]);
        assert!(matches!(
            s.send(&Outgoing::from(mail(&["down@example.com"], &[]))).await,
            Err(Error::SuppressionLookup(_))
        ));
    });
}
