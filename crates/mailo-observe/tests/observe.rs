//! What observers are told, and what `Metrics` makes of it.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use mailo_observe::*;
use mailo_send::{Attachment, Email, Error, Outgoing, Receipt, Rejected, Sender};

/// The subject picks the result.
struct Fake;

impl Sender for Fake {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        match m.email.subject {
            "permanent" => Err(Error::permanent("no")),
            "retryable" => Err(Error::transient("later")),
            "hang" => std::future::pending().await,
            "partial" => {
                let mut r = Receipt::default();
                r.rejected.push(Rejected { address: "b@example.com".into(), code: 550, text: "no".into() });
                Ok(r)
            }
            _ => Ok(Receipt::default()),
        }
    }
    async fn ping(&mut self) -> Result<(), Error> {
        Err(Error::transient("down"))
    }
}

fn mail(subject: &str) -> Outgoing<'_> {
    let email = Email {
        from: "secret-sender@example.com",
        to: &["a@example.com", "b@example.com"],
        subject,
        text: b"12345",
        html: b"678",
        ..Email::default()
    };
    Outgoing { email, bcc: &["c@example.com"], ..Outgoing::default() }
}

/// Keeps every call as text.
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<String>>>);

impl Observer for Log {
    type Span = usize;
    fn start(&self, op: &Operation) -> usize {
        self.0.borrow_mut().push(format!("start {op:?}"));
        self.0.borrow().len()
    }
    fn end(&self, span: usize, _: &Operation, o: &Outcome) {
        self.0.borrow_mut().push(format!("end {span} {} rejected={}", o.status.as_str(), o.rejected));
    }
}

#[test]
fn counts_every_outcome() {
    kinetio::block_on(async {
        let m = Metrics::new();
        let mut s = Observed::new(Fake, "fake", &m);
        for subject in ["ok", "ok", "partial", "permanent", "retryable"] {
            let _ = s.send(&mail(subject)).await;
        }
        let hang = kinetio::time::timeout(Duration::from_millis(20), s.send(&mail("hang"))).await;
        assert!(hang.is_err());
        s.ping().await.unwrap_err();

        let got = m.snapshot();
        assert_eq!((got.send.success, got.send.permanent, got.send.retryable, got.send.cancelled), (3, 1, 1, 1));
        assert_eq!((got.ping.retryable, got.ping.total(), got.receive.total()), (1, 1, 0));
        assert_eq!(got.rejected_recipients, 1);
        assert_eq!((got.send_bytes.count, got.send_bytes.sum), (6, 48.0));
        assert_eq!((got.send_recipients.count, got.send_recipients.sum), (6, 18.0));
        assert_eq!(got.send_recipients.buckets[2], (3.0, 6), "a value on the bound belongs to that bucket");
        assert_eq!(got.send_duration.count, 6);
        assert!(got.send_duration.sum >= 0.02 && got.send_duration.sum < 10.0, "{:?}", got.send_duration);
        assert_eq!(got.send_duration.buckets.last().unwrap(), &(f64::INFINITY, 0));
    });
}

#[test]
fn values_over_every_bound_are_kept() {
    kinetio::block_on(async {
        let m = Metrics::new();
        let to = vec!["a@example.com"; 5001];
        let email = Email { from: "a@example.com", to: &to, ..Email::default() };
        Observed::new(Fake, "fake", &m).send(&Outgoing::from(email)).await.unwrap();
        assert_eq!(m.snapshot().send_recipients.buckets.last().unwrap().1, 1);
    });
}

#[test]
fn observers_pair_and_see_no_personal_data() {
    kinetio::block_on(async {
        let (log, m) = (Log::default(), Metrics::new());
        let mut s = Observed::new(Fake, "fake", (log.clone(), &m));
        let mut msg = mail("private subject");
        let attachments = [Attachment { filename: "salary.pdf", ..Attachment::default() }];
        msg.email.attachments = &attachments;
        s.send(&msg).await.unwrap();
        s.send(&mail("partial")).await.unwrap();
        let log = log.0.borrow();
        assert_eq!(
            log[0],
            "start Operation { kind: Send, transport: \"fake\", recipients: 3, bytes: 8, attachments: 1, limit: 0 }"
        );
        assert_eq!(log[1], "end 1 success rejected=0");
        assert_eq!(log[3], "end 3 success rejected=1");
        assert_eq!(m.snapshot().send.success, 2);
        let all = log.join("\n");
        for secret in ["example.com", "private", "salary"] {
            assert!(!all.contains(secret), "{secret} leaked into {all}");
        }
    });
}

#[test]
fn a_failed_receive_records_no_messages() {
    kinetio::block_on(async {
        let m = Metrics::new();
        let ok = receive(&m, "imap", async { Ok::<_, Error>(vec![1, 2]) }, Vec::len).await.unwrap();
        assert_eq!(ok, [1, 2]);
        receive(&m, "imap", async { Err::<Vec<u8>, _>(Error::transient("x")) }, Vec::len).await.unwrap_err();
        let got = m.snapshot();
        assert_eq!((got.receive.success, got.receive.retryable, got.received_messages), (1, 1, 2));
        assert_eq!(got.send.total(), 0);
    });
}

#[test]
fn receivers_are_observed_too() {
    use kinetio::sync::CancellationToken;
    use mailo_observe::{Observed, Operation, Outcome};
    use mailo_receive::{Batch, Error, Receiver, Search};

    struct Two;
    impl Receiver for Two {
        async fn receive(&mut self, _: usize, mail: &mut Batch) -> Result<(), Error> {
            mail.clear();
            (1..=2).for_each(|n| mail.add(b"Subject: x\r\n\r\n", |m| m.uid = n));
            Ok(())
        }
        async fn search(&mut self, _: &Search<'_>, _: usize, _: &mut Batch) -> Result<(), Error> {
            Err(Error::transient("down"))
        }
        async fn idle(&mut self, _: &CancellationToken, _: &mut Batch) -> Result<(), Error> {
            Ok(())
        }
        async fn ping(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }
    struct Limits(std::cell::Cell<usize>);
    impl Observer for Limits {
        type Span = ();
        fn start(&self, op: &Operation) {
            self.0.set(self.0.get() + op.limit);
        }
        fn end(&self, (): (), _: &Operation, _: &Outcome) {}
    }

    kinetio::block_on(async {
        let (m, limits) = (Metrics::new(), Limits(std::cell::Cell::new(0)));
        let mut r = Observed::new(Two, "imap", (&m, &limits));
        let mut mail = Batch::new();
        r.receive(7, &mut mail).await.unwrap();
        r.search(&Search::default(), 5, &mut mail).await.unwrap_err();
        r.idle(&CancellationToken::new(), &mut mail).await.unwrap();
        r.ping().await.unwrap();
        let got = m.snapshot();
        assert_eq!((got.receive.success, got.receive.retryable, got.received_messages), (1, 1, 2));
        assert_eq!((got.ping.success, limits.0.get()), (1, 12));
    });
}
