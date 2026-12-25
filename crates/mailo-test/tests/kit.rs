//! The fakes, driven by the real clients.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use kinetio::sync::CancellationToken;
use mailo_imap::{FlagOp, IdleEvent, Items, Set, proto::Search};
use mailo_send::{Email, Error, Outgoing, Retryable, Sender};
use mailo_smtp::{Envelope, Security};
use mailo_test::*;

fn mail<'a>(to: &'a [&'a str], subject: &'a str) -> Outgoing<'a> {
    Outgoing {
        email: Email { from: "me@example.com", to, subject, ..Email::default() },
        bcc: &["Boss <BOSS@example.com>"],
        ..Outgoing::default()
    }
}

#[test]
fn recorder_records_and_fails_on_request() {
    kinetio::block_on(async {
        let r = Recorder::new();
        let mut s = r.clone();
        let hooked = Rc::new(Cell::new(0));
        let (n, again) = (Rc::clone(&hooked), r.clone());
        // The callback may use the recorder.
        r.on_send(move |_| n.set(again.count()));

        s.send(&mail(&["Ann <ann@example.com>"], "one")).await.unwrap();
        s.send(&mail(&["bob@example.com"], "two")).await.unwrap();
        assert_eq!((r.count(), hooked.get()), (2, 2));
        assert_eq!(r.last().unwrap().subject, "two");
        assert_eq!(r.to("ANN@example.com").len(), 1);
        assert_eq!(r.to("boss@example.com").len(), 2, "Bcc counts");
        assert!(r.to("eve@example.com").is_empty());
        assert!(r.summary().contains("\"two\""), "{}", r.summary());

        r.fail_next([Some(Error::transient("busy")), None]);
        assert!(s.send(&mail(&["a@b.c"], "x")).await.unwrap_err().is_retryable());
        s.send(&mail(&["a@b.c"], "x")).await.unwrap();
        r.fail_with(|| Error::permanent("full"));
        r.fail_ping(|| Error::permanent("down"));
        for _ in 0..2 {
            assert_eq!(s.send(&mail(&["a@b.c"], "x")).await.unwrap_err().to_string(), "full");
        }
        s.ping().await.unwrap_err();
        assert_eq!(r.count(), 3, "failed sends are not recorded");

        r.reset();
        assert_eq!(r.summary(), "no messages were sent");
        s.ping().await.unwrap();
        s.send(&mail(&["a@b.c"], "x")).await.unwrap();
        assert_eq!(hooked.get(), 1, "the callback survives a reset");
    });
}

fn smtp_config(f: &FakeSmtp) -> mailo_smtp::Config {
    let mut c = mailo_smtp::Config::new(f.host(), f.port());
    c.security = Security::None;
    c
}

#[test]
fn smtp_login_and_refused_recipient() {
    kinetio::block_on(async {
        let f = FakeSmtp::with_login("u", "p").unwrap();
        f.refuse("gone@example.com");
        let mut cfg = smtp_config(&f);
        cfg.allow_plaintext_auth = true;
        cfg.credentials = Some(mailo_smtp::Credentials::Password { user: "u".into(), pass: "wrong".into() });
        assert!(mailo_smtp::Client::connect(&cfg).await.is_err());
        cfg.credentials = Some(mailo_smtp::Credentials::Password { user: "u".into(), pass: "p".into() });
        let mut c = mailo_smtp::Client::connect(&cfg).await.unwrap();
        let env = Envelope { from: "me@example.com", to: &["gone@example.com", "a@example.com"] };
        let sent = c.send(&env, b"Subject: hi\r\n\r\n.dot\r\n").await.unwrap();
        assert_eq!(sent.rejected.len(), 1);
        let d = f.deliveries();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].from.as_str(), d[0].to.as_slice()), ("me@example.com", &["a@example.com".to_owned()][..]));
        assert_eq!(d[0].message, b"Subject: hi\r\n\r\n.dot\r\n");
        assert_eq!((f.connections(), f.rcpt_attempts()), (2, 2));

        // Dropping the fake closes its connections and its port.
        drop(f);
        kinetio::time::sleep(Duration::from_millis(20)).await;
        c.noop().await.unwrap_err();
        assert!(mailo_smtp::Client::connect(&cfg).await.is_err());
    });
}

const ONE: &[u8] =
    b"From: Ann <ann@example.com>\r\nTo: me@example.com\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\n\r\nfirst\r\n.\r\n";
const TWO: &[u8] =
    b"From: bob@example.com\r\nTo: me@example.com\r\nSubject: lunch\r\nMessage-ID: <2@x>\r\n\r\nsecond\r\nline 2\r\n";

async fn imap(f: &FakeImap) -> mailo_imap::Client {
    let mut c = mailo_imap::Config::new(f.host(), f.port());
    c.security = mailo_imap::Security::None;
    c.allow_plaintext_auth = true;
    c.credentials = Some(mailo_imap::Credentials::Password { user: "me".into(), pass: "pa \"ss\\".into() });
    mailo_imap::Client::connect(&c).await.unwrap()
}

#[test]
fn imap_reads_searches_and_files() {
    kinetio::block_on(async {
        let f = FakeImap::start("me", "pa \"ss\\").unwrap();
        let day = 86_400;
        assert_eq!(f.deliver_at("INBOX", ONE, 1_706_745_600), 1); // 2024-02-01
        assert_eq!(f.deliver_at("INBOX", TWO, 1_706_745_600 + day), 2);
        f.create("Entwürfe & co");
        let mut c = imap(&f).await;

        let m = c.select("inbox").await.unwrap();
        assert_eq!((m.exists, m.uid_next, m.read_only), (2, 3, false));

        let found = async |c: &mut mailo_imap::Client, s: Search<'_>| {
            let mut out = Vec::new();
            c.search(&s, &mut out).await.unwrap();
            out
        };
        assert_eq!(found(&mut c, Search::default()).await, [1, 2]);
        assert_eq!(found(&mut c, Search { from: Some("ANN"), ..Search::default() }).await, [1]);
        assert_eq!(found(&mut c, Search { subject: Some("café"), ..Search::default() }).await, [1]);
        assert_eq!(found(&mut c, Search { message_id: Some("<2@x>"), ..Search::default() }).await, [2]);
        assert_eq!(found(&mut c, Search { since: Some(1_706_745_600 + day), ..Search::default() }).await, [2]);
        assert_eq!(found(&mut c, Search { before: Some(1_706_745_600 + day), ..Search::default() }).await, [1]);
        assert_eq!(found(&mut c, Search { uid_from: Some(2), unseen: true, ..Search::default() }).await, [2]);

        let mut got = Vec::new();
        let n = c
            .fetch(Set::Uids(&[1, 2]), Items::Full, |m| {
                got.push((m.uid, m.size, m.internal_date.unwrap().to_vec(), m.body.unwrap().to_vec()));
            })
            .await
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(got[0], (Some(1), Some(ONE.len() as u64), b"01-Feb-2024 00:00:00 +0000".to_vec(), ONE.to_vec()));
        assert_eq!(got[1].3, TWO);
        assert_eq!(f.flags("INBOX", 1).unwrap(), Vec::<String>::new(), "PEEK does not mark as read");
        c.fetch(Set::Seq(2, 2), Items::Header, |m| assert!(m.body.unwrap().ends_with(b"<2@x>\r\n\r\n"))).await.unwrap();

        c.store(&[1], FlagOp::Add, &["\\Seen", "todo"]).await.unwrap();
        c.store(&[1], FlagOp::Remove, &["TODO"]).await.unwrap();
        assert_eq!(f.flags("INBOX", 1).unwrap(), ["\\Seen"]);
        assert_eq!(found(&mut c, Search { unseen: true, ..Search::default() }).await, [2]);

        let mut names = Vec::new();
        c.list("*", |n, _, _| names.push(n.to_owned())).await.unwrap();
        assert_eq!(names, ["Entwürfe & co", "INBOX"]);

        c.copy(&[2], "Entwürfe & co").await.unwrap();
        assert_eq!(f.messages("Entwürfe & co"), [TWO]);
        c.copy(&[2], "nowhere").await.unwrap_err();
        c.move_to(&[1], "Entwürfe & co").await.unwrap();
        assert_eq!(f.messages("INBOX"), [TWO]);
        assert_eq!(f.flags("Entwürfe & co", 2).unwrap(), ["\\Seen"], "flags move along");

        assert_eq!(c.append("INBOX", &["\\Draft"], ONE).await.unwrap(), Some((1, 3)));
        c.store(&[2, 3], FlagOp::Add, &["\\Deleted"]).await.unwrap();
        c.expunge(Some(&[2])).await.unwrap();
        assert_eq!(f.messages("INBOX"), [ONE]);
        c.expunge(None).await.unwrap();
        assert!(f.messages("INBOX").is_empty());
        assert_eq!(c.mailbox().exists, 0);

        assert!(c.examine("INBOX").await.unwrap().read_only);
        f.deliver("INBOX", ONE);
        c.noop().await.unwrap();
        assert_eq!(c.mailbox().exists, 1);
        c.store(&[4], FlagOp::Add, &["\\Seen"]).await.unwrap_err();
        c.logout().await;
        assert_eq!(f.connections(), 1);
    });
}

#[test]
fn imap_idle_hears_of_new_mail() {
    kinetio::block_on(async {
        let f = Rc::new(FakeImap::start("me", "pa \"ss\\").unwrap());
        let mut c = imap(&f).await;
        c.select("INBOX").await.unwrap();
        let stop = CancellationToken::new();
        for n in 1..=3 {
            let g = Rc::clone(&f);
            let push = kinetio::spawn(async move {
                kinetio::time::sleep(Duration::from_millis(10)).await;
                g.deliver("INBOX", ONE);
            });
            let r = kinetio::time::timeout(Duration::from_secs(5), c.idle(&stop, Duration::from_secs(60))).await;
            assert_eq!(r.unwrap().unwrap(), IdleEvent::Changed);
            assert_eq!(c.mailbox().exists, n);
            push.await.unwrap();
        }
        stop.cancel();
        assert_eq!(c.idle(&stop, Duration::from_secs(60)).await.unwrap(), IdleEvent::Cancelled);
        c.noop().await.unwrap();
    });
}

fn pop_config(f: &FakePop3, pass: &str) -> mailo_pop3::Config {
    let login = mailo_pop3::Credentials::Password { user: "me".into(), pass: pass.into() };
    let mut c = mailo_pop3::Config::new(f.host(), f.port(), login);
    c.security = mailo_pop3::Security::None;
    c.allow_plaintext_auth = true;
    c
}

#[test]
fn pop3_reads_and_deletes_at_quit() {
    kinetio::block_on(async {
        let f = FakePop3::start("me", "pw").unwrap();
        f.deliver(ONE);
        f.deliver(TWO);
        f.deliver("Subject: three\r\n\r\n");
        assert!(mailo_pop3::Client::connect(&pop_config(&f, "no")).await.is_err());

        let mut c = mailo_pop3::Client::connect(&pop_config(&f, "pw")).await.unwrap();
        let total = (ONE.len() + TWO.len() + 18) as u64;
        assert_eq!(c.stat().await.unwrap(), (3, total));
        let mut ids = Vec::new();
        c.uidl(|n, id| ids.push((n, id.to_owned()))).await.unwrap();
        assert_eq!(ids[1], (2, "fake-2".to_owned()));
        let mut sizes = Vec::new();
        c.list(|n, s| sizes.push((n, s))).await.unwrap();
        assert_eq!(sizes[0], (1, ONE.len() as u64));

        let body = |m: mailo_pop3::Message<'_>| match m {
            mailo_pop3::Message::Body(b) => b.to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(c.retr(1, body).await.unwrap(), ONE, "a line with only a dot survives");
        assert!(c.top(2, 1, body).await.unwrap().ends_with(b"\r\n\r\nsecond\r\n"));

        c.dele(1).await.unwrap();
        assert!(matches!(c.retr(1, |m| matches!(m, mailo_pop3::Message::Refused(_))).await, Ok(true)));
        c.rset().await.unwrap();
        assert_eq!(c.dele_many(&[1, 3]).await.unwrap(), 2);
        assert_eq!(c.stat().await.unwrap().0, 1);
        assert_eq!(f.messages().len(), 3, "nothing is gone before QUIT");
        c.quit().await.unwrap();
        assert_eq!(f.messages(), [TWO]);

        let mut c = mailo_pop3::Client::connect(&pop_config(&f, "pw")).await.unwrap();
        c.dele(1).await.unwrap();
        drop(c);
        kinetio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(f.messages().len(), 1, "a lost connection deletes nothing");
        assert_eq!(f.connections(), 3);
    });
}
