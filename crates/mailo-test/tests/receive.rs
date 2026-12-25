//! The receivers, against the fake servers and against servers that
//! misbehave.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use kinetio::io::{BufStream, PollStream};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::sync::CancellationToken;
use kinetio::time::{sleep, timeout};
use mailo_receive::{
    AroundReceive, Batch, Call, Error, ImapReceiver, Pop3Receiver, Receiver, Search, Unread, imap, pop3,
};
use mailo_send::{OAuth, RetryConfig, Retryable, Token, TokenCache};
use mailo_test::*;

fn msg(n: u32) -> String {
    format!("From: Ann <ann@example.com>\r\nTo: me@example.com\r\nSubject: Message {n}\r\n\r\nBody {n}\r\n")
}

fn subjects(mail: &Batch) -> Vec<&str> {
    mail.iter().map(|m| m.content().map_or("-", |c| c.subject())).collect()
}

fn quick(max_retries: u32) -> RetryConfig {
    let ms = Duration::from_millis(5);
    RetryConfig { max_retries, initial_interval: ms, max_interval: ms, ..RetryConfig::default() }
}

fn imap_config(host: &str, port: u16) -> imap::Config {
    let mut c = imap::Config::new(host, port);
    c.security = imap::Security::None;
    c.allow_plaintext_auth = true;
    c.credentials = Some(imap::Credentials::Password { user: "me".into(), pass: "pw".into() });
    c.timeouts.command = Duration::from_millis(300);
    c.timeouts.connect = Duration::from_millis(300);
    c
}

fn reader(f: &FakeImap) -> ImapReceiver {
    ImapReceiver::new(imap_config(f.host(), f.port())).retry(quick(2))
}

#[test]
fn imap_reads_and_files() {
    kinetio::block_on(async {
        let f = FakeImap::start("me", "pw").unwrap();
        let mut r = reader(&f);
        let mut mail = Batch::new();
        r.receive(5, &mut mail).await.unwrap();
        assert!(mail.is_empty());
        assert!(matches!(r.receive(0, &mut mail).await, Err(Error::InvalidLimit)));

        for n in 1..=5 {
            f.deliver_at("INBOX", msg(n), i64::from(n) * 86_400);
        }
        r.receive(3, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 5", "Message 4", "Message 3"]);
        let m = &mail[0];
        assert_eq!((m.uid, m.arrived, m.is_seen()), (5, Some(5 * 86_400), false));
        assert_eq!((m.raw(), m.size), (msg(5).as_bytes(), msg(5).len() as u64));
        assert_eq!(m.identity().unwrap().to_string(), "INBOX/5");
        assert_eq!(f.flags("INBOX", 5).unwrap(), [""; 0], "reading marks nothing");

        r.mark_seen(mail.uids()).await.unwrap();
        r.flag([3], &["\\Flagged", "todo"]).await.unwrap();
        r.unflag([3], &["todo"]).await.unwrap();
        r.mark_unseen([4]).await.unwrap();
        r.search(&Search { unseen: true, ..Search::default() }, 2, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 4", "Message 2"]);
        r.search(&Search { subject: Some("message 3"), ..Search::default() }, 9, &mut mail).await.unwrap();
        assert!(mail[0].is_seen() && mail[0].has_flag("\\flagged") && !mail[0].has_flag("todo"));
        r.search(&Search { since: Some(2 * 86_400), before: Some(4 * 86_400), ..Search::default() }, 9, &mut mail)
            .await
            .unwrap();
        assert_eq!(subjects(&mail), ["Message 3", "Message 2"]);
        r.fetch([1, 4, 99], &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 4", "Message 1"]);

        f.create("Archive");
        r.move_to([1, 2], "Archive").await.unwrap();
        r.copy([3], "Archive").await.unwrap();
        r.delete([3]).await.unwrap();
        r.mark_deleted([4]).await.unwrap();
        assert_eq!((f.messages("Archive").len(), f.messages("INBOX").len()), (3, 2));
        assert_eq!(f.flags("INBOX", 4).unwrap(), ["\\Deleted"]);
        assert_eq!(r.mailboxes().await.unwrap(), ["Archive", "INBOX"]);
        for bad in [vec![], vec![0], vec![4, 0]] {
            assert!(matches!(r.delete(bad).await, Err(Error::InvalidUids)));
        }
        r.ping().await.unwrap();
        assert_eq!(f.connections(), 1, "one connection for everything");
        r.close().await;
        r.ping().await.unwrap();
        assert_eq!(f.connections(), 2);

        let mut a = reader(&f).mailbox("Archive");
        a.receive(1, &mut mail).await.unwrap();
        assert_eq!(mail[0].mailbox.as_deref(), Some("Archive"));
        let mut a = reader(&f).mailbox("Nope");
        assert!(!a.receive(1, &mut mail).await.unwrap_err().is_retryable());
    });
}

#[test]
fn imap_limits_are_reported_not_hidden() {
    kinetio::block_on(async {
        let f = FakeImap::start("me", "pw").unwrap();
        f.deliver("INBOX", msg(1));
        f.deliver("INBOX", "no header here");
        f.deliver("INBOX", format!("{}{}", msg(3), "x".repeat(20_000)));
        f.deliver("INBOX", msg(4));
        let mut cfg = imap_config(f.host(), f.port());
        cfg.max_response = 64 * 1024 + 10_000;
        let mut r = ImapReceiver::new(cfg).max_batch(msg(1).len() + 30);
        let mut mail = Batch::new();
        r.receive(9, &mut mail).await.unwrap();
        let got: Vec<_> = mail.iter().map(|m| m.content().err()).collect();
        assert!(matches!(got[..], [None, Some(Unread::TooLarge), Some(Unread::Malformed(_)), Some(Unread::NoRoom)]));
        assert_eq!(mail[2].raw(), b"no header here");
        assert_eq!(mail[1].identity().unwrap().source(), "uid");
        r.fetch([1], &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 1"]);
    });
}

#[test]
fn imap_waits_for_mail() {
    kinetio::block_on(async {
        let f = Rc::new(FakeImap::start("me", "pw").unwrap());
        let mut r = reader(&f);
        let stop = CancellationToken::new();
        let mut mail = Batch::new();
        for n in 1..=102 {
            f.deliver("INBOX", msg(n));
        }
        r.mark_seen([1]).await.unwrap();
        r.idle(&stop, &mut mail).await.unwrap();
        assert_eq!((mail.len(), subjects(&mail)[0], subjects(&mail)[99]), (100, "Message 2", "Message 101"));
        r.idle(&stop, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 102"], "the rest, and nothing twice");

        for n in 103..=106 {
            let g = Rc::clone(&f);
            let push = kinetio::spawn(async move {
                sleep(Duration::from_millis(20)).await;
                g.deliver("INBOX", msg(n));
            });
            // Other calls in between do not disturb it.
            r.receive(1, &mut mail).await.unwrap();
            let t = Instant::now();
            r.idle(&stop, &mut mail).await.unwrap();
            assert_eq!(subjects(&mail), [format!("Message {n}")]);
            assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
            push.await.unwrap();
        }
        let s = stop.clone();
        let cancel = kinetio::spawn(async move {
            sleep(Duration::from_millis(20)).await;
            s.cancel();
        });
        r.idle(&stop, &mut mail).await.unwrap();
        assert!(mail.is_empty());
        cancel.await.unwrap();
        assert_eq!(f.connections(), 1);
        r.ping().await.unwrap();
        assert_eq!(f.connections(), 1, "cancelling leaves the connection in order");
    });
}

/// A server that answers each line with what `f` returns for the
/// connection's number (from 1) and the line. `None` hangs up; an empty
/// answer keeps silent. `{n}` literals from the client are not understood.
struct Script {
    port: u16,
    log: Rc<RefCell<Vec<String>>>,
    connections: Rc<Cell<usize>>,
    _task: kinetio::JoinHandle<()>,
}

fn script(greeting: &'static str, f: impl Fn(usize, &str) -> Option<String> + 'static) -> Script {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let (log, connections) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(0)));
    let (lines, n) = (Rc::clone(&log), Rc::clone(&connections));
    let f = Rc::new(f);
    let task = kinetio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            n.set(n.get() + 1);
            let (id, f, lines) = (n.get(), Rc::clone(&f), Rc::clone(&lines));
            kinetio::spawn(async move {
                let mut s: BufStream<PollStream<TcpStream>> = BufStream::new(PollStream::new(s));
                s.write_all(greeting.as_bytes()).await.ok()?;
                s.flush().await.ok()?;
                loop {
                    let mut line = Vec::new();
                    if s.read_line(&mut line, 1 << 20).await.ok()? == 0 {
                        return None;
                    }
                    let line = String::from_utf8(line).unwrap();
                    lines.borrow_mut().push(line.trim_end().to_owned());
                    let reply = f(id, line.trim_end())?;
                    s.write_all(reply.as_bytes()).await.ok()?;
                    s.flush().await.ok()?;
                }
                #[allow(unreachable_code)]
                Some(())
            });
        }
    });
    Script { port, log, connections, _task: task }
}

/// Answer an IMAP command with `lines` and OK.
fn ok(line: &str, lines: &str) -> Option<String> {
    let tag = line.split(' ').next().unwrap_or_default();
    Some(format!("{lines}{tag} OK done\r\n"))
}

const IMAP: &str = "* OK [CAPABILITY IMAP4rev1 IDLE] hi\r\n";

/// The usual answers of a mailbox with `exists` messages.
fn usual(line: &str, exists: u32, validity: u32) -> Option<String> {
    match line.split(' ').nth(1).unwrap_or_default() {
        "EXAMINE" | "SELECT" => ok(line, &format!("* {exists} EXISTS\r\n* OK [UIDVALIDITY {validity}] x\r\n")),
        "CAPABILITY" => ok(line, "* CAPABILITY IMAP4rev1 IDLE\r\n"),
        _ => ok(line, ""),
    }
}

fn body(uid: u32, raw: &str) -> String {
    format!("* {uid} FETCH (UID {uid} FLAGS () RFC822.SIZE {} BODY[] {{{}}}\r\n{raw})\r\n", raw.len(), raw.len())
}

fn sizes(uids: std::ops::RangeInclusive<u32>, size: usize) -> String {
    uids.map(|u| format!("* {u} FETCH (UID {u} FLAGS () RFC822.SIZE {size})\r\n")).collect()
}

fn scripted(s: &Script) -> ImapReceiver {
    let mut cfg = imap_config("127.0.0.1", s.port);
    cfg.max_response = 64 * 1024 + 1000;
    ImapReceiver::new(cfg).retry(quick(2))
}

#[test]
fn one_bad_message_does_not_block_the_mailbox() {
    kinetio::block_on(async {
        // 2 is far larger than the server said, 3 it cannot read at all, 4
        // has no body, and 5 is gone.
        let s = script(IMAP, |_, line| {
            if !line.contains("FETCH") {
                return usual(line, 6, 1);
            }
            if !line.contains("BODY") {
                return ok(line, &sizes(1..=6, 100));
            }
            let set = line.split(' ').nth(3).unwrap();
            let has = |n: u32| match set.split_once(':') {
                Some((a, b)) => (a.parse().unwrap()..=b.parse::<u32>().unwrap()).contains(&n),
                None => set.split(',').any(|x| x == n.to_string()),
            };
            let mut out = String::new();
            for n in (1..=6).filter(|&n| has(n)) {
                match n {
                    2 => out.push_str(&body(2, &"x".repeat(100_000))),
                    3 => return Some(format!("{out}{} NO cannot read\r\n", line.split(' ').next().unwrap())),
                    4 => out.push_str("* 4 FETCH (UID 4 RFC822.SIZE 100 BODY[] NIL)\r\n"),
                    5 => {}
                    n => out.push_str(&body(n, &msg(n))),
                }
            }
            ok(line, &out)
        });
        let mut mail = Batch::new();
        scripted(&s).receive(10, &mut mail).await.unwrap();
        let got: Vec<_> = mail.iter().map(|m| (m.uid, m.content().err())).collect();
        let want =
            [(6, None), (4, Some(Unread::Refused)), (3, Some(Unread::Refused)), (2, Some(Unread::TooLarge)), (1, None)];
        assert_eq!(got, want, "{:#?}", s.log.borrow());
    });
}

#[test]
fn a_server_cannot_fill_memory_or_add_messages() {
    kinetio::block_on(async {
        let s = script(IMAP, |_, line| match line {
            l if l.contains("BODY") => {
                // Understated sizes, a message twice, one nobody asked for.
                let big = format!("{}{}", msg(1), "x".repeat(900));
                ok(l, &(body(1, &big) + &body(1, "Subject: again\r\n\r\n") + &body(77, &msg(77)) + &body(2, &big)))
            }
            l if l.contains("FETCH") => ok(l, &(sizes(1..=50, 10) + &sizes(1..=2, 10))),
            l if l.contains("SEARCH") => ok(l, "* SEARCH 0 2 1 1 2\r\n"),
            l => usual(l, 2, 1),
        });
        let mut mail = Batch::new();
        let mut r = scripted(&s).max_batch(1500);
        for _ in 0..2 {
            r.receive(10, &mut mail).await.unwrap();
            assert_eq!(mail.uids().collect::<Vec<_>>(), [2, 1]);
            assert_eq!(subjects(&mail), ["-", "Message 1"]);
            assert_eq!(mail[0].content().err(), Some(Unread::NoRoom));
            r.search(&Search::default(), 10, &mut mail).await.unwrap();
            assert_eq!(mail.len(), 2);
        }
    });
}

#[test]
fn lost_connections_are_replaced() {
    kinetio::block_on(async {
        // Each connection answers four commands (login, capability, examine
        // and one more), then hangs up.
        let n = Rc::new(Cell::new(0));
        let left = Rc::clone(&n);
        let s = script(IMAP, move |id, line| {
            if left.get() / 100 != id {
                left.set(id * 100);
            }
            left.set(left.get() + 1);
            if id < 3 && left.get() % 100 > 5 {
                return None;
            }
            match line {
                l if l.contains("BODY") => ok(l, &body(1, &msg(1))),
                l if l.contains("FETCH") => ok(l, &sizes(1..=1, 60)),
                l => usual(l, 1, 1),
            }
        });
        let mut mail = Batch::new();
        let mut r = scripted(&s);
        r.receive(1, &mut mail).await.unwrap();
        for _ in 0..5 {
            r.receive(1, &mut mail).await.unwrap();
            assert_eq!(subjects(&mail), ["Message 1"]);
        }
        assert_eq!(s.connections.get(), 3);
    });
}

#[test]
fn a_silent_server_is_given_up() {
    kinetio::block_on(async {
        for silent in ["LOGIN", "EXAMINE", "FETCH", "NOTHING"] {
            let s = script(if silent == "NOTHING" { "" } else { IMAP }, move |_, line| match line {
                l if l.contains(silent) => Some(String::new()),
                l => usual(l, 1, 1),
            });
            let mut r = scripted(&s).retry(quick(1));
            let e = timeout(Duration::from_secs(3), r.receive(1, &mut Batch::new())).await.expect(silent).unwrap_err();
            assert!(e.is_retryable(), "{silent}: {e}");
            assert_eq!(s.connections.get(), 2, "{silent}");
        }
    });
}

#[test]
fn renumbered_mailboxes_are_not_touched() {
    kinetio::block_on(async {
        let validity = Rc::new(Cell::new(1));
        let v = Rc::clone(&validity);
        let s = script(IMAP, move |_, line| match line {
            l if l.contains("BODY") => ok(l, &body(1, &msg(v.get()))),
            l if l.contains("FETCH") => ok(l, &sizes(1..=1, 60)),
            l if l.contains("SEARCH") => ok(l, "* SEARCH 1\r\n"),
            l => usual(l, 1, v.get()),
        });
        let mut r = scripted(&s);
        let mut mail = Batch::new();
        // UIDs from elsewhere are taken on trust.
        r.mark_seen([1]).await.unwrap();
        let stop = CancellationToken::new();
        r.idle(&stop, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 1"]);
        validity.set(2);
        s.log.borrow_mut().clear();
        assert!(matches!(r.delete(mail.uids()).await, Err(Error::UidsChanged)));
        assert!(!s.log.borrow().iter().any(|l| l.contains("STORE") || l.contains("EXPUNGE")));
        r.idle(&stop, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 2"], "new numbers, so new messages");
        r.mark_seen(mail.uids()).await.unwrap();
    });
}

#[test]
fn a_copy_is_not_made_twice() {
    kinetio::block_on(async {
        // Copies, then dies before it can delete.
        let s = script(IMAP, |_, line| match line {
            l if l.contains("STORE") => None,
            l => usual(l, 1, 1),
        });
        let mut r = scripted(&s);
        r.move_to([1], "Archive").await.unwrap_err();
        assert_eq!(s.log.borrow().iter().filter(|l| l.contains("COPY")).count(), 1);
        r.mark_seen([1]).await.unwrap_err();
        assert_eq!(s.log.borrow().iter().filter(|l| l.contains("STORE")).count(), 4, "flags are safe to repeat");
        // Long lists go out in lines a server accepts.
        r.copy((1..=1200).map(|n| n * 3), "Archive").await.unwrap();
        let log = s.log.borrow();
        let copies: Vec<_> = log.iter().filter(|l| l.contains("COPY")).skip(1).collect();
        assert_eq!(copies.len(), 3);
        assert!(copies.iter().all(|l| l.len() < 8000));
    });
}

#[test]
fn a_restless_server_does_not_keep_us_busy() {
    kinetio::block_on(async {
        for ends in ["", "* 1 EXISTS\r\n* 2 EXISTS\r\n"] {
            let s = script(IMAP, move |_, line| match line {
                l if l.ends_with("IDLE") => Some(format!("+ go\r\n{ends}{} OK over\r\n", l.split(' ').next().unwrap())),
                "DONE" => Some(String::new()),
                l if l.contains("SEARCH") => ok(l, "* SEARCH\r\n"),
                l => usual(l, 1, 1),
            });
            let stop = CancellationToken::new();
            let mut r = scripted(&s);
            let mut mail = Batch::new();
            let _ = timeout(Duration::from_millis(600), r.idle(&stop, &mut mail)).await;
            let n = s.log.borrow().iter().filter(|l| l.contains("IDLE")).count();
            assert!((1..=5).contains(&n), "{n} rounds");
        }
        // One that hangs up every time is given up in the end.
        let s = script(IMAP, |_, line| if line.contains("IDLE") { None } else { usual(line, 0, 1) });
        let e = scripted(&s).idle(&CancellationToken::new(), &mut Batch::new()).await.unwrap_err();
        assert!(e.is_retryable());
        assert_eq!(s.connections.get(), 3);
    });
}

#[test]
fn oauth_tokens_are_renewed_when_refused() {
    kinetio::block_on(async {
        const CAPS: &str = "* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=XOAUTH2 AUTH=OAUTHBEARER] hi\r\n";
        let tokens = |good: u32| {
            let n = Rc::new(Cell::new(0));
            let calls = Rc::clone(&n);
            let cache = TokenCache::new(async move || {
                calls.set(calls.get() + 1);
                let t = if calls.get() >= good { "good" } else { "stale" };
                Ok(Token::new(t, Duration::from_secs(3600)))
            });
            (OAuth::new("me@example.com", cache), n)
        };
        let good = "auth=Bearer good";
        let accept = move |line: &str| {
            let sent = line.rsplit(' ').next().unwrap_or_default();
            let mut raw = Vec::new();
            let _ = mailo_codec::base64_decode(sent.as_bytes(), &mut raw);
            String::from_utf8_lossy(&raw).contains(good)
        };
        for bearer in [false, true] {
            let s = script(CAPS, move |_, line| match line {
                l if l.contains("AUTHENTICATE") && !accept(l) => {
                    Some(format!("{} NO [AUTHENTICATIONFAILED] expired\r\n", l.split(' ').next().unwrap()))
                }
                l => usual(l, 0, 1),
            });
            let (o, calls) = tokens(2);
            let o = if bearer { o.bearer() } else { o };
            let mut r = scripted(&s).oauth(o);
            r.ping().await.unwrap();
            r.close().await;
            r.ping().await.unwrap();
            assert_eq!((calls.get(), s.connections.get()), (2, 3));
            let (o, calls) = tokens(99);
            assert!(!scripted(&s).oauth(o).ping().await.unwrap_err().is_retryable());
            assert_eq!(calls.get(), 2, "one new token, not more");
        }

        // A user name cannot smuggle in another field.
        let s = script(CAPS, |_, line| usual(line, 0, 1));
        let o = OAuth::new("me\u{1}auth=Bearer x", TokenCache::new(async || Ok(Token::new("t", Duration::MAX))));
        scripted(&s).oauth(o).ping().await.unwrap_err();
        assert!(!s.log.borrow().iter().any(|l| l.contains("AUTHENTICATE")));

        let s = script("+OK hi\r\n", move |_, line| match line {
            "CAPA" => Some("+OK\r\nSASL XOAUTH2\r\n.\r\n".into()),
            l if l.starts_with("AUTH") && !accept(l) => Some("-ERR [AUTH] expired\r\n".into()),
            _ => Some("+OK\r\n".into()),
        });
        let (o, calls) = tokens(2);
        Pop3Receiver::new(pop_config("127.0.0.1", s.port)).oauth(o).ping().await.unwrap();
        assert_eq!(calls.get(), 2);
    });
}

fn pop_config(host: &str, port: u16) -> pop3::Config {
    let mut c = pop3::Config::new(host, port, pop3::Credentials::Password { user: "me".into(), pass: "pw".into() });
    c.security = pop3::Security::None;
    c.allow_plaintext_auth = true;
    c.timeouts.command = Duration::from_millis(300);
    c.timeouts.connect = Duration::from_millis(300);
    c
}

#[test]
fn pop3_reads_and_deletes() {
    kinetio::block_on(async {
        let f = FakePop3::start("me", "pw").unwrap();
        let mut r = Pop3Receiver::new(pop_config(f.host(), f.port())).retry(quick(1));
        let mut mail = Batch::new();
        r.receive(5, &mut mail).await.unwrap();
        assert!(mail.is_empty());
        for n in 1..=3 {
            f.deliver(msg(n));
        }
        f.deliver("no header here");
        assert!(matches!(r.receive(0, &mut mail).await, Err(Error::InvalidLimit)));
        for _ in 0..2 {
            r.receive(3, &mut mail).await.unwrap();
            assert_eq!(subjects(&mail), ["-", "Message 3", "Message 2"]);
        }
        assert!(matches!(mail[0].content(), Err(Unread::Malformed(_))));
        assert_eq!(mail[1].identity().unwrap().source(), "content");
        assert!(matches!(r.search(&Search::default(), 1, &mut mail).await, Err(Error::Unsupported(_))));
        assert!(matches!(r.idle(&CancellationToken::new(), &mut mail).await, Err(Error::Unsupported(_))));
        r.ping().await.unwrap();

        let mut r = r.delete_after_retrieve(true);
        r.receive(3, &mut mail).await.unwrap();
        assert_eq!(f.messages().len(), 2, "the one nobody could read stays");
        let mut r = r.max_batch(20);
        r.receive(9, &mut mail).await.unwrap();
        assert_eq!(mail[1].content().err(), Some(Unread::NoRoom));
        assert_eq!(f.messages().len(), 2);
    });
}

#[test]
fn pop3_keeps_the_messages_when_deleting_fails() {
    kinetio::block_on(async {
        for fails in ["DELE", "QUIT"] {
            let s = script("+OK hi\r\n", move |_, line| match line.split(' ').next().unwrap() {
                v if v == fails => None,
                "CAPA" => Some("-ERR what\r\n".into()),
                "STAT" => Some("+OK 1 60\r\n".into()),
                "RETR" => Some(format!("+OK\r\n{}.\r\n", msg(1))),
                _ => Some("+OK\r\n".into()),
            });
            let mut mail = Batch::new();
            let mut r = Pop3Receiver::new(pop_config("127.0.0.1", s.port)).delete_after_retrieve(true).retry(quick(3));
            let e = r.receive(5, &mut mail).await.unwrap_err();
            assert!(matches!(e, Error::NotDeleted(_)) && !e.is_retryable());
            assert_eq!(subjects(&mail), ["Message 1"]);
            assert_eq!(s.connections.get(), 1);
        }
    });
}

#[test]
fn an_inbox_in_memory() {
    kinetio::block_on(async {
        let inbox = Inbox::new();
        let mut r = inbox.clone();
        let mut mail = Batch::new();
        assert!(matches!(r.receive(0, &mut mail).await, Err(Error::InvalidLimit)));
        for n in 1..=3 {
            inbox.deliver_at(msg(n), i64::from(n) * 86_400 + 500);
        }
        inbox.mark_seen(1);
        r.receive(2, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 3", "Message 2"]);
        let all = Search {
            from: Some("ANN"),
            to: Some("me@"),
            since: Some(86_400),
            before: Some(3 * 86_400),
            ..Search::default()
        };
        r.search(&all, 9, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 2", "Message 1"]);
        r.search(&Search { unseen: true, ..all }, 9, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 2"]);

        let stop = CancellationToken::new();
        r.idle(&stop, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 2", "Message 3"]);
        let i = inbox.clone();
        let later = kinetio::spawn(async move {
            i.deliver(msg(4));
        });
        r.idle(&stop, &mut mail).await.unwrap();
        assert_eq!(subjects(&mail), ["Message 4"]);
        later.await.unwrap();

        let calls = Rc::new(RefCell::new(String::new()));
        let log = Rc::clone(&calls);
        let mut hooked =
            AroundReceive::new(inbox.clone(), async move |next: &mut Inbox, call: Call<'_>, mail: &mut Batch| {
                log.borrow_mut().push(match call {
                    Call::Receive(_) => 'r',
                    Call::Search(..) => 's',
                    Call::Idle(_) => 'i',
                });
                call.run(next, mail).await?;
                mail.retain(|m| m.uid != 4);
                Ok(())
            });
        hooked.receive(1, &mut mail).await.unwrap();
        assert!(mail.is_empty());
        hooked.search(&Search::default(), 1, &mut mail).await.unwrap();
        stop.cancel();
        hooked.idle(&stop, &mut mail).await.unwrap();
        assert_eq!(*calls.borrow(), "rsi");

        inbox.fail_with(|| Error::transient("down"));
        assert!(hooked.receive(1, &mut mail).await.unwrap_err().is_retryable());
        r.ping().await.unwrap_err();
        inbox.recover();
        r.ping().await.unwrap();
    });
}

#[test]
fn nonsense_from_the_server_does_no_harm() {
    // Good answers with bytes changed, dropped and repeated.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let mut garble = move |s: String| {
        let mut b = s.into_bytes();
        for _ in 0..below(4) {
            if b.is_empty() {
                break;
            }
            let (i, n) = (below(b.len()), below(12));
            let end = (i + n).min(b.len());
            match below(4) {
                0 => b[i] = b" *()[]{}\\\"09AZ\r\n~"[below(18)],
                1 => drop(b.drain(i..end)),
                2 => b.extend_from_within(i..end),
                _ => b.truncate(i),
            }
        }
        String::from_utf8(b).ok()
    };
    kinetio::block_on(async move {
        let rounds: usize = std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000) / 100;
        let garble = Rc::new(RefCell::new(move |s: Option<String>| s.and_then(&mut garble)));
        let g = Rc::clone(&garble);
        let i = script(IMAP, move |_, line| {
            let r = match line {
                l if l.contains("BODY") => ok(l, &(body(1, &msg(1)) + &body(2, &msg(2)))),
                l if l.contains("FETCH") => ok(l, &sizes(1..=2, 100)),
                l if l.contains("SEARCH") => ok(l, "* SEARCH 1 2\r\n"),
                l if l.contains("LIST") => ok(l, "* LIST (\\Noselect) \"/\" \"A&AOk-\"\r\n"),
                l => usual(l, 2, 1),
            };
            g.borrow_mut()(r)
        });
        let p = script("+OK hi\r\n", move |_, line| {
            let r = match line.split(' ').next().unwrap_or_default() {
                "STAT" => "+OK 2 200\r\n".to_owned(),
                "LIST" => "+OK\r\n1 100\r\n2 100\r\n.\r\n".to_owned(),
                "UIDL" => "+OK\r\n1 a\r\n2 b\r\n.\r\n".to_owned(),
                "RETR" => format!("+OK\r\n{}.\r\n", msg(1)),
                "CAPA" => "+OK\r\nUSER\r\nUIDL\r\nPIPELINING\r\n.\r\n".to_owned(),
                _ => "+OK\r\n".to_owned(),
            };
            garble.borrow_mut()(Some(r))
        });
        let mut mail = Batch::new();
        for _ in 0..rounds {
            let mut cfg = imap_config("127.0.0.1", i.port);
            cfg.timeouts.command = Duration::from_millis(5);
            let mut r = ImapReceiver::new(cfg).retry(quick(0));
            let login = pop3::Credentials::Password { user: "me".into(), pass: "pw".into() };
            let mut cfg = pop3::Config::new("127.0.0.1", p.port, login);
            cfg.security = pop3::Security::None;
            cfg.allow_plaintext_auth = true;
            cfg.timeouts.command = Duration::from_millis(5);
            let mut q = Pop3Receiver::new(cfg).retry(quick(0));
            let work = async {
                let _ = r.receive(5, &mut mail).await;
                assert!(mail.len() <= 5);
                let _ = r.search(&Search::default(), 1, &mut mail).await;
                assert!(mail.len() <= 1);
                let _ = r.mark_seen([1]).await;
                let _ = r.mailboxes().await;
                let _ = q.receive(5, &mut mail).await;
                assert!(mail.len() <= 5);
            };
            timeout(Duration::from_secs(5), work).await.expect("the receiver hangs");
        }
    });
}
