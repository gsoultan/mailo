//! Reading a mailbox over IMAP.

use std::cmp::Reverse;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio::future::{Either, select};
use kinetio::sync::CancellationToken;
use kinetio::time::sleep;
use mailo_imap::client::{Client, Config, Credentials, Error as ImapError, FlagOp, IdleEvent, Items, Mailbox, Set};
use mailo_imap::proto::Fetch;
use mailo_send::{OAuth, RetryConfig, Retryable, retry};

use crate::{Batch, Error, Receiver, Search, Unread};

/// Messages named in one command. A UID takes at most 11 bytes, so the line
/// stays under the 8000 bytes every server accepts.
const PER_COMMAND: usize = 500;
/// Messages [`Receiver::idle`] returns at a time.
const IDLE_BATCH: usize = 100;
/// Room in a response for what is not the message itself.
const RESPONSE_EXTRA: usize = 64 * 1024;
/// A connection unused for longer is likely to have been cut by a router.
const MAX_UNUSED: Duration = Duration::from_secs(4 * 60);
/// The wait after looking at the mailbox for nothing this many times in a
/// row, each time within a second.
const PAUSE: Duration = Duration::from_secs(1);
const QUICK_ROUNDS: u8 = 3;

/// Where [`Receiver::idle`] has got to.
#[derive(Debug, Clone, Copy)]
struct Position {
    validity: u32,
    /// Everything below this UID was returned.
    next: u32,
}

/// Reads one mailbox over IMAP.
///
/// The connection opens when first needed and is kept for the next call; a
/// lost one is replaced without the caller noticing. One receiver does one
/// thing at a time, so to wait for mail and mark messages at the same time,
/// use two.
///
/// UIDs name messages for as long as the server does not renumber the
/// mailbox. If it does so between a call that returned messages and one
/// that changes them, the change fails with [`Error::UidsChanged`] rather
/// than hit the wrong message.
pub struct ImapReceiver {
    cfg: Config,
    oauth: Option<OAuth>,
    mailbox: Arc<str>,
    retry: RetryConfig,
    max_batch: usize,
    poll: Duration,
    client: Option<Client>,
    used: Instant,
    /// UIDVALIDITY when messages were last returned.
    validity: Option<u32>,
    position: Option<Position>,
    uids: Vec<u32>,
    want: Vec<u32>,
}

impl fmt::Debug for ImapReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapReceiver")
            .field("host", &self.cfg.host)
            .field("mailbox", &self.mailbox)
            .field("connected", &self.client.is_some())
            .finish_non_exhaustive()
    }
}

impl ImapReceiver {
    /// Read `INBOX` on the server `cfg` names. The largest message accepted
    /// is a little under [`Config::max_response`].
    pub fn new(cfg: Config) -> ImapReceiver {
        ImapReceiver {
            cfg,
            oauth: None,
            mailbox: Arc::from("INBOX"),
            retry: RetryConfig::default(),
            max_batch: 256 * 1024 * 1024,
            poll: Duration::from_secs(60),
            client: None,
            used: Instant::now(),
            validity: None,
            position: None,
            uids: Vec::new(),
            want: Vec::new(),
        }
    }

    /// Read another mailbox.
    #[must_use]
    pub fn mailbox(mut self, name: &str) -> Self {
        self.mailbox = Arc::from(name);
        self
    }

    /// Log in with OAuth instead of [`Config::credentials`].
    #[must_use]
    pub fn oauth(mut self, oauth: OAuth) -> Self {
        self.oauth = Some(oauth);
        self
    }

    /// When to try again after a failure that may pass.
    #[must_use]
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.retry = retry;
        self
    }

    /// The most bytes of messages in one batch (default 256 MiB). Messages
    /// beyond it are returned as [`Unread::NoRoom`]; those after them in
    /// line may still fit.
    #[must_use]
    pub fn max_batch(mut self, bytes: usize) -> Self {
        self.max_batch = bytes;
        self
    }

    /// How often [`Receiver::idle`] looks for mail on a server without IDLE
    /// (default one minute).
    #[must_use]
    pub fn poll(mut self, every: Duration) -> Self {
        self.poll = every.max(PAUSE);
        self
    }

    /// Get these messages, newest first. Those that no longer exist are
    /// left out.
    pub async fn fetch(&mut self, uids: impl IntoIterator<Item = u32>, mail: &mut Batch) -> Result<(), Error> {
        let uids = self.take_uids(uids)?;
        let cfg = self.retry;
        let r = retry(&cfg, async || {
            self.open_same(false).await?;
            self.load(Wanted::Uids(&uids), mail).await
        })
        .await;
        self.uids = uids;
        r
    }

    /// Mark messages as read.
    pub async fn mark_seen(&mut self, uids: impl IntoIterator<Item = u32>) -> Result<(), Error> {
        self.store(uids, FlagOp::Add, &["\\Seen"]).await
    }

    /// Mark messages as not read.
    pub async fn mark_unseen(&mut self, uids: impl IntoIterator<Item = u32>) -> Result<(), Error> {
        self.store(uids, FlagOp::Remove, &["\\Seen"]).await
    }

    /// Set flags: `\Flagged`, `\Answered`, or keywords the server allows.
    pub async fn flag(&mut self, uids: impl IntoIterator<Item = u32>, flags: &[&str]) -> Result<(), Error> {
        self.store(uids, FlagOp::Add, flags).await
    }

    /// Clear flags.
    pub async fn unflag(&mut self, uids: impl IntoIterator<Item = u32>, flags: &[&str]) -> Result<(), Error> {
        self.store(uids, FlagOp::Remove, flags).await
    }

    /// Mark messages for deletion. They stay until someone expunges the
    /// mailbox; [`delete`](Self::delete) does both.
    pub async fn mark_deleted(&mut self, uids: impl IntoIterator<Item = u32>) -> Result<(), Error> {
        self.store(uids, FlagOp::Add, &["\\Deleted"]).await
    }

    /// Delete messages for good. On a server without UIDPLUS this also
    /// removes every other message marked for deletion.
    pub async fn delete(&mut self, uids: impl IntoIterator<Item = u32>) -> Result<(), Error> {
        self.change(uids, true, async |c, uids| {
            c.store(uids, FlagOp::Add, &["\\Deleted"]).await?;
            c.expunge(Some(uids)).await
        })
        .await
    }

    /// Move messages to the mailbox `to`. A server without MOVE gets a copy
    /// and a delete, which is not repeated if it fails half way: the
    /// messages may then be in both places, but never in neither.
    pub async fn move_to(&mut self, uids: impl IntoIterator<Item = u32>, to: &str) -> Result<(), Error> {
        self.change(uids, false, async |c, uids| c.move_to(uids, to).await).await
    }

    /// Copy messages to the mailbox `to`. Not repeated if it fails half
    /// way.
    pub async fn copy(&mut self, uids: impl IntoIterator<Item = u32>, to: &str) -> Result<(), Error> {
        self.change(uids, false, async |c, uids| c.copy(uids, to).await).await
    }

    /// The names of all mailboxes.
    pub async fn mailboxes(&mut self) -> Result<Vec<String>, Error> {
        let cfg = self.retry;
        retry(&cfg, async || {
            self.open(false).await?;
            let mut names = Vec::new();
            self.client()?.list("*", |name, _, _| names.push(name.to_owned())).await?;
            Ok(names)
        })
        .await
    }

    /// Log out. The next call connects again.
    pub async fn close(&mut self) {
        if let Some(c) = self.client.take() {
            c.logout().await;
        }
    }

    async fn store(
        &mut self,
        uids: impl IntoIterator<Item = u32>,
        op: FlagOp,
        flags: &[&str],
    ) -> Result<(), Error> {
        self.change(uids, true, async |c, uids| c.store(uids, op, flags).await).await
    }

    /// Run `f` on `uids`, a command's worth at a time. `again` says whether
    /// it does no harm to repeat it.
    async fn change(
        &mut self,
        uids: impl IntoIterator<Item = u32>,
        again: bool,
        f: impl AsyncFn(&mut Client, &[u32]) -> Result<(), ImapError>,
    ) -> Result<(), Error> {
        let uids = self.take_uids(uids)?;
        let cfg = self.retry;
        let mut done = 0;
        let r: Result<_, Error> = retry(&cfg, async || {
            while let Some(some) = uids.get(done..).filter(|u| !u.is_empty()) {
                let some = some.get(..PER_COMMAND).unwrap_or(some);
                self.open_same(true).await?;
                let r = f(self.client()?, some).await;
                if let (Err(e), false) = (&r, again) {
                    if e.is_retryable() {
                        return Ok(r);
                    }
                }
                r?;
                done += some.len();
            }
            Ok(Ok(()))
        })
        .await;
        self.uids = uids;
        Ok(r??)
    }

    /// `uids`, sorted, in the buffer kept for them. Put it back afterwards.
    fn take_uids(&mut self, uids: impl IntoIterator<Item = u32>) -> Result<Vec<u32>, Error> {
        let mut v = std::mem::take(&mut self.uids);
        v.clear();
        v.extend(uids);
        v.sort_unstable();
        v.dedup();
        match v.first() {
            None | Some(0) => {
                self.uids = v;
                Err(Error::InvalidUids)
            }
            Some(_) => Ok(v),
        }
    }

    fn client(&mut self) -> Result<&mut Client, Error> {
        self.client.as_mut().ok_or(Error::Imap(ImapError::Broken))
    }

    async fn connect(&mut self) -> Result<(), Error> {
        self.client = None;
        let mut refused = false;
        loop {
            let token = match &self.oauth {
                None => None,
                Some(o) => {
                    let token = o.token().await?;
                    let (user, t) = (o.user().to_owned(), token.to_string());
                    self.cfg.credentials = Some(match o.is_bearer() {
                        true => Credentials::OAuthBearer { user, token: t },
                        false => Credentials::XOAuth2 { user, token: t },
                    });
                    Some(token)
                }
            };
            match Client::connect(&self.cfg).await {
                Ok(c) => {
                    self.client = Some(c);
                    return Ok(());
                }
                Err(e) => {
                    let login = matches!(&e, ImapError::Rejected { step: "AUTHENTICATE", .. });
                    let renewed = |t| self.oauth.as_ref().is_some_and(|o| o.refused(t));
                    if refused || !login || !token.as_deref().is_some_and(renewed) {
                        return Err(e.into());
                    }
                    refused = true;
                }
            }
        }
    }

    /// Open the mailbox, over the connection there is if it still works.
    /// Reading opens it read-only, which leaves `\Recent` alone and works
    /// on shared mailboxes.
    async fn open(&mut self, write: bool) -> Result<Mailbox, Error> {
        let mut kept = self.client.as_ref().is_some_and(|c| !c.is_broken()) && self.used.elapsed() < MAX_UNUSED;
        loop {
            if !kept {
                self.connect().await?;
            }
            let name = Arc::clone(&self.mailbox);
            let c = self.client()?;
            let r = if write { c.select(&name).await } else { c.examine(&name).await };
            match r {
                Ok(m) => {
                    self.used = Instant::now();
                    return Ok(m);
                }
                Err(e) if kept && e.is_transient() => kept = false,
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// [`open`](Self::open), for UIDs from an earlier call.
    async fn open_same(&mut self, write: bool) -> Result<Mailbox, Error> {
        let m = self.open(write).await?;
        match self.validity {
            Some(v) if v != m.uid_validity => Err(Error::UidsChanged),
            _ => Ok(m),
        }
    }

    /// [`open`](Self::open) to look for messages.
    async fn open_new(&mut self) -> Result<Mailbox, Error> {
        let m = self.open(false).await?;
        self.validity = Some(m.uid_validity);
        Ok(m)
    }

    /// Fill `mail` with `wanted`, newest first. The mailbox is open.
    async fn load(&mut self, wanted: Wanted<'_>, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        // Sizes first, so that nothing over a limit is transferred.
        let mailbox = Arc::clone(&self.mailbox);
        let c = self.client()?;
        match wanted {
            Wanted::Newest { exists, limit } => {
                let limit = u32::try_from(limit).unwrap_or(u32::MAX).min(exists);
                let first = exists - limit + 1;
                let set = Set::Seq(first, exists);
                c.fetch(set, Items::Flags, |f| {
                    if (first..=exists).contains(&f.seq) && mail.len() < limit as usize {
                        note(mail, &mailbox, f);
                    }
                })
                .await?;
            }
            Wanted::Uids(uids) => {
                for some in uids.chunks(PER_COMMAND) {
                    c.fetch(Set::Uids(some), Items::Flags, |f| {
                        if f.uid.is_some_and(|u| some.binary_search(&u).is_ok()) && mail.len() < uids.len() {
                            note(mail, &mailbox, f);
                        }
                    })
                    .await?;
                }
            }
        }
        mail.mail().sort_unstable_by_key(|m| Reverse(m.uid));
        mail.mail().dedup_by_key(|m| m.uid);

        let max_message = self.cfg.max_response.saturating_sub(RESPONSE_EXTRA) as u64;
        let mut room = self.max_batch as u64;
        for m in mail.mail() {
            if m.size > max_message {
                m.unread = Some(Unread::TooLarge);
            } else if m.size > room {
                m.unread = Some(Unread::NoRoom);
            } else {
                room -= m.size;
                m.pending = true;
            }
        }
        let mut want = std::mem::take(&mut self.want);
        let r = self.bodies(mail, &mut want).await;
        self.want = want;
        // What is still pending was expunged meanwhile.
        mail.retain(|m| !m.pending);
        r
    }

    /// Fetch the pending messages. One that makes the server or the client
    /// fail does not stop the others: they are then fetched one by one.
    async fn bodies(&mut self, mail: &mut Batch, want: &mut Vec<u32>) -> Result<(), Error> {
        let mut one_by_one = false;
        let mut left = self.max_batch;
        // Messages asked for that did not come.
        let mut gone = 0;
        loop {
            want.clear();
            let n = if one_by_one { 1 } else { PER_COMMAND };
            want.extend(mail.iter().filter(|m| m.pending).skip(gone).take(n).map(|m| m.uid));
            // The set must ascend.
            want.reverse();
            let Some(&first) = want.first() else { return Ok(()) };
            if self.client()?.is_broken() {
                // Renumbered: start over rather than give up.
                self.open_same(false).await.map_err(|e| match e {
                    Error::UidsChanged => Error::Imap(ImapError::Broken),
                    e => e,
                })?;
            }
            let r = self
                .client()?
                .fetch(Set::Uids(want), Items::Full, |f| {
                    let Some(uid) = f.uid else { return };
                    let all = mail.mail();
                    let Ok(i) = all.binary_search_by_key(&Reverse(uid), |m| Reverse(m.uid)) else { return };
                    let Some(m) = all.get_mut(i).filter(|m| m.pending) else { return };
                    // A server may understate the size it gives first.
                    match f.body {
                        Some(b) if b.len() <= left => {
                            left -= b.len();
                            m.load(b);
                            m.arrived = f.internal_date.and_then(internal_date);
                        }
                        Some(_) => fail(m, Unread::NoRoom),
                        // Only new flags, unless a body was due.
                        None if f.size.is_some() => fail(m, Unread::Refused),
                        None => {}
                    }
                })
                .await;
            let why = match r {
                Ok(_) => {
                    gone += want.iter().filter(|u| mail.iter().any(|m| m.uid == **u && m.pending)).count();
                    continue;
                }
                Err(e) if e.is_transient() => return Err(e.into()),
                Err(ImapError::TooLarge) => Unread::TooLarge,
                Err(_) => Unread::Refused,
            };
            if one_by_one {
                if let Some(m) = mail.mail().iter_mut().find(|m| m.uid == first) {
                    fail(m, why);
                }
            }
            one_by_one = true;
        }
    }

    /// Return new messages if there are any, else wait for the mailbox to
    /// change. True when `mail` has some or `stop` was cancelled.
    async fn arrivals(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<bool, Error> {
        let look = async {
            let validity = self.open_new().await?.uid_validity;
            let next = match self.position {
                Some(p) if p.validity == validity => p.next,
                _ => 1,
            };
            let mut uids = std::mem::take(&mut self.uids);
            uids.clear();
            let what = mailo_imap::Search { unseen: true, uid_from: Some(next), ..Default::default() };
            self.client()?.search(&what, &mut uids).await?;
            // `n:*` always matches the last message, even one below n.
            uids.retain(|&u| u >= next);
            uids.sort_unstable();
            uids.dedup();
            uids.truncate(IDLE_BATCH);
            self.load(Wanted::Uids(&uids), mail).await?;
            mail.mail().reverse();
            let last = uids.last().copied();
            self.uids = uids;
            if let Some(last) = last {
                self.position = Some(Position { validity, next: last.saturating_add(1) });
            }
            Ok::<_, Error>(last.is_some())
        };
        let found = match select(stop.cancelled(), look).await {
            Either::Left(()) => {
                mail.clear();
                return Ok(true);
            }
            Either::Right(r) => r?,
        };
        if found {
            // All of them may have been deleted meanwhile.
            return Ok(!mail.is_empty());
        }
        let poll = self.poll;
        let event = self.client()?.idle(stop, poll).await?;
        self.used = Instant::now();
        Ok(event == IdleEvent::Cancelled)
    }
}

/// Which messages to load.
#[derive(Clone, Copy)]
enum Wanted<'a> {
    Newest { exists: u32, limit: usize },
    /// Ascending.
    Uids(&'a [u32]),
}

/// Add a message whose size was fetched.
fn note(mail: &mut Batch, mailbox: &Arc<str>, f: &Fetch<'_>) {
    // Without a size it is news about flags, not an answer.
    let (Some(uid), Some(size)) = (f.uid.filter(|&u| u != 0), f.size) else { return };
    mail.put(|m| {
        m.uid = uid;
        m.size = size;
        m.mailbox = Some(Arc::clone(mailbox));
        m.flags.push_str(f.flags.and_then(|f| std::str::from_utf8(f).ok()).unwrap_or_default());
    });
}

fn fail(m: &mut crate::Received, why: Unread) {
    m.pending = false;
    m.unread = Some(why);
}

/// Wait, unless `stop` is cancelled first, which returns true.
async fn pause(stop: &CancellationToken, d: Duration) -> bool {
    matches!(select(stop.cancelled(), sleep(d)).await, Either::Left(()))
}

/// `17-Jul-1996 02:44:25 -0700` as Unix time.
fn internal_date(s: &[u8]) -> Option<i64> {
    let mut b = [0u8; 26];
    let b = b.get_mut(..s.len())?;
    b.copy_from_slice(s);
    // The same as in a Date header, but for these two.
    b.iter_mut().take(11).filter(|c| **c == b'-').for_each(|c| *c = b' ');
    mailo_time::parse_rfc5322(b).ok()
}

impl Receiver for ImapReceiver {
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        if limit == 0 {
            return Err(Error::InvalidLimit);
        }
        let cfg = self.retry;
        retry(&cfg, async || {
            let exists = self.open_new().await?.exists;
            if exists == 0 {
                mail.clear();
                return Ok(());
            }
            self.load(Wanted::Newest { exists, limit }, mail).await
        })
        .await
    }

    async fn search(&mut self, what: &Search<'_>, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        if limit == 0 {
            return Err(Error::InvalidLimit);
        }
        let what = mailo_imap::Search {
            from: what.from,
            to: what.to,
            subject: what.subject,
            message_id: what.message_id,
            since: what.since,
            before: what.before,
            unseen: what.unseen,
            uid_from: None,
        };
        let cfg = self.retry;
        let mut uids = std::mem::take(&mut self.uids);
        let r = retry(&cfg, async || {
            uids.clear();
            self.open_new().await?;
            self.client()?.search(&what, &mut uids).await?;
            uids.retain(|&u| u != 0);
            uids.sort_unstable();
            uids.dedup();
            let newest = uids.get(uids.len().saturating_sub(limit)..).unwrap_or_default();
            self.load(Wanted::Uids(newest), mail).await
        })
        .await;
        self.uids = uids;
        r
    }

    /// The first call returns the unread mail that is already there, 100
    /// messages at a time.
    ///
    /// A lost connection is replaced. If that fails more often in a row
    /// than the retry configuration allows, the error is returned; call
    /// again to go on where it stopped.
    async fn idle(&mut self, stop: &CancellationToken, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        let mut wait = self.retry.initial_interval;
        let mut left = self.retry.max_retries;
        let mut quick = 0u8;
        loop {
            if stop.is_cancelled() {
                return Ok(());
            }
            let started = Instant::now();
            let e = match self.arrivals(stop, mail).await {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    // A server that ends IDLE at once, or reports changes
                    // without end, must not keep us busy.
                    quick = if started.elapsed() < PAUSE { quick.saturating_add(1) } else { 0 };
                    if quick > QUICK_ROUNDS && pause(stop, PAUSE).await {
                        return Ok(());
                    }
                    continue;
                }
                Err(e) => e,
            };
            mail.clear();
            if started.elapsed() > self.retry.max_interval.max(PAUSE) {
                // It worked for a while, so this is a new problem.
                (wait, left) = (self.retry.initial_interval, self.retry.max_retries);
            }
            if left == 0 || !e.is_retryable() {
                return Err(e);
            }
            left -= 1;
            if pause(stop, e.retry_after().unwrap_or(wait).min(self.retry.max_retry_after)).await {
                return Ok(());
            }
            wait = wait.saturating_mul(2).min(self.retry.max_interval);
        }
    }

    async fn ping(&mut self) -> Result<(), Error> {
        let cfg = self.retry;
        retry(&cfg, async || self.open(false).await.map(|_| ())).await
    }
}

#[cfg(test)]
mod tests {
    use super::internal_date;

    #[test]
    fn internal_dates() {
        assert_eq!(internal_date(b"17-Jul-1996 02:44:25 -0700"), Some(837_596_665));
        assert_eq!(internal_date(b" 1-Jan-1970 00:00:10 +0000"), Some(10));
        for bad in ["", "x", "17-Jul-1996", "17-Jul-1996 02:44:25 -0700 and more"] {
            assert_eq!(internal_date(bad.as_bytes()), None);
        }
    }
}
