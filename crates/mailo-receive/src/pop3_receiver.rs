//! Reading a mailbox over POP3.

use std::fmt;

use kinetio::sync::CancellationToken;
use mailo_pop3::client::{Client, Config, Credentials, Error as Pop3Error, Message};
use mailo_send::{OAuth, RetryConfig, retry};

use crate::{Batch, Error, Receiver, Search, Unread};

/// Reads a mailbox over POP3. Each call is a session of its own, as POP3
/// wants it: a mailbox is locked while a session is open.
///
/// POP3 cannot search or wait for mail, so [`Receiver::search`] and
/// [`Receiver::idle`] fail with [`Error::Unsupported`]. It has no read flag
/// either: without [`delete_after_retrieve`](Self::delete_after_retrieve)
/// every call returns the same messages again, and
/// [`Received::identity`](crate::Received::identity) helps to skip them.
pub struct Pop3Receiver {
    cfg: Config,
    oauth: Option<OAuth>,
    retry: RetryConfig,
    max_batch: usize,
    delete: bool,
    ids: Vec<u32>,
}

impl fmt::Debug for Pop3Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pop3Receiver")
            .field("host", &self.cfg.host)
            .field("delete", &self.delete)
            .finish_non_exhaustive()
    }
}

impl Pop3Receiver {
    /// Read the mailbox on the server `cfg` names. [`Config::max_message`]
    /// is the largest message accepted.
    pub fn new(cfg: Config) -> Pop3Receiver {
        Pop3Receiver {
            cfg,
            oauth: None,
            retry: RetryConfig::default(),
            max_batch: 256 * 1024 * 1024,
            delete: false,
            ids: Vec::new(),
        }
    }

    /// Delete messages from the server once a call has returned them.
    ///
    /// Only those with [`content`](crate::Received::content) are deleted,
    /// and only after the whole batch has arrived. If deleting fails, the
    /// call fails with [`Error::NotDeleted`] but the batch has the
    /// messages.
    #[must_use]
    pub fn delete_after_retrieve(mut self, yes: bool) -> Self {
        self.delete = yes;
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
    /// beyond it are returned as [`Unread::NoRoom`].
    #[must_use]
    pub fn max_batch(mut self, bytes: usize) -> Self {
        self.max_batch = bytes;
        self
    }

    async fn connect(&mut self) -> Result<Client, Error> {
        let mut refused = false;
        loop {
            let token = match &self.oauth {
                None => None,
                Some(o) => {
                    let token = o.token().await?;
                    let (user, t) = (o.user().to_owned(), token.to_string());
                    self.cfg.credentials = match o.is_bearer() {
                        true => Credentials::OAuthBearer { user, token: t },
                        false => Credentials::XOAuth2 { user, token: t },
                    };
                    Some(token)
                }
            };
            match Client::connect(&self.cfg).await {
                Ok(c) => return Ok(c),
                Err(e) => {
                    let login = matches!(&e, Pop3Error::Rejected { step: "AUTH", .. }) && !e.is_transient();
                    let renewed = |t| self.oauth.as_ref().is_some_and(|o| o.refused(t));
                    if refused || !login || !token.as_deref().is_some_and(renewed) {
                        return Err(e.into());
                    }
                    refused = true;
                }
            }
        }
    }

    async fn session(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        let mut c = self.connect().await?;
        let (count, _) = c.stat().await?;
        let first = count.saturating_sub(u32::try_from(limit).unwrap_or(u32::MAX));
        self.ids.clear();
        self.ids.extend((first..count).rev().map(|n| n + 1));
        let mut left = self.max_batch;
        c.retr_many(&self.ids, |_, m| {
            mail.put(|r| match m {
                Message::Body(b) => {
                    r.size = b.len() as u64;
                    if b.len() <= left {
                        left -= b.len();
                        r.load(b);
                    } else {
                        r.unread = Some(Unread::NoRoom);
                    }
                }
                Message::TooLarge => r.unread = Some(Unread::TooLarge),
                Message::Refused(_) => r.unread = Some(Unread::Refused),
            });
        })
        .await?;
        if !self.delete {
            // Everything arrived, so a failed goodbye does not matter.
            let _ = c.quit().await;
            return Ok(());
        }
        // The messages came in the order of the ids.
        let mut read = mail.iter().map(|m| m.content().is_ok());
        self.ids.retain(|_| read.next() == Some(true));
        let deleted = async {
            let done = c.dele_many(&self.ids).await?;
            // This is what makes the server delete them.
            c.quit().await?;
            Ok::<_, Pop3Error>(done)
        };
        match deleted.await {
            Ok(n) if n == self.ids.len() => Ok(()),
            Ok(_) => Err(Error::NotDeleted("the server refused to delete some messages".into())),
            Err(e) => Err(Error::NotDeleted(Box::new(e))),
        }
    }
}

impl Receiver for Pop3Receiver {
    async fn receive(&mut self, limit: usize, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        if limit == 0 {
            return Err(Error::InvalidLimit);
        }
        let cfg = self.retry;
        retry(&cfg, async || self.session(limit, mail).await).await
    }

    async fn search(&mut self, _: &Search<'_>, _: usize, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        Err(Error::Unsupported("searching over POP3"))
    }

    async fn idle(&mut self, _: &CancellationToken, mail: &mut Batch) -> Result<(), Error> {
        mail.clear();
        Err(Error::Unsupported("waiting for mail over POP3"))
    }

    async fn ping(&mut self) -> Result<(), Error> {
        let cfg = self.retry;
        retry(&cfg, async || {
            let mut c = self.connect().await?;
            c.noop().await?;
            let _ = c.quit().await;
            Ok(())
        })
        .await
    }
}
