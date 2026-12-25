//! A [`Sender`] over SMTP.

use std::fmt;

use mailo_mime::Renderer;
use mailo_smtp::{Envelope, Pool};

use crate::{Error, Outgoing, Receipt, Rejected, RetryConfig, Sender, recycle, retry};

/// Buffers larger than this are not kept after the message.
const KEEP_BUFFER: usize = 4 * 1024 * 1024;

/// Renders a message, signs it if asked to, and sends it through a
/// [`Pool`], retrying transient failures. The message is rendered once, so
/// every attempt carries the same `Message-ID`.
///
/// Keep one per task that sends; clones of the pool share connections.
pub struct SmtpSender {
    pool: Pool,
    retry: RetryConfig,
    dkim: Option<mailo_dkim::Signer>,
    renderer: Renderer,
    raw: Vec<u8>,
    signed: Vec<u8>,
    spare: Vec<&'static str>,
}

impl fmt::Debug for SmtpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSender")
            .field("pool", &self.pool)
            .field("retry", &self.retry)
            .field("dkim", &self.dkim.is_some())
            .finish_non_exhaustive()
    }
}

impl SmtpSender {
    /// Send through `pool`.
    pub fn new(pool: Pool) -> SmtpSender {
        SmtpSender {
            pool,
            retry: RetryConfig::default(),
            dkim: None,
            renderer: Renderer::new(),
            raw: Vec::new(),
            signed: Vec::new(),
            spare: Vec::new(),
        }
    }

    /// Sign every message with DKIM.
    #[must_use]
    pub fn dkim(mut self, signer: mailo_dkim::Signer) -> Self {
        self.dkim = Some(signer);
        self
    }

    /// Change the retry policy.
    #[must_use]
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.retry = retry;
        self
    }

    fn build(&mut self, m: &Outgoing<'_>) -> Result<(), Error> {
        self.raw.clear();
        self.renderer.render_into(&m.email, &mut self.raw).map_err(Error::permanent)?;
        if let Some(dkim) = &mut self.dkim {
            self.signed.clear();
            dkim.sign_into(&self.raw, mailo_time::now(), &mut self.signed).map_err(Error::permanent)?;
        }
        Ok(())
    }
}

impl Sender for SmtpSender {
    /// Recipients that are not valid addresses are skipped, as the
    /// renderer does, and reported in [`Receipt::rejected`].
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        self.build(m)?;
        let from = match m.envelope.from {
            Some(f) if f.trim().is_empty() => "",
            f => mailo_addr::parse(f.unwrap_or(m.email.from)).map_err(Error::permanent)?.email,
        };
        let mut receipt = Receipt::default();
        let mut to: Vec<&str> = std::mem::take(&mut self.spare);
        let derived =
            if m.envelope.to.is_empty() { [m.email.to, m.email.cc, m.bcc] } else { [m.envelope.to, &[], &[]] };
        for &r in derived.into_iter().flatten() {
            match mailo_addr::parse(r) {
                Ok(a) => to.push(a.email),
                Err(e) => receipt.rejected.push(Rejected { address: r.to_owned(), code: 0, text: e.to_string() }),
            }
        }
        let sent = if to.is_empty() {
            Err(Error::NoRecipients)
        } else {
            let message = if self.dkim.is_some() { &self.signed } else { &self.raw };
            let env = Envelope { from, to: &to };
            let pool = &self.pool;
            retry(&self.retry, async || pool.get().await?.send(&env, message).await).await.map_err(Error::transport)
        };
        self.spare = recycle(to);
        for b in [&mut self.raw, &mut self.signed] {
            if b.capacity() > KEEP_BUFFER {
                *b = Vec::new();
            }
        }
        receipt.rejected.extend(sent?.rejected.into_iter().map(|r| Rejected {
            address: r.recipient,
            code: r.code,
            text: r.text,
        }));
        Ok(receipt)
    }

    async fn ping(&mut self) -> Result<(), Error> {
        let pool = &self.pool;
        retry(&self.retry, async || pool.get().await?.noop().await).await.map_err(Error::transport)
    }
}
