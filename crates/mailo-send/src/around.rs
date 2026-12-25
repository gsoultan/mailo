//! A layer made of one function.

use std::fmt;

use crate::{Error, Outgoing, Receipt, Sender};

/// Runs a function around each send, for a layer too small to need a type
/// of its own. The function gets the inner sender and the message, and may
/// send it, change it first, send it twice or not at all. Pings go straight
/// through.
///
/// ```
/// use mailo_send::{Around, Email, Outgoing, Sender};
/// # use mailo_send::{Error, Receipt};
/// # struct Transport;
/// # impl Sender for Transport {
/// #     async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
/// #         assert_eq!(m.email.subject, "[staging] Hi");
/// #         Ok(Receipt::default())
/// #     }
/// #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
/// # }
/// # kinetio::block_on(async {
/// let mut sender = Around::new(Transport, async |next: &mut Transport, m: &Outgoing<'_>| {
///     let subject = format!("[staging] {}", m.email.subject);
///     next.send(&Outgoing { email: Email { subject: &subject, ..m.email }, ..*m }).await
/// });
/// # sender.send(&Outgoing::from(Email { subject: "Hi", ..Email::default() })).await.unwrap();
/// # });
/// ```
#[derive(Clone)]
pub struct Around<S, F> {
    inner: S,
    f: F,
}

impl<S: fmt::Debug, F> fmt::Debug for Around<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Around").field("inner", &self.inner).finish_non_exhaustive()
    }
}

impl<S, F: AsyncFnMut(&mut S, &Outgoing<'_>) -> Result<Receipt, Error>> Around<S, F> {
    /// Call `f` for each message meant for `inner`.
    pub fn new(inner: S, f: F) -> Around<S, F> {
        Around { inner, f }
    }

    /// The wrapped sender.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Sender, F: AsyncFnMut(&mut S, &Outgoing<'_>) -> Result<Receipt, Error>> Sender for Around<S, F> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        (self.f)(&mut self.inner, m).await
    }

    async fn ping(&mut self) -> Result<(), Error> {
        self.inner.ping().await
    }
}
