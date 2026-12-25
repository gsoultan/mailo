//! Falling back to another sender.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use crate::{Error, Outgoing, Receipt, Retryable, Sender};

/// An ordered set of senders for [`Failover`]: a tuple of two to eight
/// senders of any types, a `Vec` or an array.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Senders {
    /// How many there are.
    fn count(&self) -> usize;
    /// Send with number `index`. [`Error::NoSenders`] if there is none.
    async fn send_with(&mut self, index: usize, m: &Outgoing<'_>) -> Result<Receipt, Error>;
    /// Ping number `index`. [`Error::NoSenders`] if there is none.
    async fn ping_with(&mut self, index: usize) -> Result<(), Error>;
}

macro_rules! slice_senders {
    ($(($($g:tt)*) $t:ty),*) => {$(
        impl<$($g)*> Senders for $t {
            fn count(&self) -> usize {
                self.len()
            }
            async fn send_with(&mut self, index: usize, m: &Outgoing<'_>) -> Result<Receipt, Error> {
                match self.get_mut(index) {
                    Some(s) => s.send(m).await,
                    None => Err(Error::NoSenders),
                }
            }
            async fn ping_with(&mut self, index: usize) -> Result<(), Error> {
                match self.get_mut(index) {
                    Some(s) => s.ping().await,
                    None => Err(Error::NoSenders),
                }
            }
        }
    )*};
}
slice_senders!((S: Sender) Vec<S>, (S: Sender, const N: usize) [S; N]);

macro_rules! tuple_senders {
    ($n:literal: $($t:ident $i:tt),*) => {
        impl<$($t: Sender),*> Senders for ($($t,)*) {
            fn count(&self) -> usize {
                $n
            }
            async fn send_with(&mut self, index: usize, m: &Outgoing<'_>) -> Result<Receipt, Error> {
                match index {
                    $($i => self.$i.send(m).await,)*
                    _ => Err(Error::NoSenders),
                }
            }
            async fn ping_with(&mut self, index: usize) -> Result<(), Error> {
                match index {
                    $($i => self.$i.ping().await,)*
                    _ => Err(Error::NoSenders),
                }
            }
        }
    };
}
tuple_senders!(2: A 0, B 1);
tuple_senders!(3: A 0, B 1, C 2);
tuple_senders!(4: A 0, B 1, C 2, D 3);
tuple_senders!(5: A 0, B 1, C 2, D 3, E 4);
tuple_senders!(6: A 0, B 1, C 2, D 3, E 4, F 5);
tuple_senders!(7: A 0, B 1, C 2, D 3, E 4, F 5, G 6);
tuple_senders!(8: A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7);

type OnFail = Box<dyn FnMut(usize, &Error)>;

/// Tries senders in order until one delivers the message.
///
/// It moves on after a failure that may pass, once the sender's own
/// retries are spent. A permanent failure is taken to be the message's
/// fault and returned at once, instead of offering the message to every
/// sender in turn; [`when`](Self::when) changes that, for example to pass
/// over a provider that revoked your key.
///
/// If only one sender was tried its error is returned as it is; otherwise
/// [`Error::Failover`] holds all of them.
///
/// A send that timed out may have been delivered after all, so a message
/// that fails over can arrive twice.
///
/// ```
/// use mailo_send::Failover;
/// # use mailo_send::{Error, Outgoing, Receipt, Sender};
/// # struct Ses; struct Smtp;
/// # impl Sender for Ses {
/// #     async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> { Err(Error::transient("down")) }
/// #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
/// # }
/// # impl Sender for Smtp {
/// #     async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> { Ok(Receipt::default()) }
/// #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
/// # }
/// # kinetio::block_on(async {
/// let mut sender = Failover::new((Ses, Smtp)).on_fail(|n, error| eprintln!("sender {n}: {error}"));
/// sender.send(&Outgoing::default()).await?; // goes through Smtp when Ses is down
/// # Ok::<(), Error>(())
/// # }).unwrap();
/// ```
pub struct Failover<T> {
    senders: T,
    on_fail: Option<OnFail>,
    when: Option<fn(&Error) -> bool>,
}

impl<T: Senders> fmt::Debug for Failover<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Failover").field("senders", &self.senders.count()).finish_non_exhaustive()
    }
}

impl<T: Senders> Failover<T> {
    /// Try `senders` in order.
    pub fn new(senders: T) -> Failover<T> {
        Failover { senders, on_fail: None, when: None }
    }

    /// Call `f` with the position and error of each sender that fails a
    /// message. Without it, a dead first sender goes unnoticed.
    #[must_use]
    pub fn on_fail(mut self, f: impl FnMut(usize, &Error) + 'static) -> Self {
        self.on_fail = Some(Box::new(f));
        self
    }

    /// Move on after the errors for which `f` returns true, instead of
    /// after those that may pass.
    #[must_use]
    pub fn when(mut self, f: fn(&Error) -> bool) -> Self {
        self.when = Some(f);
        self
    }

    /// The senders.
    pub fn into_inner(self) -> T {
        self.senders
    }
}

/// One error as it is, several together.
fn join(first: Option<Error>, mut rest: Vec<Error>) -> Error {
    match first {
        None => Error::NoSenders,
        Some(e) if rest.is_empty() => e,
        Some(e) => {
            rest.insert(0, e);
            Error::Failover(rest)
        }
    }
}

impl<T: Senders> Sender for Failover<T> {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        let (mut first, mut rest) = (None, Vec::new());
        for i in 0..self.senders.count() {
            let e = match self.senders.send_with(i, m).await {
                Ok(r) => return Ok(r),
                Err(e) => e,
            };
            if let Some(f) = &mut self.on_fail {
                f(i, &e);
            }
            let go_on = self.when.map_or_else(|| e.is_retryable(), |f| f(&e));
            match first {
                None => first = Some(e),
                Some(_) => rest.push(e),
            }
            if !go_on {
                break;
            }
        }
        Err(join(first, rest))
    }

    /// Succeeds if any sender does.
    async fn ping(&mut self) -> Result<(), Error> {
        let (mut first, mut rest) = (None, Vec::new());
        for i in 0..self.senders.count() {
            match self.senders.ping_with(i).await {
                Ok(()) => return Ok(()),
                Err(e) if first.is_none() => first = Some(e),
                Err(e) => rest.push(e),
            }
        }
        Err(join(first, rest))
    }
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + 'a>>;

trait DynSender {
    fn send<'a>(&'a mut self, m: &'a Outgoing<'a>) -> Boxed<'a, Receipt>;
    fn ping(&mut self) -> Boxed<'_, ()>;
}

impl<S: Sender> DynSender for S {
    fn send<'a>(&'a mut self, m: &'a Outgoing<'a>) -> Boxed<'a, Receipt> {
        Box::pin(Sender::send(self, m))
    }
    fn ping(&mut self) -> Boxed<'_, ()> {
        Box::pin(Sender::ping(self))
    }
}

/// A sender whose type is not known until run time, such as one picked by
/// a configuration file. Allocates once per send; where the types are
/// known, use the sender itself.
pub struct BoxSender(Box<dyn DynSender>);

impl BoxSender {
    /// Box `sender`.
    pub fn new(sender: impl Sender + 'static) -> BoxSender {
        BoxSender(Box::new(sender))
    }
}

impl fmt::Debug for BoxSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoxSender")
    }
}

impl Sender for BoxSender {
    async fn send(&mut self, m: &Outgoing<'_>) -> Result<Receipt, Error> {
        self.0.send(m).await
    }
    async fn ping(&mut self) -> Result<(), Error> {
        self.0.ping().await
    }
}
