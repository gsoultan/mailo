//! Sending in the background.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;

use kinetio::JoinSet;
use kinetio::future::{Either, select};
use kinetio::sync::{CancellationToken, Notify, Semaphore};

use crate::{Error, OwnedMessage, Receipt, Sender, View};

/// Sizes of a [`Background`] sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundConfig {
    /// Most messages waiting (at least 1).
    pub capacity: usize,
    /// Messages sent at once, each by its own sender (at least 1).
    pub workers: usize,
}

impl Default for BackgroundConfig {
    fn default() -> Self {
        BackgroundConfig { capacity: 1024, workers: 4 }
    }
}

struct Shared {
    waiting: RefCell<VecDeque<OwnedMessage>>,
    /// One permit per free place in the queue. Closed when stopped.
    room: Semaphore,
    ready: Notify,
    stopped: Cell<bool>,
}

impl Shared {
    fn push(&self, m: OwnedMessage) {
        self.waiting.borrow_mut().push_back(m);
        self.ready.notify_one();
    }

    /// The next message; `None` once stopped and empty.
    async fn pop(&self) -> Option<OwnedMessage> {
        loop {
            let next = self.waiting.borrow_mut().pop_front();
            if next.is_some() {
                self.room.add_permits(1);
                return next;
            }
            if self.stopped.get() {
                return None;
            }
            self.ready.notified().await;
        }
    }

    fn stop(&self) {
        self.stopped.set(true);
        self.room.close();
        self.ready.notify_waiters();
    }
}

/// A message the queue did not take, handed back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    /// The queue is full.
    Full(Box<OwnedMessage>),
    /// The background sender is stopped or gone.
    Stopped(Box<OwnedMessage>),
}

impl QueueError {
    /// The message.
    pub fn into_message(self) -> OwnedMessage {
        match self {
            QueueError::Full(m) | QueueError::Stopped(m) => *m,
        }
    }
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            QueueError::Full(_) => "the background sender's queue is full",
            QueueError::Stopped(_) => "the background sender is stopped",
        })
    }
}

impl std::error::Error for QueueError {}

/// Puts messages on a [`Background`] sender's queue. Clone it freely; it
/// stays on its core. To queue from another thread, pass the message
/// through a `kinetio::sync::mpsc` channel.
#[derive(Clone)]
pub struct Queue {
    shared: Rc<Shared>,
}

impl fmt::Debug for Queue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Queue").field("len", &self.len()).field("stopped", &self.is_stopped()).finish()
    }
}

impl Queue {
    /// Queue `message` without waiting.
    pub fn try_send(&self, message: OwnedMessage) -> Result<(), QueueError> {
        if self.is_stopped() {
            return Err(QueueError::Stopped(Box::new(message)));
        }
        match self.shared.room.try_acquire() {
            Some(p) => {
                p.forget();
                self.shared.push(message);
                Ok(())
            }
            None => Err(QueueError::Full(Box::new(message))),
        }
    }

    /// Queue `message`, waiting for room. Fails only when stopped.
    pub async fn send(&self, message: OwnedMessage) -> Result<(), QueueError> {
        match self.shared.room.acquire().await {
            Ok(p) if !self.is_stopped() => {
                p.forget();
                self.shared.push(message);
                Ok(())
            }
            _ => Err(QueueError::Stopped(Box::new(message))),
        }
    }

    /// Messages waiting, not counting those being sent.
    pub fn len(&self) -> usize {
        self.shared.waiting.borrow().len()
    }

    /// Whether no message is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the background sender no longer takes messages.
    pub fn is_stopped(&self) -> bool {
        self.shared.stopped.get()
    }
}

/// Sends queued messages from a group of worker tasks on this core.
///
/// The queue lives in memory: messages still in it are lost if the process
/// dies. Dropping a `Background` without [`stop`](Self::stop) discards
/// them too.
///
/// ```no_run
/// use mailo_send::{Background, BackgroundConfig, OwnedMessage};
/// # use mailo_send::{Error, Outgoing, Receipt, Sender};
/// # struct Transport;
/// # impl Sender for Transport {
/// #     async fn send(&mut self, _: &Outgoing<'_>) -> Result<Receipt, Error> { Ok(Receipt::default()) }
/// #     async fn ping(&mut self) -> Result<(), Error> { Ok(()) }
/// # }
/// # kinetio::block_on(async {
/// let mut background = Background::start(
///     BackgroundConfig::default(),
///     || Transport, // one sender per worker
///     |message, result| {
///         if let Err(e) = result {
///             eprintln!("{} not sent: {e}", message.subject);
///         }
///     },
/// );
/// let queue = background.queue();
/// queue.try_send(OwnedMessage { subject: "Hi".into(), ..Default::default() })?;
/// background.stop().await; // sends what is queued, then returns
/// # Ok::<(), mailo_send::QueueError>(())
/// # });
/// ```
pub struct Background {
    queue: Queue,
    workers: JoinSet<()>,
    interrupt: CancellationToken,
}

impl fmt::Debug for Background {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Background")
            .field("queue", &self.queue)
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

impl Background {
    /// Start the workers. `make_sender` is called once per worker, and
    /// again to replace a sender that panicked. `on_done` gets every
    /// message a worker finishes, with its result; use it to record
    /// failures and to feed refused recipients to a suppression list.
    ///
    /// Must be called on a kinetio runtime.
    pub fn start<S, M, D>(cfg: BackgroundConfig, make_sender: M, on_done: D) -> Background
    where
        S: Sender + 'static,
        M: FnMut() -> S + 'static,
        D: FnMut(OwnedMessage, Result<Receipt, Error>) + 'static,
    {
        let capacity = cfg.capacity.max(1);
        let shared = Rc::new(Shared {
            waiting: RefCell::new(VecDeque::new()),
            room: Semaphore::new(capacity),
            ready: Notify::new(),
            stopped: Cell::new(false),
        });
        let interrupt = CancellationToken::new();
        let make = Rc::new(RefCell::new(make_sender));
        let done = Rc::new(RefCell::new(on_done));
        let mut workers = JoinSet::new();
        for _ in 0..cfg.workers.max(1) {
            workers.spawn(work(Rc::clone(&shared), interrupt.clone(), Rc::clone(&make), Rc::clone(&done)));
        }
        Background { queue: Queue { shared }, workers, interrupt }
    }

    /// A handle that puts messages on the queue.
    pub fn queue(&self) -> Queue {
        self.queue.clone()
    }

    /// Take no more messages, send those already queued, and return when
    /// the last is done. To bound the wait, put a
    /// `kinetio::time::timeout` around it and call
    /// [`stop_now`](Self::stop_now) if that passes.
    pub async fn stop(&mut self) {
        self.queue.shared.stop();
        self.workers.join_all().await;
    }

    /// Take no more messages and interrupt the sends in progress, which
    /// finish with [`Error::Interrupted`]. Returns the messages that were
    /// still queued.
    pub async fn stop_now(&mut self) -> Vec<OwnedMessage> {
        let left = std::mem::take(&mut *self.queue.shared.waiting.borrow_mut());
        self.interrupt.cancel();
        self.stop().await;
        left.into()
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.queue.shared.stop();
        self.queue.shared.waiting.borrow_mut().clear();
    }
}

async fn work<S, M, D>(shared: Rc<Shared>, interrupt: CancellationToken, make: Rc<RefCell<M>>, done: Rc<RefCell<D>>)
where
    S: Sender,
    M: FnMut() -> S,
    D: FnMut(OwnedMessage, Result<Receipt, Error>),
{
    let new_sender = || (make.borrow_mut())();
    let mut sender = new_sender();
    let mut spare = View::default();
    while let Some(message) = shared.pop().await {
        let view = message.view_in(spare);
        let result = {
            let out = view.outgoing();
            match select(interrupt.cancelled(), no_panic(sender.send(&out))).await {
                Either::Left(()) => Err(Error::Interrupted),
                Either::Right(r) => r,
            }
        };
        spare = view.into_spare();
        if matches!(result, Err(Error::Panicked(_))) {
            // Its state is anyone's guess.
            sender = new_sender();
        }
        (done.borrow_mut())(message, result);
    }
}

/// Run a send, turning a panic into an error so one bad message does not
/// take the worker with it.
async fn no_panic(f: impl Future<Output = Result<Receipt, Error>>) -> Result<Receipt, Error> {
    let mut f = pin!(f);
    poll_fn(|cx| match catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(cx))) {
        Ok(p) => p,
        Err(payload) => Poll::Ready(Err(Error::Panicked(panic_text(&*payload)))),
    })
    .await
}

fn panic_text(p: &(dyn Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_owned())
}
