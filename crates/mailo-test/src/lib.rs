//! Test doubles for code that sends or reads mail with mailo.
//!
//! * [`Recorder`]: a [`Sender`](mailo_send::Sender) that keeps messages
//!   instead of delivering them, and fails on request.
//! * [`Inbox`]: a [`Receiver`](mailo_receive::Receiver) over messages in
//!   memory.
//! * [`FakeSmtp`], [`FakeImap`], [`FakePop3`], [`FakeHttp`]: servers on
//!   loopback, for testing against the real clients without a network.
//! * [`conformance`]: the checks every mailo sender passes, for people who
//!   write their own.
//!
//! ```
//! use mailo_send::{Email, Error, Outgoing, Sender};
//! use mailo_test::Recorder;
//!
//! // The code under test.
//! async fn welcome(mail: &mut impl Sender, to: &str) -> Result<(), Error> {
//!     let email = Email { from: "app@example.com", to: &[to], subject: "Welcome", ..Email::default() };
//!     mail.send(&Outgoing::from(email)).await.map(|_| ())
//! }
//!
//! # kinetio::block_on(async {
//! let sent = Recorder::new();
//! welcome(&mut sent.clone(), "Alice <alice@example.com>").await.unwrap();
//!
//! assert_eq!(sent.to("alice@example.com").len(), 1, "{}", sent.summary());
//! assert_eq!(sent.last().unwrap().subject, "Welcome");
//! # });
//! ```
//!
//! The servers run as kinetio tasks on the core that starts them, so start
//! them inside the runtime. Each stops when its value is dropped. They
//! speak plain text, and only as much of each protocol as clients need.
#![forbid(unsafe_code)]

pub mod conformance;
mod http;
mod imap;
mod inbox;
mod net;
mod pop3;
mod recorder;
mod smtp;

pub use http::{FakeHttp, Reply, Request};
pub use imap::FakeImap;
pub use inbox::Inbox;
pub use pop3::FakePop3;
pub use recorder::Recorder;
pub use smtp::{Delivery, FakeSmtp, Fault};
