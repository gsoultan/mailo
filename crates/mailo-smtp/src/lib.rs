//! SMTP client for mailo, on kinetio.
//!
//! * [`proto`]: the protocol without I/O (replies, EHLO extensions,
//!   commands, dot-stuffing). Testable and fuzzable on its own.
//! * [`Client`]: one connection. Implicit TLS, STARTTLS (never silently
//!   skipped), AUTH PLAIN/LOGIN/XOAUTH2/OAUTHBEARER, PIPELINING, SIZE, 8BITMIME,
//!   SMTPUTF8, per-recipient results. Uses io_uring receive queues when the
//!   runtime has them and readiness polling otherwise.
//! * [`Pool`]: reusable connections for one thread (kinetio runs one
//!   runtime per core, so make one pool per core). A [`CredentialSource`]
//!   gives each new connection fresh OAuth tokens.
//! * [`server`]: an SMTP server (submission or receiving) with STARTTLS,
//!   implicit TLS, AUTH PLAIN/LOGIN and PIPELINING, sharing [`proto`].
#![forbid(unsafe_code)]

pub mod client;
pub mod pool;
pub mod proto;
pub mod server;
pub mod tls;

pub use client::{Client, Config, Credentials, Envelope, Error, Rejection, Security, Sent, Timeouts};
pub use pool::{CredentialFuture, CredentialSource, Pool, PoolConfig, PoolStats, Pooled};
pub use proto::Reply;
