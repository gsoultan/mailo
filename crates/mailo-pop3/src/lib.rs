//! POP3 client for mailo, on kinetio.
//!
//! * [`proto`]: the protocol without I/O (status lines, CAPA, commands,
//!   the multi-line decoder). Testable and fuzzable on its own.
//! * [`Client`]: one connection. Implicit TLS or STLS (never silently
//!   skipped), USER/PASS and AUTH PLAIN/XOAUTH2/OAUTHBEARER, STAT, LIST,
//!   UIDL, RETR, TOP, DELE, RSET, NOOP and QUIT. With PIPELINING, a batch
//!   of RETR or DELE commands goes out in one write.
//!
//! Message bodies are decoded straight from the read buffer into one
//! reused buffer and handed to a callback, so a warm session allocates
//! nothing per message. Every read has a time limit and a size limit.
#![forbid(unsafe_code)]

pub mod client;
pub mod proto;

pub use client::{Client, Config, Credentials, Error, Message, Security, Timeouts};
