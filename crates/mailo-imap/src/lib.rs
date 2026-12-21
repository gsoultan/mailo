//! IMAP client for mailo, on kinetio.
//!
//! * [`proto`]: the protocol without I/O (response parser with literals,
//!   command encoding, modified UTF-7 mailbox names, SEARCH criteria,
//!   sequence sets). Testable and fuzzable on its own.
//! * [`Client`]: one connection. Implicit TLS or STARTTLS (never silently
//!   skipped), LOGIN and AUTHENTICATE PLAIN/XOAUTH2/OAUTHBEARER (SASL-IR
//!   when offered), SELECT/EXAMINE, UID SEARCH, FETCH, STORE, COPY, MOVE
//!   (with a COPY/STORE/EXPUNGE fallback), EXPUNGE, LIST, APPEND
//!   (LITERAL+ when offered) and IDLE (with a NOOP fallback).
//!
//! Every response is read whole (literals included) into one reused
//! buffer and parsed in place, so a warm session allocates nothing per
//! command, and every read has a time limit and a size limit.
#![forbid(unsafe_code)]

pub mod client;
pub mod proto;

pub use client::{
    Capabilities, Client, Config, Credentials, Error, FlagOp, IdleEvent, Items, Mailbox, Security, Set, Timeouts,
};
pub use proto::Search;
