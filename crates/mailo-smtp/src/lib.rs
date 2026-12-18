//! Sans-I/O client state machine (multi-line replies, enhanced status codes, EHLO extensions, STARTTLS, AUTH, MAIL/RCPT/DATA, dot-stuffing, 8BITMIME/SMTPUTF8, optional PIPELINING) + kinetio driver + per-core pool with PoolStats, Wait, MaxLifetime, health ping
//!
//! Not built yet: this crate reserves its place in the workspace. See the
//! porting plan for scope.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
