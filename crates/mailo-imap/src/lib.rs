//! Command encoder (tags, quoted/literal strings, modified UTF-7 mailbox names), response parser (CAPABILITY, untagged EXISTS/EXPUNGE/FETCH, ENVELOPE, BODYSTRUCTURE, BODY[] literals, SEARCH), SEARCH criteria builder, UID ops, STORE flags, COPY/MOVE/EXPUNGE, IDLE with DONE and 29-minute refresh
//!
//! Not built yet: this crate reserves its place in the workspace. See the
//! porting plan for scope.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
