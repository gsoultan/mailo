//! SNS (cert URL check, fetch + chain verify, signature v1/v2 string-to-sign), SendGrid ECDSA, Mailgun HMAC with replay window, Postmark basic auth (constant-time), event payload parsing for all four
//!
//! Not built yet: this crate reserves its place in the workspace. See the
//! porting plan for scope.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
