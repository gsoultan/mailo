//! mailo: a Rust port of gsmail, built on kinetio.
//!
//! The message core does no I/O: rendering ([`mime::Renderer`]), parsing
//! ([`mime::Extracted`], [`mime::parse`]), addresses ([`addr`]), encodings
//! ([`codec`]), dates ([`time`]) and DKIM ([`dkim`]).
//!
//! Transports run on kinetio, each behind the feature of the same name:
//! `smtp` (client, pool and server), `imap` and `pop3` (clients), all on by
//! default, and `providers` (SendGrid, Mailgun, Postmark, Amazon SES), off
//! by default.
//!
//! Above them, `send` (on by default) has one `Sender` trait for all of
//! them with retries, a suppression list, one-click unsubscribe and a
//! background worker. `health` (SPF, DKIM, DMARC and MX checks) and
//! `observe` (tracing and metrics hooks) are off by default. The test kit
//! is a crate of its own, `mailo-test`, for `[dev-dependencies]`.
//!
//! Turn off default features for the I/O-free core alone.
#![forbid(unsafe_code)]

pub use mailo_addr as addr;
pub use mailo_codec as codec;
pub use mailo_dkim as dkim;
pub use mailo_mime as mime;
pub use mailo_time as time;

#[cfg(feature = "health")]
pub use mailo_health as health;
#[cfg(feature = "imap")]
pub use mailo_imap as imap;
#[cfg(feature = "observe")]
pub use mailo_observe as observe;
#[cfg(feature = "pop3")]
pub use mailo_pop3 as pop3;
#[cfg(feature = "providers")]
pub use mailo_providers as providers;
#[cfg(feature = "send")]
pub use mailo_send as send;
#[cfg(feature = "smtp")]
pub use mailo_smtp as smtp;

pub use mailo_mime::{Attachment, Email, Extracted, Renderer};
