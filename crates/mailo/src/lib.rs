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
//! them with retries, failover, rate limiting, OAuth tokens, a suppression
//! list, one-click unsubscribe and a background worker, and `receive` (on
//! by default) one `Receiver` trait for IMAP and POP3. `health` (SPF, DKIM,
//! DMARC and MX checks, and address validation) and `observe` (tracing and metrics hooks) are off by default. The test kit
//! is a crate of its own, `mailo-test`, for `[dev-dependencies]`.
//!
//! More tools, each behind the feature of the same name and off by default:
//! `bounce` (bounce and complaint reports), `webhook` (provider events and
//! signature checks, on kinetio), `template` (Handlebars and Go templates),
//! `compose` (message bodies from templates; `compose-url` and
//! `compose-s3` load them from a URL or Amazon S3), `html` (Outlook-compatible HTML) and `url` (Go's `net/url`).
//!
//! Turn off default features for the I/O-free core alone.
#![forbid(unsafe_code)]

pub use mailo_addr as addr;
pub use mailo_codec as codec;
pub use mailo_dkim as dkim;
pub use mailo_mime as mime;
pub use mailo_time as time;

#[cfg(feature = "compose-s3")]
pub use mailo_aws as aws;
#[cfg(feature = "bounce")]
pub use mailo_bounce as bounce;
#[cfg(feature = "compose")]
pub use mailo_compose as compose;
#[cfg(feature = "health")]
pub use mailo_health as health;
#[cfg(feature = "html")]
pub use mailo_html as html;
#[cfg(feature = "imap")]
pub use mailo_imap as imap;
#[cfg(feature = "observe")]
pub use mailo_observe as observe;
#[cfg(feature = "pop3")]
pub use mailo_pop3 as pop3;
#[cfg(feature = "providers")]
pub use mailo_providers as providers;
#[cfg(feature = "receive")]
pub use mailo_receive as receive;
#[cfg(feature = "send")]
pub use mailo_send as send;
#[cfg(feature = "smtp")]
pub use mailo_smtp as smtp;
#[cfg(feature = "template")]
pub use mailo_template as template;
#[cfg(feature = "url")]
pub use mailo_url as url;
#[cfg(feature = "webhook")]
pub use mailo_webhook as webhook;

pub use mailo_mime::{Attachment, Email, Extracted, Renderer};
