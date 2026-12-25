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
//! More tools, each behind the feature of the same name and off by default:
//! `bounce` (bounce and complaint reports), `webhook` (provider events and
//! signature checks, on kinetio), `template` (Handlebars and Go templates),
//! `html` (Outlook-compatible HTML) and `url` (Go's `net/url`).
//!
//! Turn off default features for the I/O-free core alone.
#![forbid(unsafe_code)]

pub use mailo_addr as addr;
pub use mailo_codec as codec;
pub use mailo_dkim as dkim;
pub use mailo_mime as mime;
pub use mailo_time as time;

#[cfg(feature = "bounce")]
pub use mailo_bounce as bounce;
#[cfg(feature = "html")]
pub use mailo_html as html;
#[cfg(feature = "imap")]
pub use mailo_imap as imap;
#[cfg(feature = "pop3")]
pub use mailo_pop3 as pop3;
#[cfg(feature = "providers")]
pub use mailo_providers as providers;
#[cfg(feature = "smtp")]
pub use mailo_smtp as smtp;
#[cfg(feature = "template")]
pub use mailo_template as template;
#[cfg(feature = "url")]
pub use mailo_url as url;
#[cfg(feature = "webhook")]
pub use mailo_webhook as webhook;

pub use mailo_mime::{Attachment, Email, Extracted, Renderer};
