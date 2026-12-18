//! mailo: a Rust port of gsmail, built on kinetio.
//!
//! This release covers the message core: rendering ([`mime::Renderer`]),
//! parsing ([`mime::Extracted`], [`mime::parse`]), addresses ([`addr`]),
//! encodings ([`codec`]), dates ([`time`]) and DKIM ([`dkim`]). Transports
//! (SMTP, IMAP, POP3, provider APIs) follow on kinetio and kinetio-http.
#![forbid(unsafe_code)]

pub use mailo_addr as addr;
pub use mailo_codec as codec;
pub use mailo_dkim as dkim;
pub use mailo_mime as mime;
pub use mailo_time as time;

pub use mailo_mime::{Attachment, Email, Extracted, Renderer};
