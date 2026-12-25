//! MIME messages: render an [`Email`] into RFC 5322 bytes, and parse raw
//! messages into borrowed views.
//!
//! Both directions reuse their buffers: keep one [`Renderer`] and one
//! [`Extracted`] per core and nothing allocates once they have grown to the
//! largest message seen.

#![forbid(unsafe_code)]
mod identity;
mod parse;
mod rand;
mod render;

pub use identity::Identity;
pub use parse::{
    ContentType, Extracted, ExtractedAttachment, Header, Headers, MAX_DEPTH, Message, ParseError, Parts, parse,
};
pub use render::{Attachment, Email, RenderError, Renderer, sanitize_header};
