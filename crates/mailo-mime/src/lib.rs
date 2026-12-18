//! MIME messages: render an [`Email`] into RFC 5322 bytes, and parse raw
//! messages into borrowed views.
//!
//! Both directions reuse their buffers: keep one [`Renderer`] and one
//! [`Extracted`] per core and nothing allocates once they have grown to the
//! largest message seen.

#![forbid(unsafe_code)]
mod parse;
mod rand;
mod render;

pub use parse::{parse, ContentType, Extracted, ExtractedAttachment, Header, Headers, Message, ParseError, Parts, MAX_DEPTH};
pub use render::{Attachment, Email, RenderError, Renderer};
