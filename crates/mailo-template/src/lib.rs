//! Email templates that render the way panmail's do.
//!
//! [`Handlebars`] renders Handlebars templates, with the helpers `if`,
//! `unless`, `with`, `each`, `lookup`, `equal` and `log`. [`GoTemplate`]
//! renders templates in the language of Go's `text/template` and
//! `html/template`, whose HTML mode escapes each value for the place in the
//! page where it lands. [`Renderer`] is panmail's `Render`: method calls
//! (`.Format`, `.In`) rewritten to Go templates, then Handlebars, then Go
//! templates as the fallback, with a cache of parsed templates.
//!
//! Both engines are written for this crate, from the public descriptions of
//! the languages, and tested against what panmail's Go engines print. Two
//! differences are deliberate: `{{#each}}` over an object visits keys in the
//! order the data has them, where Go's map order is random; and partials are
//! not supported, as panmail registers none.
//!
//! No template can crash or hang the program: nesting is limited, and a
//! render that would take too long or print too much ends with an error.
//! Warm renders allocate nothing beyond the output buffer.
#![forbid(unsafe_code)]

mod data;
pub mod date;
mod gotemplate;
mod handlebars;
mod json;
mod number;
mod quote;
mod render;

pub use data::Data;
pub use gotemplate::{Functions, GoTemplate};
pub use handlebars::Handlebars;
pub use render::Renderer;

/// Why a template could not be parsed or rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The template is not valid syntax for the engine.
    Parse(String),
    /// Rendering failed.
    Render(String),
    /// Template data was not valid JSON.
    Json(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Parse(m) => write!(f, "template parse error: {m}"),
            Error::Render(m) => write!(f, "template render error: {m}"),
            Error::Json(m) => write!(f, "template data: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Working memory for rendering. Keep one per thread and pass it to every
/// render: once it has grown to fit, rendering allocates nothing.
#[derive(Debug, Default)]
pub struct Scratch {
    handlebars: handlebars::Scratch,
    go: gotemplate::Scratch,
}

impl Scratch {
    /// Empty working memory.
    pub fn new() -> Scratch {
        Scratch::default()
    }
}

/// What a template printed, as a string.
fn into_string(text: Vec<u8>) -> String {
    String::from_utf8(text).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}
