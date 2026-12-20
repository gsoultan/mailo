//! Email templates that render the way panmail's do.
//!
//! [`Handlebars`] is a port of raymond (github.com/aymerick/raymond v2.0.2),
//! the Handlebars engine panmail renders with: the same lexer, parser,
//! whitespace control, helpers (`if`, `unless`, `with`, `each`, `log`,
//! `lookup`, `equal`), lookup rules and escaping, checked against output
//! produced by raymond itself. Where raymond would crash the process (a
//! helper re-entering its own block forever, a negative array index) this
//! returns [`Error::Render`] instead.
//!
//! Two differences are deliberate: `{{#each}}` over an object visits keys
//! in the order the data has them, where Go's map order is random; and
//! partials are not supported, as panmail registers none.
#![forbid(unsafe_code)]

pub mod date;
mod hb;
mod json;
mod value;

pub use value::Data;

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
    hb: hb::Scratch,
}

impl Scratch {
    /// Empty working memory.
    pub fn new() -> Scratch {
        Scratch::default()
    }
}

/// A parsed Handlebars template.
#[derive(Debug, Clone)]
pub struct Handlebars {
    src: Box<str>,
    program: hb::Program,
}

impl Handlebars {
    /// Parse a template.
    pub fn parse(src: &str) -> Result<Handlebars, Error> {
        let program = hb::parse(src)?;
        Ok(Handlebars { src: Box::from(src), program })
    }

    /// Render with `data`, appending to `out`. With `html` false, data
    /// strings are written as they are (panmail's plain-text mode, used for
    /// subjects and text bodies); with `html` true they are HTML-escaped.
    /// On error nothing is appended.
    pub fn render(&self, data: &Data, html: bool, out: &mut Vec<u8>, scratch: &mut Scratch) -> Result<(), Error> {
        hb::render(&self.program, &self.src, data, html, out, &mut scratch.hb)
    }

    /// Render into a new string.
    pub fn render_to_string(&self, data: &Data, html: bool) -> Result<String, Error> {
        let mut out = Vec::new();
        self.render(data, html, &mut out, &mut Scratch::new())?;
        Ok(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }
}
