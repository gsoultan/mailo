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
//!
//! [`GoTemplate`] is a port of Go's `text/template` and `html/template`
//! (Go 1.24): the same lexer, parser, built-in functions, `fmt` verbs and
//! error text, and in html mode the same contextual autoescaping, checked
//! against Go's own output. [`Renderer`] is panmail's `Render`: method
//! calls (`.Format`, `.In`) rewritten to Go templates, then Handlebars,
//! then Go templates as the fallback, with a cache of parsed templates.
//!
//! Go grows its stack without bound; a native one cannot, so templates
//! that nest more than 100 control structures or parentheses fail to
//! parse, and a render that nests deeper than Go's template-call limit
//! fails with Go's "exceeded maximum template depth" error. Warm renders
//! allocate nothing beyond the output buffer.
#![forbid(unsafe_code)]

pub mod date;
mod gotpl;
mod hb;
mod json;
mod render;
mod value;

pub use render::Renderer;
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
    go: gotpl::Scratch,
}

impl Scratch {
    /// Empty working memory.
    pub fn new() -> Scratch {
        Scratch::default()
    }
}

/// A parsed Go template: text/template, or html/template with its
/// contextual escaping, as panmail parses the templates raymond cannot
/// render (`template.New("tpl").Funcs(formatDate, inZone).Parse(src)`).
pub struct GoTemplate(gotpl::Template);

impl GoTemplate {
    /// Parse as Go's text/template does.
    pub fn parse_text(src: &str) -> Result<GoTemplate, Error> {
        gotpl::parse_text(src).map(GoTemplate).map_err(|e| Error::Parse(e.0))
    }

    /// Parse as Go's html/template does, and escape.
    pub fn parse_html(src: &str) -> Result<GoTemplate, Error> {
        gotpl::parse_html(src).map(GoTemplate).map_err(|e| Error::Parse(e.0))
    }

    /// Execute with `data`, appending to `out`. A failed render leaves
    /// `out` as it was.
    pub fn execute(&self, data: &Data, out: &mut Vec<u8>, scratch: &mut Scratch) -> Result<(), Error> {
        let start = out.len();
        gotpl::exec::execute(&self.0, data, out, &mut scratch.go).map_err(|e| {
            out.truncate(start);
            Error::Render(e)
        })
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
