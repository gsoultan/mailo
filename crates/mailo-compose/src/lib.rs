//! Message bodies from templates.
//!
//! * [`Template`]: a parsed Go template. HTML and plain text are told apart
//!   by looking at it; HTML is escaped by context.
//! * [`Body`]: what it is rendered into, optionally with the fixes Outlook
//!   needs. Keep both, and rendering allocates nothing once warm.
//! * `Loader` (feature `url`) and `S3` (feature `s3`): templates from
//!   elsewhere.
//!
//! ```
//! use mailo_compose::{Body, Template};
//! use mailo_template::Data;
//!
//! let hello = Template::parse("<h1>Hello {{.Name}}!</h1>")?;
//! let mut body = Body::new();
//! body.render(&hello, &Data::from_json(r#"{"Name": "Ann & Bob"}"#)?)?;
//! assert_eq!(body.html(), b"<h1>Hello Ann &amp; Bob!</h1>");
//!
//! // `mailo_mime::Email { text: body.text(), html: body.html(), .. }`
//! assert!(body.text().is_empty());
//! # Ok::<(), mailo_template::Error>(())
//! ```
#![forbid(unsafe_code)]

#[cfg(feature = "url")]
mod load;
#[cfg(feature = "s3")]
mod s3;

use std::fmt;

use mailo_template::{Data, Error, Functions, GoTemplate, Scratch};

#[cfg(feature = "url")]
pub use load::{LoadError, Loader};
#[cfg(feature = "s3")]
pub use s3::S3;

/// A parsed template for one of a message's two bodies.
pub struct Template {
    go: GoTemplate,
    html: bool,
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Template").field("html", &self.html).finish_non_exhaustive()
    }
}

impl Template {
    /// Parse a template: as HTML if [`mailo_html::is_html`] finds a tag
    /// such as `<html>`, `<div>`, `<p>` or `<h1>` near its start, else as
    /// text. Use [`html`](Self::html) or [`text`](Self::text) if you know
    /// which it is.
    pub fn parse(src: &str) -> Result<Template, Error> {
        Template::parse_with(src, &Functions::new())
    }

    /// [`parse`](Self::parse), with functions of your own.
    pub fn parse_with(src: &str, functions: &Functions) -> Result<Template, Error> {
        if mailo_html::is_html(src.as_bytes()) {
            Template::html_with(src, functions)
        } else {
            Template::text_with(src, functions)
        }
    }

    /// Parse a plain-text template.
    pub fn text(src: &str) -> Result<Template, Error> {
        Template::text_with(src, &Functions::new())
    }

    /// [`text`](Self::text), with functions of your own.
    pub fn text_with(src: &str, functions: &Functions) -> Result<Template, Error> {
        Ok(Template { go: GoTemplate::parse_text_with(src, functions)?, html: false })
    }

    /// Parse an HTML template. Data is escaped by where it ends up: in
    /// text, an attribute, a URL, a script or a style.
    pub fn html(src: &str) -> Result<Template, Error> {
        Template::html_with(src, &Functions::new())
    }

    /// [`html`](Self::html), with functions of your own. What they return
    /// is escaped like any other value.
    pub fn html_with(src: &str, functions: &Functions) -> Result<Template, Error> {
        Ok(Template { go: GoTemplate::parse_html_with(src, functions)?, html: true })
    }

    /// Whether it makes an HTML body.
    pub fn is_html(&self) -> bool {
        self.html
    }
}

/// The text and HTML bodies of a message, and the memory to render them.
#[derive(Debug, Default)]
pub struct Body {
    text: Vec<u8>,
    html: Vec<u8>,
    outlook: bool,
    out: Vec<u8>,
    copy: Vec<u8>,
    scratch: Scratch,
}

impl Body {
    /// Two empty bodies.
    pub fn new() -> Body {
        Body::default()
    }

    /// Rewrite HTML so that Outlook for Windows shows it properly; see
    /// [`mailo_html::to_outlook_html`].
    #[must_use]
    pub fn outlook(mut self) -> Self {
        self.outlook = true;
        self
    }

    /// Render `template` into the body it is for, replacing what was there
    /// and leaving the other one alone. Render a text template too to send
    /// both. If it fails, nothing changes.
    pub fn render(&mut self, template: &Template, data: &Data) -> Result<(), Error> {
        self.out.clear();
        template.go.execute(data, &mut self.out, &mut self.scratch)?;
        if !template.html {
            std::mem::swap(&mut self.out, &mut self.text);
        } else if self.outlook {
            self.html.clear();
            mailo_html::to_outlook_html_into(&self.out, &mut self.html, &mut self.copy);
        } else {
            std::mem::swap(&mut self.out, &mut self.html);
        }
        Ok(())
    }

    /// Parse `src` and render it once. To render it again, keep a
    /// [`Template`].
    pub fn set(&mut self, src: &str, data: &Data) -> Result<(), Error> {
        self.render(&Template::parse(src)?, data)
    }

    /// The plain-text body; empty if there is none.
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The HTML body; empty if there is none.
    pub fn html(&self) -> &[u8] {
        &self.html
    }

    /// Whether the HTML is made for Outlook: by [`outlook`](Self::outlook),
    /// or because it was written that way.
    pub fn is_outlook_compatible(&self) -> bool {
        self.outlook || mailo_html::is_outlook_compatible(&self.html)
    }

    /// Empty both bodies.
    pub fn clear(&mut self) {
        self.text.clear();
        self.html.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions() -> Result<(), Error> {
        let mut f = Functions::new();
        f.add("shout", |args| match args.first().map(AsRef::as_ref) {
            Some(Data::Str(s)) => Ok(Data::Str(format!("<{}>", s.to_uppercase()))),
            _ => Err("shout needs text".to_owned()),
        });
        let data = Data::from_json(r#"{"X": "a&b", "N": 1}"#)?;
        let mut b = Body::new();
        b.render(&Template::parse_with("{{shout .X}}", &f)?, &data)?;
        b.render(&Template::parse_with("<p>{{shout .X}}</p>", &f)?, &data)?;
        assert_eq!((b.text(), b.html()), (&b"<A&B>"[..], &b"<p>&lt;A&amp;B&gt;</p>"[..]));
        assert!(matches!(b.render(&Template::parse_with("{{shout .N}}", &f)?, &data), Err(Error::Render(_))));
        assert!(matches!(Template::parse("{{shout .X}}"), Err(Error::Parse(_))));
        Ok(())
    }

    #[test]
    fn bodies() -> Result<(), Error> {
        let data = Data::from_json(r#"{"X": "<i>1 & 2</i>"}"#)?;
        let mut b = Body::new();
        b.set("Plain {{.X}}", &data)?;
        assert_eq!((b.text(), b.html()), (&b"Plain <i>1 & 2</i>"[..], &b""[..]));
        b.set("<p>{{.X}}</p>", &data)?;
        assert_eq!(b.html(), b"<p>&lt;i&gt;1 &amp; 2&lt;/i&gt;</p>");
        assert!(!b.text().is_empty() && !b.is_outlook_compatible());

        // A failure changes nothing.
        assert!(matches!(b.set("<p>{{.X", &data), Err(Error::Parse(_))));
        assert!(matches!(b.set("<b>{{index .X 99}}</b>", &data), Err(Error::Render(_))));
        assert_eq!(b.html(), b"<p>&lt;i&gt;1 &amp; 2&lt;/i&gt;</p>");
        b.clear();
        assert!(b.text().is_empty() && b.html().is_empty());

        let mut b = Body::new().outlook();
        b.set("<html><head></head><body><p>{{.X}}</p></body></html>", &data)?;
        let plain = b"<html><head></head><body><p>&lt;i&gt;1 &amp; 2&lt;/i&gt;</p></body></html>";
        assert_eq!(b.html(), mailo_html::to_outlook_html(plain));
        assert!(b.is_outlook_compatible() && b.html() != plain);
        Ok(())
    }
}
