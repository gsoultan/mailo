//! A port of Go's text/template and html/template, as panmail's renderer
//! uses them: `template.New("tpl").Funcs(formatDate, inZone).Parse(src)`.

pub(crate) mod exec;
pub(crate) mod fmt;
pub(crate) mod html;
pub(crate) mod lex;
pub(crate) mod parse;
pub(crate) mod value;

pub(crate) use exec::Scratch;
use parse::List;

/// The functions a template can call: Go's builtins and panmail's two,
/// and in an HTML template the escapers html/template inserts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fun {
    And,
    Or,
    Not,
    Len,
    Index,
    Slice,
    Html,
    Js,
    UrlQuery,
    Print,
    Printf,
    Println,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Call,
    FormatDate,
    InZone,
    /// An html/template escaper, by its index in `html::ESCAPERS`.
    Esc(u8),
}

impl Fun {
    pub fn from_name(name: &str, html: bool) -> Option<Fun> {
        Some(match name {
            "and" => Fun::And,
            "or" => Fun::Or,
            "not" => Fun::Not,
            "len" => Fun::Len,
            "index" => Fun::Index,
            "slice" => Fun::Slice,
            "html" => Fun::Html,
            "js" => Fun::Js,
            "urlquery" => Fun::UrlQuery,
            "print" => Fun::Print,
            "printf" => Fun::Printf,
            "println" => Fun::Println,
            "eq" => Fun::Eq,
            "ne" => Fun::Ne,
            "lt" => Fun::Lt,
            "le" => Fun::Le,
            "gt" => Fun::Gt,
            "ge" => Fun::Ge,
            "call" => Fun::Call,
            "formatDate" => Fun::FormatDate,
            "inZone" => Fun::InZone,
            _ if html => return html::escaper_id(name).map(Fun::Esc),
            _ => return None,
        })
    }
}

/// A parsed Go template.
pub(crate) struct Template {
    pub src: Box<str>,
    /// The templates it defines, the top one first.
    pub trees: Vec<(String, List)>,
    /// Parsed as an html/template, and escaped.
    pub html: bool,
    /// Why html/template could not escape it (Go's Execute returns this).
    pub esc_err: Option<String>,
}

/// A parse failure (Go's message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParseError(pub String);

/// `texttemplate.New("tpl").Funcs(templateFuncs).Parse(src)`.
pub(crate) fn parse_text(src: &str) -> Result<Template, ParseError> {
    let set = parse::parse("tpl", src, &|n| Fun::from_name(n, false).is_some()).map_err(|e| ParseError(e.0))?;
    Ok(Template { src: Box::from(src), trees: set.trees, html: false, esc_err: None })
}

/// `htmltemplate.New("tpl").Funcs(templateFuncs).Parse(src)`. Go escapes
/// on the first execute; here it is done once, now.
pub(crate) fn parse_html(src: &str) -> Result<Template, ParseError> {
    let set = parse::parse("tpl", src, &|n| Fun::from_name(n, false).is_some()).map_err(|e| ParseError(e.0))?;
    let mut trees = set.trees;
    let esc_err = html::escape_template(src, &mut trees).err();
    Ok(Template { src: Box::from(src), trees, html: true, esc_err })
}
