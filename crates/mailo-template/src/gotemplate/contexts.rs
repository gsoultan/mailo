//! Where in a page a value lands, worked out by reading the text before it as
//! a browser would.

use core::fmt;

use super::text::{push, quote_bytes};

/// What the text at some point is part of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum State {
    Text,
    /// In a tag, before an attribute or the `>`.
    Tag,
    AttrName,
    AfterName,
    BeforeValue,
    HtmlComment,
    /// In a `<title>` or a `<textarea>`, where tags mean nothing.
    Rcdata,
    Attr,
    Url,
    Srcset,
    Js,
    JsDouble,
    JsSingle,
    JsTemplate,
    JsRegexp,
    JsBlockComment,
    JsLineComment,
    /// The comments that start with `<!--` and with `-->`.
    JsOpenComment,
    JsCloseComment,
    Css,
    CssDouble,
    CssSingle,
    CssDoubleUrl,
    CssSingleUrl,
    CssUrl,
    CssBlockComment,
    CssLineComment,
    /// After a `{{break}}` or `{{continue}}`; nothing gets here.
    Dead,
}

/// What ends the value of an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Delim {
    None,
    Double,
    Single,
    /// A blank or a `>`.
    Space,
}

/// How far a URL has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum UrlPart {
    None,
    BeforeQuery,
    Query,
    /// It depends on which branch was taken.
    Unknown,
}

/// What a `/` in a script would be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Slash {
    Regexp,
    Division,
    /// It depends on which branch was taken.
    Unknown,
}

/// What an attribute holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Attribute {
    Plain,
    /// Plain, but not one that a value may name.
    Reserved,
    Script,
    /// The `type` of a `<script>`.
    ScriptType,
    Style,
    Url,
    Srcset,
}

/// Elements whose content is not HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Element {
    None,
    Script,
    Style,
    Textarea,
    Title,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Context {
    pub state: State,
    pub delim: Delim,
    pub url: UrlPart,
    pub slash: Slash,
    pub attribute: Attribute,
    pub element: Element,
    /// How many `{` are open in each `${` of a script that has not ended.
    braces: Vec<u32>,
}

/// How deep `${` can nest.
const MAX_BRACES: usize = 100;

impl Context {
    pub const TEXT: Context = Context {
        state: State::Text,
        delim: Delim::None,
        url: UrlPart::None,
        slash: Slash::Regexp,
        attribute: Attribute::Plain,
        element: Element::None,
        braces: Vec::new(),
    };

    pub fn dead() -> Context {
        Context { state: State::Dead, ..Context::TEXT }
    }

    fn tag(&mut self, element: Element) {
        *self = Context { state: State::Tag, element, ..Context::TEXT };
    }

    /// Where a value starts that is printed here: it can be a name or an
    /// attribute without quotes, though no text says so.
    pub fn nudged(mut self) -> Context {
        match self.state {
            State::Tag => self.state = State::AttrName,
            State::BeforeValue => {
                self.value(Delim::Space);
                if self.attribute != Attribute::ScriptType {
                    self.attribute = Attribute::Plain;
                }
            }
            State::AfterName => {
                self.state = State::AttrName;
                self.attribute = Attribute::Plain;
            }
            _ => {}
        }
        self
    }

    /// Go into the value of the attribute.
    fn value(&mut self, delim: Delim) {
        self.delim = delim;
        self.state = match self.attribute {
            Attribute::Script => State::Js,
            Attribute::Style => State::Css,
            Attribute::Url => State::Url,
            Attribute::Srcset => State::Srcset,
            _ => State::Attr,
        };
    }

    /// The context after two branches, or `None` if what follows would mean
    /// something else after one than after the other.
    pub fn join(self, other: Context) -> Option<Context> {
        if self == other || other.state == State::Dead {
            return Some(self);
        }
        if self.state == State::Dead {
            return Some(other);
        }
        if (Context { url: other.url, ..self.clone() }) == other {
            return Some(Context { url: UrlPart::Unknown, ..self });
        }
        if (Context { slash: other.slash, ..self.clone() }) == other {
            return Some(Context { slash: Slash::Unknown, ..self });
        }
        let (a, b) = (self.clone().nudged(), other.clone().nudged());
        if a == self && b == other { None } else { a.join(b) }
    }

    /// Whether `</script>` or the like ends the element here.
    fn can_end_element(&self) -> bool {
        use State::*;
        self.delim == Delim::None
            && matches!(
                self.state,
                Rcdata
                    | Js
                    | Css
                    | CssDouble
                    | CssSingle
                    | CssDoubleUrl
                    | CssSingleUrl
                    | CssUrl
                    | CssBlockComment
                    | CssLineComment
            )
    }
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Text => "Text",
        State::Tag => "Tag",
        State::AttrName => "AttrName",
        State::AfterName => "AfterName",
        State::BeforeValue => "BeforeValue",
        State::HtmlComment => "HTMLCmt",
        State::Rcdata => "RCDATA",
        State::Attr => "Attr",
        State::Url => "URL",
        State::Srcset => "Srcset",
        State::Js => "JS",
        State::JsDouble => "JSDqStr",
        State::JsSingle => "JSSqStr",
        State::JsTemplate => "JSTmplLit",
        State::JsRegexp => "JSRegexp",
        State::JsBlockComment => "JSBlockCmt",
        State::JsLineComment => "JSLineCmt",
        State::JsOpenComment => "JSHTMLOpenCmt",
        State::JsCloseComment => "JSHTMLCloseCmt",
        State::Css => "CSS",
        State::CssDouble => "CSSDqStr",
        State::CssSingle => "CSSSqStr",
        State::CssDoubleUrl => "CSSDqURL",
        State::CssSingleUrl => "CSSSqURL",
        State::CssUrl => "CSSURL",
        State::CssBlockComment => "CSSBlockCmt",
        State::CssLineComment => "CSSLineCmt",
        State::Dead => "Dead",
    }
}

impl Context {
    /// The parts by name, each with whether it is what it is in plain text.
    fn parts(&self) -> [(&'static str, &'static str, bool); 6] {
        let delim = match self.delim {
            Delim::None => "None",
            Delim::Double => "DoubleQuote",
            Delim::Single => "SingleQuote",
            Delim::Space => "SpaceOrTagEnd",
        };
        let url = match self.url {
            UrlPart::None => "None",
            UrlPart::BeforeQuery => "PreQuery",
            UrlPart::Query => "QueryOrFrag",
            UrlPart::Unknown => "Unknown",
        };
        let slash = match self.slash {
            Slash::Regexp => "Regexp",
            Slash::Division => "DivOp",
            Slash::Unknown => "Unknown",
        };
        let attribute = match self.attribute {
            Attribute::Plain | Attribute::Reserved => "None",
            Attribute::Script => "Script",
            Attribute::ScriptType => "ScriptType",
            Attribute::Style => "Style",
            Attribute::Url => "URL",
            Attribute::Srcset => "Srcset",
        };
        let element = match self.element {
            Element::None => "None",
            Element::Script => "Script",
            Element::Style => "Style",
            Element::Textarea => "Textarea",
            Element::Title => "Title",
        };
        [
            ("state", state_name(self.state), self.state == State::Text),
            ("delim", delim, self.delim == Delim::None),
            ("urlPart", url, self.url == UrlPart::None),
            ("jsCtx", slash, self.slash == Slash::Regexp),
            ("attr", attribute, attribute == "None"),
            ("element", element, self.element == Element::None),
        ]
    }

    /// What a template is called when it is escaped for this context.
    pub fn label(&self, name: &[u8]) -> Vec<u8> {
        let mut label = name.to_vec();
        for (part, value, usual) in self.parts() {
            if !usual {
                label.extend_from_slice(if part == "state" { b"$htmltemplate_" } else { b"_" });
                label.extend_from_slice(part.as_bytes());
                label.extend_from_slice(value.as_bytes());
            }
        }
        label
    }
}

impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("{")?;
        for (part, value, _) in self.parts() {
            write!(f, "{part}{value} ")?;
        }
        f.write_str("<nil>}")
    }
}

/// What the attribute with a name, in lower case, holds.
pub(super) fn attribute(name: &[u8]) -> Attribute {
    let name = if let Some(rest) = name.strip_prefix(b"data-") {
        rest
    } else if let Some(colon) = name.iter().position(|b| *b == b':') {
        let (space, rest) = name.split_at(colon);
        if space == b"xmlns" {
            return Attribute::Url;
        }
        rest.get(1..).unwrap_or_default()
    } else {
        name
    };
    match name {
        b"action" | b"archive" | b"background" | b"cite" | b"classid" | b"codebase" | b"data" | b"formaction"
        | b"href" | b"icon" | b"longdesc" | b"manifest" | b"poster" | b"profile" | b"src" | b"usemap" | b"xmlns" => {
            Attribute::Url
        }
        b"srcset" => Attribute::Srcset,
        b"style" => Attribute::Style,
        b"accept-charset" | b"async" | b"challenge" | b"charset" | b"content" | b"crossorigin" | b"defer"
        | b"enctype" | b"form" | b"formenctype" | b"formmethod" | b"formnovalidate" | b"http-equiv" | b"keytype"
        | b"language" | b"method" | b"novalidate" | b"pattern" | b"rel" | b"sandbox" | b"srcdoc" | b"type"
        | b"value" => Attribute::Reserved,
        b"srclang" => Attribute::Plain,
        name if name.starts_with(b"on") => Attribute::Script,
        name if [&b"src"[..], b"uri", b"url"].iter().any(|part| find(name, 0, part).is_some()) => Attribute::Url,
        _ => Attribute::Plain,
    }
}

/// Whether a `<script>` of this type holds JavaScript, or data in its syntax.
fn is_script(kind: &[u8]) -> bool {
    let kind = kind.split(|b| *b == b';').next().unwrap_or_default().trim_ascii().to_ascii_lowercase();
    matches!(
        kind.as_slice(),
        b"application/ecmascript"
            | b"application/javascript"
            | b"application/json"
            | b"application/ld+json"
            | b"application/x-ecmascript"
            | b"application/x-javascript"
            | b"module"
            | b"text/ecmascript"
            | b"text/javascript"
            | b"text/javascript1.0"
            | b"text/javascript1.1"
            | b"text/javascript1.2"
            | b"text/javascript1.3"
            | b"text/javascript1.4"
            | b"text/javascript1.5"
            | b"text/jscript"
            | b"text/livescript"
            | b"text/x-ecmascript"
            | b"text/x-javascript"
    )
}

/// Where `wanted` is in the text, from `from` on.
fn find(text: &[u8], from: usize, wanted: &[u8]) -> Option<usize> {
    let rest = text.get(from..)?;
    rest.windows(wanted.len()).position(|part| part == wanted).map(|at| from + at)
}

fn find_any(text: &[u8], from: usize, wanted: impl Fn(u8) -> bool) -> Option<usize> {
    text.get(from..)?.iter().position(|b| wanted(*b)).map(|at| from + at)
}

fn starts(text: &[u8], at: usize, with: &[u8]) -> bool {
    text.get(at..).is_some_and(|rest| rest.starts_with(with))
}

fn starts_in_any_case(text: &[u8], at: usize, with: &[u8]) -> bool {
    text.get(at..).and_then(|rest| rest.get(..with.len())).is_some_and(|start| start.eq_ignore_ascii_case(with))
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
}

fn skip_blanks(text: &[u8], from: usize) -> usize {
    find_any(text, from, |b| !is_blank(b)).unwrap_or(text.len())
}

/// The rest of the text, as messages show it.
fn rest(text: &[u8], from: usize) -> String {
    let rest = text.get(from..).unwrap_or_default();
    // Of what is not UTF-8, or is cut, every byte is a character.
    let mut characters = (0..rest.len()).filter(|at| rest.get(*at).is_some_and(|b| *b & 0xc0 != 0x80));
    let end = characters.nth(32).unwrap_or(rest.len());
    quote_bytes(rest.get(..end).unwrap_or(rest))
}

/// How long the character is that starts here.
fn char_length(text: &[u8], at: usize) -> usize {
    match text.get(at) {
        Some(0xf0..) => 4,
        Some(0xe0..) => 3,
        Some(0xc0..) => 2,
        _ => 1,
    }
}

/// The length of a U+2028 or U+2029 here, which end lines in scripts.
fn js_separator(text: &[u8], at: usize) -> bool {
    starts(text, at, "\u{2028}".as_bytes()) || starts(text, at, "\u{2029}".as_bytes())
}

/// What a `/` is after this part of a script.
fn slash_after(text: &[u8], before: Slash) -> Slash {
    let mut text = text;
    loop {
        let known = [&b" "[..], b"\t", b"\n", b"\x0b", b"\x0c", b"\r", b"\xc2\xa0", b"\xef\xbb\xbf"];
        let ends = known.into_iter().chain(["\u{2028}".as_bytes(), "\u{2029}".as_bytes()]);
        match ends.into_iter().find_map(|blank| text.strip_suffix(blank)) {
            Some(rest) => text = rest,
            None => break,
        }
    }
    let Some((last, start)) = text.split_last() else { return before };
    match last {
        // `a++ / b`, but `a + /b/`.
        b'+' | b'-' => {
            let run = text.iter().rev().take_while(|b| *b == last).count();
            if run % 2 == 0 { Slash::Division } else { Slash::Regexp }
        }
        b'.' if start.last().is_some_and(u8::is_ascii_digit) => Slash::Division,
        b'.' | b',' | b'<' | b'>' | b'=' | b'*' | b'%' | b'&' | b'|' | b'^' | b'?' | b'!' | b'~' | b'(' | b'['
        | b':' | b';' | b'{' | b'}' | b'#' => Slash::Regexp,
        _ => {
            let is_word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$');
            let word = text.iter().rev().take_while(|b| is_word(b)).count();
            let word = text.get(text.len() - word..).unwrap_or_default();
            match word {
                b"break" | b"case" | b"continue" | b"delete" | b"do" | b"else" | b"finally" | b"in" | b"instanceof"
                | b"return" | b"throw" | b"try" | b"typeof" | b"void" => Slash::Regexp,
                _ => Slash::Division,
            }
        }
    }
}

/// The text of a node, as it will be printed: without comments, and with
/// what cannot be mistaken for a tag.
struct Rewrite<'t> {
    text: &'t [u8],
    out: Vec<u8>,
    copied: usize,
}

impl Rewrite<'_> {
    fn replace(&mut self, from: usize, to: usize, with: &[u8]) {
        self.out.extend_from_slice(self.text.get(self.copied..from).unwrap_or_default());
        self.out.extend_from_slice(with);
        self.copied = to;
    }

    /// Leave out the comment, or the part of it, that is here.
    fn comment(&mut self, kind: State, from: usize, to: usize) {
        let comment = self.text.get(from..to).unwrap_or_default();
        let lines = || {
            comment.iter().any(|b| matches!(b, b'\n' | b'\r')) || (0..comment.len()).any(|at| js_separator(comment, at))
        };
        let with: &[u8] = match kind {
            _ if comment.is_empty() => b"",
            State::JsBlockComment if lines() => b"\n",
            State::JsBlockComment | State::CssBlockComment => b" ",
            _ => b"",
        };
        self.replace(from, to, with);
    }
}

type Result<T> = core::result::Result<T, String>;

/// Read text from a context on. Returns the text to print instead of it, if
/// that is not the same.
pub(super) fn read(context: &mut Context, text: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut rewrite = Rewrite { text, out: Vec::new(), copied: 0 };
    // Where the element's end tag is, once that has been looked for.
    let mut end_tag: Option<usize> = None;
    let mut at = 0;
    while at < text.len() {
        if context.delim != Delim::None {
            at = attribute_value(context, text, at, &mut rewrite)?;
            continue;
        }
        let mut stop = text.len();
        if context.can_end_element() {
            if let Some(name) = end_tag_name(context.element) {
                if end_tag.is_none_or(|end| end < at) {
                    end_tag = Some(find_end_tag(text, at, name));
                }
                stop = end_tag.unwrap_or(stop);
                if stop == at {
                    context.tag(Element::None);
                    at += 2 + name.len();
                    continue;
                }
            }
        }
        at = step(context, text, at, stop, Some(&mut rewrite))?;
    }
    if rewrite.copied == 0 {
        return Ok(None);
    }
    rewrite.replace(text.len(), text.len(), b"");
    Ok(Some(rewrite.out))
}

fn end_tag_name(element: Element) -> Option<&'static [u8]> {
    match element {
        Element::None => None,
        Element::Script => Some(b"script"),
        Element::Style => Some(b"style"),
        Element::Textarea => Some(b"textarea"),
        Element::Title => Some(b"title"),
    }
}

/// Where the next `</name` is that ends an element, or the end of the text.
fn find_end_tag(text: &[u8], from: usize, name: &[u8]) -> usize {
    let mut at = from;
    while let Some(open) = find(text, at, b"</") {
        let after = open + 2 + name.len();
        let ends = text.get(after).is_some_and(|b| is_blank(*b) || matches!(b, b'/' | b'>'));
        if ends && starts_in_any_case(text, open + 2, name) {
            return open;
        }
        at = open + 2;
    }
    text.len()
}

/// Read a part of an attribute's value.
fn attribute_value(context: &mut Context, text: &[u8], at: usize, rewrite: &mut Rewrite<'_>) -> Result<usize> {
    let delim = context.delim;
    let end = find_any(text, at, |b| match delim {
        Delim::Double => b == b'"',
        Delim::Single => b == b'\'',
        _ => is_blank(b) || b == b'>',
    });
    let value = text.get(at..end.unwrap_or(text.len())).unwrap_or_default();
    if delim == Delim::Space {
        // Browsers take these as they are, but they show that a quote is
        // missing somewhere.
        let odd = value.iter().find(|b| matches!(b, b'"' | b'\'' | b'<' | b'=' | b'`'));
        if let Some(odd) = odd {
            return Err(format!("{} in unquoted attr: {}", quote_bytes(&[*odd]), quote_bytes(value)));
        }
    }
    if matches!(context.state, State::JsDouble | State::JsSingle | State::JsTemplate | State::JsRegexp) {
        for open in (0..value.len()).filter(|open| value.get(*open) == Some(&b'<')) {
            if ends_script(value, open) {
                rewrite.replace(at + open, at + open + 1, b"\\x3C");
            }
        }
    }
    let Some(end) = end else {
        let decoded = decode(value);
        let value = decoded.as_deref().unwrap_or(value);
        let mut inner = 0;
        while inner < value.len() {
            inner = step(context, value, inner, value.len(), None)?;
        }
        return Ok(text.len());
    };
    let element = match context.attribute {
        Attribute::ScriptType if !is_script(value) => Element::None,
        Attribute::ScriptType => Element::Script,
        _ => context.element,
    };
    context.tag(element);
    // The blank or `>` after a value without quotes is part of the tag.
    Ok(if delim == Delim::Space { end } else { end + 1 })
}

/// Read up to where the state changes, or `stop`. Returns where that is.
fn step(
    context: &mut Context,
    text: &[u8],
    at: usize,
    stop: usize,
    mut rewrite: Option<&mut Rewrite<'_>>,
) -> Result<usize> {
    let whole = text;
    let text = text.get(..stop).unwrap_or(text);
    match context.state {
        State::Text => {
            let mut at = at;
            while let Some(open) = find_any(text, at, |b| b == b'<') {
                if starts(text, open, b"<!--") {
                    context.state = State::HtmlComment;
                    if let Some(rewrite) = rewrite {
                        rewrite.replace(open, open + 4, b"");
                    }
                    return Ok(open + 4);
                }
                let closes = text.get(open + 1) == Some(&b'/');
                let name = open + 1 + usize::from(closes);
                let end = tag_name(text, name);
                if end > name {
                    let element = match text.get(name..end).unwrap_or_default() {
                        _ if closes => Element::None,
                        name if name.eq_ignore_ascii_case(b"script") => Element::Script,
                        name if name.eq_ignore_ascii_case(b"style") => Element::Style,
                        name if name.eq_ignore_ascii_case(b"textarea") => Element::Textarea,
                        name if name.eq_ignore_ascii_case(b"title") => Element::Title,
                        _ => Element::None,
                    };
                    context.tag(element);
                    return Ok(end);
                }
                if !starts_in_any_case(text, open, b"<!doctype") {
                    if let Some(rewrite) = &mut rewrite {
                        rewrite.replace(open, open + 1, b"&lt;");
                    }
                }
                at = open + 1;
            }
            Ok(text.len())
        }
        State::Tag => tag(context, text, at),
        State::AttrName => {
            let end = attribute_name(text, at, at)?;
            if end < text.len() {
                context.state = State::AfterName;
            }
            Ok(end)
        }
        State::AfterName => {
            let next = skip_blanks(text, at);
            match text.get(next) {
                None => {}
                Some(b'=') => {
                    context.state = State::BeforeValue;
                    return Ok(next + 1);
                }
                Some(_) => context.tag(context.element),
            }
            Ok(next)
        }
        State::BeforeValue => {
            let next = skip_blanks(text, at);
            let (delim, next) = match text.get(next) {
                None => return Ok(next),
                Some(b'"') => (Delim::Double, next + 1),
                Some(b'\'') => (Delim::Single, next + 1),
                Some(_) => (Delim::Space, next),
            };
            context.value(delim);
            Ok(next)
        }
        State::HtmlComment
        | State::JsBlockComment
        | State::CssBlockComment
        | State::JsLineComment
        | State::JsOpenComment
        | State::JsCloseComment
        | State::CssLineComment => Ok(comment(context, text, at, rewrite)),
        State::Rcdata => {
            if let Some(rewrite) = rewrite {
                let mut at = at;
                while let Some(open) = find_any(text, at, |b| b == b'<') {
                    rewrite.replace(open, open + 1, b"&lt;");
                    at = open + 1;
                }
            }
            Ok(text.len())
        }
        State::Attr | State::Dead => Ok(text.len()),
        State::Url | State::Srcset => {
            context.url = url_part(text.get(at..).unwrap_or_default(), context.url);
            Ok(text.len())
        }
        State::Js => js(context, whole, at, stop, rewrite),
        State::JsDouble | State::JsSingle | State::JsTemplate | State::JsRegexp => {
            js_literal(context, whole, at, rewrite)
        }
        State::Css => Ok(css(context, text, at, rewrite)),
        State::CssDouble | State::CssSingle | State::CssDoubleUrl | State::CssSingleUrl | State::CssUrl => {
            css_literal(context, text, at)
        }
    }
}

/// Where the name of a tag ends: `a`, `h1`, `svg:a`, `x-y`.
fn tag_name(text: &[u8], from: usize) -> usize {
    if !text.get(from).is_some_and(u8::is_ascii_alphabetic) {
        return from;
    }
    let mut at = from;
    loop {
        at = find_any(text, at, |b| !b.is_ascii_alphanumeric()).unwrap_or(text.len());
        let joins = matches!(text.get(at), Some(b':' | b'-'));
        if !joins || !text.get(at + 1).is_some_and(u8::is_ascii_alphanumeric) {
            return at;
        }
        at += 1;
    }
}

/// Where the name of an attribute ends. `shown` is where the part starts that
/// a message would have.
fn attribute_name(text: &[u8], from: usize, shown: usize) -> Result<usize> {
    let end = find_any(text, from, |b| is_blank(b) || matches!(b, b'=' | b'>' | b'"' | b'\'' | b'<'));
    match end.and_then(|end| text.get(end)) {
        Some(odd @ (b'"' | b'\'' | b'<')) => {
            Err(format!("{} in attribute name: {}", quote_bytes(&[*odd]), rest(text, shown)))
        }
        _ => Ok(end.unwrap_or(text.len())),
    }
}

fn tag(context: &mut Context, text: &[u8], at: usize) -> Result<usize> {
    let start = skip_blanks(text, at);
    match text.get(start) {
        None => return Ok(start),
        Some(b'>') => {
            *context = Context {
                state: match context.element {
                    Element::None => State::Text,
                    Element::Script => State::Js,
                    Element::Style => State::Css,
                    Element::Textarea | Element::Title => State::Rcdata,
                },
                element: context.element,
                ..Context::TEXT
            };
            return Ok(start + 1);
        }
        Some(_) => {}
    }
    let end = attribute_name(text, start, at)?;
    if end == start {
        return Err(format!(
            "expected space, attr name, or end of tag, but got {}",
            quote_bytes(text.get(start..).unwrap_or_default())
        ));
    }
    let name = text.get(start..end).unwrap_or_default().to_ascii_lowercase();
    // For a browser the `/` in `<a/href=x>` is not part of the name.
    let name = name.rsplit(|b| *b == b'/').next().unwrap_or_default();
    context.attribute = match attribute(name) {
        Attribute::Reserved if name == b"type" && context.element == Element::Script => Attribute::ScriptType,
        Attribute::Reserved => Attribute::Plain,
        attribute => attribute,
    };
    context.state = if end == text.len() { State::AttrName } else { State::AfterName };
    Ok(end)
}

/// Read a comment from inside it.
fn comment(context: &mut Context, text: &[u8], at: usize, rewrite: Option<&mut Rewrite<'_>>) -> usize {
    let kind = context.state;
    let block = |mark: &[u8]| find(text, at, mark).map(|end| end + mark.len());
    let (end, after) = match kind {
        State::HtmlComment => (block(b"-->"), State::Text),
        State::JsBlockComment => (block(b"*/"), State::Js),
        State::CssBlockComment => (block(b"*/"), State::Css),
        State::CssLineComment => (find_any(text, at, |b| matches!(b, b'\n' | b'\x0c' | b'\r')), State::Css),
        _ => {
            let ends = |at: usize| matches!(text.get(at), Some(b'\n' | b'\r')) || js_separator(text, at);
            ((at..text.len()).find(|at| ends(*at)), State::Js)
        }
    };
    if end.is_some() {
        context.state = after;
    }
    let end = end.unwrap_or(text.len());
    if let Some(rewrite) = rewrite {
        // The mark that starts it has been left out already, or is in
        // another node.
        rewrite.comment(kind, rewrite.copied.max(at).min(end), end);
    }
    end
}

/// Go into a comment that starts here with a mark of some length.
fn start_comment(
    context: &mut Context,
    kind: State,
    text: &[u8],
    at: usize,
    mark: usize,
    rewrite: Option<&mut Rewrite<'_>>,
) -> usize {
    context.state = kind;
    let Some(rewrite) = rewrite else { return at + mark };
    // Read it to its end, so that all of it is replaced at once.
    let end = comment(context, text, at + mark, None);
    rewrite.comment(kind, at, end);
    end
}

/// Read a script up to a string, comment, or the like. The script may end at
/// `stop`, but a comment or string that starts before that may go on.
fn js(context: &mut Context, whole: &[u8], at: usize, stop: usize, rewrite: Option<&mut Rewrite<'_>>) -> Result<usize> {
    let text = whole.get(..stop).unwrap_or(whole);
    let marks = |b| matches!(b, b'"' | b'\'' | b'`' | b'/' | b'{' | b'}' | b'<' | b'-' | b'#');
    let found = find_any(text, at, marks);
    let end = found.unwrap_or(text.len());
    context.slash = slash_after(text.get(at..end).unwrap_or_default(), context.slash);
    let mark = text.get(end..).unwrap_or_default();
    let literal = |context: &mut Context, state| {
        context.state = state;
        context.slash = Slash::Regexp;
    };
    match mark {
        [] => return Ok(end),
        [b'"', ..] => literal(context, State::JsDouble),
        [b'\'', ..] => literal(context, State::JsSingle),
        [b'`', ..] => literal(context, State::JsTemplate),
        [b'/', b'/', ..] => return Ok(start_comment(context, State::JsLineComment, whole, end, 2, rewrite)),
        [b'/', b'*', ..] => return Ok(start_comment(context, State::JsBlockComment, whole, end, 2, rewrite)),
        [b'/', ..] => match context.slash {
            Slash::Regexp => context.state = State::JsRegexp,
            Slash::Division => context.slash = Slash::Regexp,
            Slash::Unknown => {
                return Err(format!("'/' could start a division or regexp: {}", rest(text, end)));
            }
        },
        [b'<', b'!', b'-', b'-', ..] => {
            return Ok(start_comment(context, State::JsOpenComment, whole, end, 4, rewrite));
        }
        [b'-', b'-', b'>', ..] => return Ok(start_comment(context, State::JsCloseComment, whole, end, 3, rewrite)),
        [b'#', b'!', ..] => return Ok(start_comment(context, State::JsLineComment, whole, end, 2, rewrite)),
        [b'{', ..] => {
            if let Some(open) = context.braces.last_mut() {
                *open += 1;
            }
        }
        [b'}', ..] => match context.braces.last_mut() {
            Some(0) => {
                context.braces.pop();
                context.state = State::JsTemplate;
            }
            Some(open) => *open -= 1,
            None => {}
        },
        _ => {}
    }
    Ok(end + 1)
}

/// Whether a browser would end, or misread, a script at a `<` here, though it
/// is in a string.
fn ends_script(text: &[u8], at: usize) -> bool {
    let marks = [&b"</script"[..], b"<script", b"<!--"];
    marks.into_iter().any(|mark| starts_in_any_case(text, at, mark))
}

/// Read a string, regular expression or template literal of a script, from
/// inside it.
fn js_literal(context: &mut Context, text: &[u8], at: usize, mut rewrite: Option<&mut Rewrite<'_>>) -> Result<usize> {
    let start = at;
    let ends = match context.state {
        State::JsDouble => b'"',
        State::JsSingle => b'\'',
        State::JsTemplate => b'`',
        _ => b'/',
    };
    let is_regexp = context.state == State::JsRegexp;
    let mut in_set = false;
    let mut at = at;
    while let Some(b) = text.get(at) {
        match b {
            b'\\' if at + 1 == text.len() => {
                return Err(format!(
                    "unfinished escape sequence in JS string: {}",
                    quote_bytes(text.get(start..).unwrap_or_default())
                ));
            }
            b'\\' => {
                at += 1 + char_length(text, at + 1);
                continue;
            }
            b'[' if is_regexp => in_set = true,
            b']' if is_regexp => in_set = false,
            b'/' if at > start && starts_in_any_case(text, at - 1, b"</script") => {}
            b if *b == ends && !in_set => {
                context.state = State::Js;
                if ends != b'`' {
                    context.slash = Slash::Division;
                }
                return Ok(at + 1);
            }
            b'$' if ends == b'`' && text.get(at + 1) == Some(&b'{') => {
                if context.braces.len() >= MAX_BRACES {
                    return Err("template literals nest too deeply".to_owned());
                }
                context.braces.push(0);
                context.state = State::Js;
                context.slash = Slash::Regexp;
                return Ok(at + 2);
            }
            b'<' if ends_script(text, at) => {
                if let Some(rewrite) = &mut rewrite {
                    rewrite.replace(at, at + 1, b"\\x3C");
                }
            }
            _ => {}
        }
        at += 1;
    }
    if in_set {
        let shown = quote_bytes(text.get(start..).unwrap_or_default());
        return Err(format!("unfinished JS regexp charset: {shown}"));
    }
    Ok(text.len())
}

/// Read a style sheet up to a string, URL or comment.
fn css(context: &mut Context, text: &[u8], at: usize, rewrite: Option<&mut Rewrite<'_>>) -> usize {
    let mut from = at;
    while let Some(mark) = find_any(text, from, |b| matches!(b, b'(' | b'"' | b'\'' | b'/')) {
        let next = text.get(mark + 1);
        match text.get(mark) {
            Some(b'"') => context.state = State::CssDouble,
            Some(b'\'') => context.state = State::CssSingle,
            Some(b'/') if next == Some(&b'/') => {
                return start_comment(context, State::CssLineComment, text, mark, 2, rewrite);
            }
            Some(b'/') if next == Some(&b'*') => {
                return start_comment(context, State::CssBlockComment, text, mark, 2, rewrite);
            }
            Some(b'(') if ends_with_url(text.get(at..mark).unwrap_or_default()) => {
                let start = skip_blanks(text, mark + 1);
                let (state, start) = match text.get(start) {
                    Some(b'"') => (State::CssDoubleUrl, start + 1),
                    Some(b'\'') => (State::CssSingleUrl, start + 1),
                    _ => (State::CssUrl, start),
                };
                context.state = state;
                return start;
            }
            _ => {
                from = mark + 1;
                continue;
            }
        }
        return mark + 1;
    }
    text.len()
}

/// Whether the word before a `(` is `url`.
fn ends_with_url(text: &[u8]) -> bool {
    let blanks = text.iter().rev().take_while(|b| is_blank(**b)).count();
    let text = text.get(..text.len() - blanks).unwrap_or_default();
    let Some(start) = text.len().checked_sub(3) else { return false };
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | 0x80..);
    starts_in_any_case(text, start, b"url") && !text.get(..start).and_then(<[u8]>::last).is_some_and(is_word)
}

/// Read a string or URL of a style sheet, from inside it.
fn css_literal(context: &mut Context, text: &[u8], at: usize) -> Result<usize> {
    let state = context.state;
    let ends = |b: u8| match state {
        State::CssDouble | State::CssDoubleUrl => b == b'"',
        State::CssSingle | State::CssSingleUrl => b == b'\'',
        _ => is_blank(b) || b == b')',
    };
    let start = at;
    let mut at = at;
    while let Some(b) = text.get(at) {
        if *b == b'\\' {
            if at + 1 == text.len() {
                let shown = quote_bytes(text.get(start..).unwrap_or_default());
                return Err(format!("unfinished escape sequence in CSS string: {shown}"));
            }
            at += 1 + char_length(text, at + 1);
        } else if ends(*b) {
            context.state = State::Css;
            context.url = UrlPart::None;
            return Ok(at + 1);
        } else {
            at += 1;
        }
    }
    let text = text.get(start..).unwrap_or_default();
    // An escaped blank is a blank, for whoever reads the URL.
    let escapes = text.contains(&b'\\') && context.url == UrlPart::None;
    context.url = match url_part(text, context.url) {
        UrlPart::BeforeQuery if escapes && is_blank_css(text) => UrlPart::None,
        part => part,
    };
    Ok(start + text.len())
}

/// Whether text of a style sheet is nothing but blanks, some of them escaped.
fn is_blank_css(text: &[u8]) -> bool {
    let mut at = 0;
    while let Some(b) = text.get(at) {
        at += 1;
        if *b != b'\\' {
            if !is_blank(*b) {
                return false;
            }
            continue;
        }
        let digits = text.iter().skip(at).take(6).take_while(|b| b.is_ascii_hexdigit()).count();
        if digits == 0 {
            // The character after it stands for itself.
            continue;
        }
        let code = text.get(at..at + digits).and_then(|digits| core::str::from_utf8(digits).ok());
        let code = code.and_then(|digits| u32::from_str_radix(digits, 16).ok());
        if !matches!(code, Some(0x20 | 0x9 | 0xa | 0xc | 0xd)) {
            return false;
        }
        at += digits;
        at += usize::from(text.get(at).is_some_and(|b| is_blank(*b)));
    }
    true
}

/// How far a URL has got after some more of it.
fn url_part(text: &[u8], before: UrlPart) -> UrlPart {
    if text.iter().any(|b| matches!(b, b'?' | b'#')) {
        UrlPart::Query
    } else if before == UrlPart::None && !text.iter().all(|b| is_blank(*b)) {
        UrlPart::BeforeQuery
    } else {
        before
    }
}

/// Text of an attribute with its character references replaced, if it has
/// any. Of those with names, only what can matter here is known.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if !text.contains(&b'&') {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(b) = text.get(at) {
        let after = text.get(at + 1..).unwrap_or_default();
        match if *b == b'&' { reference(after) } else { None } {
            Some((c, length)) => {
                push(c, &mut out);
                at += 1 + length;
            }
            None => {
                out.push(*b);
                at += 1;
            }
        }
    }
    Some(out)
}

/// The character that a reference stands for, and how long it is after the
/// `&`.
fn reference(text: &[u8]) -> Option<(char, usize)> {
    if let Some(digits) = text.strip_prefix(b"#") {
        let (digits, base, before) = match digits {
            [b'x' | b'X', rest @ ..] => (rest, 16, 2),
            digits => (digits, 10, 1),
        };
        let mut code = 0u32;
        let mut length = 0;
        for digit in digits.iter().map_while(|b| char::from(*b).to_digit(base)) {
            code = code.saturating_mul(base).saturating_add(digit);
            length += 1;
        }
        if length == 0 {
            return None;
        }
        let semicolon = usize::from(digits.get(length) == Some(&b';'));
        if before + length + semicolon <= 2 {
            return None;
        }
        let c = if code == 0 { None } else { char::from_u32(code) };
        return Some((c.unwrap_or(char::REPLACEMENT_CHARACTER), before + length + semicolon));
    }
    let length = text.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
    let name = text.get(..length).unwrap_or_default();
    if text.get(length) == Some(&b';') {
        if let Some(c) = named(name) {
            return Some((c, length + 1));
        }
    }
    // A few can do without the `;`.
    let old = [(&b"amp"[..], '&'), (b"AMP", '&'), (b"lt", '<'), (b"LT", '<'), (b"gt", '>'), (b"GT", '>')];
    let more = [(&b"quot"[..], '"'), (b"QUOT", '"'), (b"nbsp", '\u{a0}')];
    let found = old.into_iter().chain(more).find(|(known, _)| name.starts_with(known));
    found.map(|(known, c)| (c, known.len()))
}

fn named(name: &[u8]) -> Option<char> {
    Some(match name {
        b"Tab" => '\t',
        b"NewLine" => '\n',
        b"excl" => '!',
        b"quot" | b"QUOT" => '"',
        b"num" => '#',
        b"dollar" => '$',
        b"percnt" => '%',
        b"amp" | b"AMP" => '&',
        b"apos" => '\'',
        b"lpar" => '(',
        b"rpar" => ')',
        b"ast" | b"midast" => '*',
        b"plus" => '+',
        b"comma" => ',',
        b"period" => '.',
        b"sol" => '/',
        b"colon" => ':',
        b"semi" => ';',
        b"lt" | b"LT" => '<',
        b"equals" => '=',
        b"gt" | b"GT" => '>',
        b"quest" => '?',
        b"commat" => '@',
        b"lsqb" | b"lbrack" => '[',
        b"bsol" => '\\',
        b"rsqb" | b"rbrack" => ']',
        b"Hat" => '^',
        b"lowbar" | b"UnderBar" => '_',
        b"grave" | b"DiacriticalGrave" => '`',
        b"lcub" | b"lbrace" => '{',
        b"verbar" | b"vert" | b"VerticalLine" => '|',
        b"rcub" | b"rbrace" => '}',
        b"nbsp" | b"NonBreakingSpace" => '\u{a0}',
        _ => return None,
    })
}
