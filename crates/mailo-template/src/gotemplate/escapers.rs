//! Functions that make text safe for one kind of place in a page.

use core::fmt::Write as _;

use super::contexts::{Attribute, attribute};
use super::printf::Printer;
use super::text::push;
use super::value::{Shape, month_name, sort_members, weekday_name, write_rfc3339};
use crate::number::{Decimal, Text, not_finite, write_int};
use crate::quote::printable;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Escaper {
    /// For text, for text in which tags mean nothing, and for attributes
    /// with quotes. They do the same, but messages tell them apart.
    Html,
    Rcdata,
    Attribute,
    /// For attributes without quotes.
    Unquoted,
    /// Comments are for people who read the source; nothing goes in them.
    Comment,
    /// For names of attributes and tags.
    Name,
    /// For URLs that are whole, and for a part that is the value of a query.
    UrlNormalizer,
    UrlPart,
    /// Lets no protocol through that could run a script.
    UrlFilter,
    Srcset,
    CssString,
    CssValue,
    JsValue,
    JsString,
    JsTemplate,
    JsRegexp,
    /// `html` and `urlquery`, written in the template.
    OwnHtml,
    OwnUrlQuery,
}

/// Go prints these instead of what it does not trust.
const UNSAFE: &[u8] = b"ZgotmplZ";
const UNSAFE_URL: &[u8] = b"#ZgotmplZ";

impl Escaper {
    /// How messages show it.
    pub fn name(self) -> &'static str {
        match self {
            Escaper::Html => "_html_template_htmlescaper",
            Escaper::Rcdata => "_html_template_rcdataescaper",
            Escaper::Attribute => "_html_template_attrescaper",
            Escaper::Unquoted => "_html_template_nospaceescaper",
            Escaper::Comment => "_html_template_commentescaper",
            Escaper::Name => "_html_template_htmlnamefilter",
            Escaper::UrlNormalizer => "_html_template_urlnormalizer",
            Escaper::UrlPart => "_html_template_urlescaper",
            Escaper::UrlFilter => "_html_template_urlfilter",
            Escaper::Srcset => "_html_template_srcsetescaper",
            Escaper::CssString => "_html_template_cssescaper",
            Escaper::CssValue => "_html_template_cssvaluefilter",
            Escaper::JsValue => "_html_template_jsvalescaper",
            Escaper::JsString => "_html_template_jsstrescaper",
            Escaper::JsTemplate => "_html_template_jstmpllitescaper",
            Escaper::JsRegexp => "_html_template_jsregexpescaper",
            Escaper::OwnHtml => "html",
            Escaper::OwnUrlQuery => "urlquery",
        }
    }

    fn write(self, text: &[u8], out: &mut Vec<u8>, printer: &mut Printer) {
        match self {
            Escaper::Html | Escaper::Rcdata | Escaper::Attribute => replace(text, &HTML, out),
            Escaper::Unquoted => unquoted(text, out),
            Escaper::Comment => {}
            Escaper::Name => name(text, out),
            Escaper::UrlNormalizer => url(text, true, out),
            Escaper::UrlPart => url(text, false, out),
            Escaper::UrlFilter => out.extend_from_slice(if is_safe_url(text) { text } else { UNSAFE_URL }),
            Escaper::Srcset => srcset(text, out),
            Escaper::CssString => css_string(text, out),
            Escaper::CssValue => css_value(text, out),
            Escaper::JsValue => js_value(Shape::Str(text), out, printer),
            Escaper::JsString => js_string(text, &JS_STRING, out),
            Escaper::JsTemplate => js_string(text, &JS_TEMPLATE, out),
            Escaper::JsRegexp if text.is_empty() => out.extend_from_slice(b"(?:)"),
            Escaper::JsRegexp => js_string(text, &JS_REGEXP, out),
            Escaper::OwnHtml => html(text, out),
            Escaper::OwnUrlQuery => url_query(text, out),
        }
    }
}

/// Print a value through escapers, one after the other.
pub(super) fn print(
    first: Escaper,
    rest: &[Option<Escaper>],
    shape: Shape<'_>,
    out: &mut Vec<u8>,
    printer: &mut Printer,
) {
    let mut rest = rest.iter().flatten().peekable();
    let is_js = first == Escaper::JsValue;
    if rest.peek().is_none() {
        // Most places need one escaper, and most values are strings.
        match shape {
            Shape::Str(text) => return first.write(text, out, printer),
            shape if is_js => return js_value(shape, out, printer),
            _ => {}
        }
    }
    let mut from = core::mem::take(&mut printer.out);
    let mut to = core::mem::take(&mut printer.spare);
    from.clear();
    let mut next = Some(first);
    match shape {
        shape if is_js => {
            js_value(shape, &mut from, printer);
            next = rest.next().copied();
        }
        Shape::Str(text) => {
            first.write(text, &mut from, printer);
            next = rest.next().copied();
        }
        Shape::Nil if matches!(first, Escaper::OwnHtml | Escaper::OwnUrlQuery) => {
            from.extend_from_slice(b"<no value>");
        }
        Shape::Nil => {}
        shape => {
            core::mem::swap(&mut from, &mut printer.out);
            printer.show(shape);
            core::mem::swap(&mut from, &mut printer.out);
        }
    }
    while let Some(escaper) = next {
        next = rest.next().copied();
        if next.is_none() {
            escaper.write(&from, out, printer);
            break;
        }
        to.clear();
        escaper.write(&from, &mut to, printer);
        core::mem::swap(&mut from, &mut to);
    }
    printer.out = from;
    printer.spare = to;
}

/// What each byte becomes; empty for those that stay.
type Table = [&'static str; 256];

const fn table(changes: &[(u8, &'static str)]) -> Table {
    let mut table = [""; 256];
    with(&mut table, changes);
    table
}

const fn with(table: &mut Table, changes: &[(u8, &'static str)]) {
    let mut left = changes;
    while let [(byte, text), rest @ ..] = left {
        // A byte is always an index into 256.
        #[allow(clippy::indexing_slicing)]
        {
            table[*byte as usize] = text;
        }
        left = rest;
    }
}

const HTML_CHANGES: [(u8, &str); 7] = [
    (0, "\u{fffd}"),
    (b'"', "&#34;"),
    (b'&', "&amp;"),
    (b'\'', "&#39;"),
    (b'+', "&#43;"),
    (b'<', "&lt;"),
    (b'>', "&gt;"),
];
static HTML: Table = table(&HTML_CHANGES);

static HTML_UNQUOTED: Table = {
    let mut table = table(&HTML_CHANGES);
    let more = [
        (0, "&#xfffd;"),
        (b'\t', "&#9;"),
        (b'\n', "&#10;"),
        (0x0b, "&#11;"),
        (0x0c, "&#12;"),
        (b'\r', "&#13;"),
        (b' ', "&#32;"),
        (b'=', "&#61;"),
        (b'`', "&#96;"),
    ];
    with(&mut table, &more);
    table
};

/// `html` keeps `+`, as `text/template` does.
static HTML_FUNCTION: Table = {
    let mut table = table(&HTML_CHANGES);
    with(&mut table, &[(b'+', "")]);
    table
};

const JS_CONTROLS: [(u8, &str); 32] = [
    (0x00, "\\u0000"),
    (0x01, "\\u0001"),
    (0x02, "\\u0002"),
    (0x03, "\\u0003"),
    (0x04, "\\u0004"),
    (0x05, "\\u0005"),
    (0x06, "\\u0006"),
    (0x07, "\\u0007"),
    (0x08, "\\u0008"),
    (0x09, "\\t"),
    (0x0a, "\\n"),
    (0x0b, "\\u000b"),
    (0x0c, "\\f"),
    (0x0d, "\\r"),
    (0x0e, "\\u000e"),
    (0x0f, "\\u000f"),
    (0x10, "\\u0010"),
    (0x11, "\\u0011"),
    (0x12, "\\u0012"),
    (0x13, "\\u0013"),
    (0x14, "\\u0014"),
    (0x15, "\\u0015"),
    (0x16, "\\u0016"),
    (0x17, "\\u0017"),
    (0x18, "\\u0018"),
    (0x19, "\\u0019"),
    (0x1a, "\\u001a"),
    (0x1b, "\\u001b"),
    (0x1c, "\\u001c"),
    (0x1d, "\\u001d"),
    (0x1e, "\\u001e"),
    (0x1f, "\\u001f"),
];
const JS_MARKS: [(u8, &str); 8] = [
    (b'"', "\\u0022"),
    (b'&', "\\u0026"),
    (b'\'', "\\u0027"),
    (b'+', "\\u002b"),
    (b'/', "\\/"),
    (b'<', "\\u003c"),
    (b'>', "\\u003e"),
    (b'\\', "\\\\"),
];

const fn js_table(changes: &[(u8, &'static str)]) -> Table {
    let mut table = table(&JS_CONTROLS);
    with(&mut table, &JS_MARKS);
    with(&mut table, changes);
    table
}

static JS_STRING: Table = js_table(&[(b'`', "\\u0060")]);
static JS_TEMPLATE: Table = js_table(&[(b'`', "\\u0060"), (b'$', "\\u0024"), (b'{', "\\u007b"), (b'}', "\\u007d")]);
static JS_REGEXP: Table = js_table(&[
    (b'$', "\\$"),
    (b'(', "\\("),
    (b')', "\\)"),
    (b'*', "\\*"),
    (b'-', "\\-"),
    (b'.', "\\."),
    (b'?', "\\?"),
    (b'[', "\\["),
    (b']', "\\]"),
    (b'^', "\\^"),
    (b'{', "\\{"),
    (b'|', "\\|"),
    (b'}', "\\}"),
]);
/// In JSON, `\b` has a short form too, and quotes and slashes are other ones.
static JSON: Table = {
    let mut table = table(&JS_CONTROLS);
    let more = [(8, "\\b"), (b'"', "\\\""), (b'\\', "\\\\"), (b'<', "\\u003c"), (b'>', "\\u003e"), (b'&', "\\u0026")];
    with(&mut table, &more);
    table
};

fn change(table: &Table, byte: u8) -> &'static str {
    table.get(usize::from(byte)).copied().unwrap_or_default()
}

/// Copy `text`, with the changes that the table has.
fn replace(text: &[u8], table: &Table, out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some(at) = rest.iter().position(|byte| !change(table, *byte).is_empty()) {
        let Some((same, [byte, after @ ..])) = rest.split_at_checked(at) else { break };
        out.extend_from_slice(same);
        out.extend_from_slice(change(table, *byte).as_bytes());
        rest = after;
    }
    out.extend_from_slice(rest);
}

/// The function `html`.
pub(super) fn html(text: &[u8], out: &mut Vec<u8>) {
    replace(text, &HTML_FUNCTION, out);
}

fn unquoted(text: &[u8], out: &mut Vec<u8>) {
    if text.is_empty() {
        // Nothing at all would make the next attribute the value.
        return out.extend_from_slice(UNSAFE);
    }
    if text.is_ascii() {
        return replace(text, &HTML_UNQUOTED, out);
    }
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{ffff}' => {
                    let _ = write!(Text(out), "&#x{:x};", u32::from(c));
                }
                c => match u8::try_from(c).ok().filter(u8::is_ascii).map(|byte| change(&HTML_UNQUOTED, byte)) {
                    Some(text) if !text.is_empty() => out.extend_from_slice(text.as_bytes()),
                    _ => push(c, out),
                },
            }
        }
        for _ in chunk.invalid() {
            out.extend_from_slice(b"&#xfffd;");
        }
    }
}

/// A name for an attribute that does nothing on its own.
fn name(text: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend(text.iter().map(u8::to_ascii_lowercase));
    let name = out.get(start..).unwrap_or_default();
    let plain = !name.is_empty() && name.iter().all(u8::is_ascii_alphanumeric) && attribute(name) == Attribute::Plain;
    if !plain {
        out.truncate(start);
        out.extend_from_slice(UNSAFE);
    }
}

fn hex(byte: u8, digits: &[u8; 16]) -> [u8; 2] {
    [byte >> 4, byte & 15].map(|digit| digits.get(usize::from(digit)).copied().unwrap_or(b'0'))
}

/// `whole` keeps what has a meaning in a URL, and escapes that are there.
fn url(text: &[u8], whole: bool, out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some((byte, after)) = rest.split_first() {
        let keep = match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => true,
            b'!' | b'#' | b'$' | b'&' | b'*' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' | b'[' | b']' => {
                whole
            }
            b'%' => whole && matches!(after, [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()),
            _ => false,
        };
        if keep {
            out.push(*byte);
        } else {
            out.push(b'%');
            out.extend_from_slice(&hex(*byte, b"0123456789abcdef"));
        }
        rest = after;
    }
}

/// The function `urlquery`.
pub(super) fn url_query(text: &[u8], out: &mut Vec<u8>) {
    for byte in text {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(*byte),
            b' ' => out.push(b'+'),
            _ => {
                out.push(b'%');
                out.extend_from_slice(&hex(*byte, b"0123456789ABCDEF"));
            }
        }
    }
}

fn is_safe_url(url: &[u8]) -> bool {
    let Some(end) = url.iter().position(|b| *b == b':') else { return true };
    let protocol = url.get(..end).unwrap_or_default();
    protocol.contains(&b'/')
        || [&b"http"[..], b"https", b"mailto"].iter().any(|safe| protocol.eq_ignore_ascii_case(safe))
}

fn is_html_space(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0c | b'\r')
}

/// URLs with sizes, and commas between them.
fn srcset(text: &[u8], out: &mut Vec<u8>) {
    for (index, image) in text.split(|b| *b == b',').enumerate() {
        if index > 0 {
            out.push(b',');
        }
        let blank = image.iter().take_while(|b| is_html_space(b)).count();
        let (blank, image) = image.split_at_checked(blank).unwrap_or_default();
        let end = image.iter().position(is_html_space).unwrap_or(image.len());
        let (address, size) = image.split_at_checked(end).unwrap_or_default();
        if is_safe_url(address) && size.iter().all(|b| is_html_space(b) || b.is_ascii_alphanumeric()) {
            out.extend_from_slice(blank);
            url(address, true, out);
            out.extend_from_slice(size);
        } else {
            out.extend_from_slice(UNSAFE_URL);
        }
    }
}

fn is_css_space(byte: u8) -> bool {
    is_html_space(&byte)
}

fn css_string(text: &[u8], out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some((byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            0 | b'\t' | b'\n' | 0x0c | b'\r' | b'"' | b'&' | b'\'' | b'(' | b')' | b'+' | b'/' | b':' | b';' | b'<'
            | b'>' | b'{' | b'}' => {
                let _ = write!(Text(out), "\\{byte:x}");
                // What follows could look like more of the number.
                if after.first().is_none_or(|next| next.is_ascii_hexdigit() || is_css_space(*next)) {
                    out.push(b' ');
                }
            }
            b'\\' => out.extend_from_slice(b"\\\\"),
            byte => out.push(*byte),
        }
    }
}

/// CSS without its escapes.
fn css_decoded(text: &[u8], out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some(at) = rest.iter().position(|b| *b == b'\\') {
        let Some((same, [_, after @ ..])) = rest.split_at_checked(at) else { break };
        out.extend_from_slice(same);
        rest = after;
        let (mut code, mut digits) = (0, 0);
        for byte in after.iter().take(6) {
            let Some(digit) = char::from(*byte).to_digit(16) else { break };
            if code * 16 + digit > 0x10_ffff {
                break;
            }
            code = code * 16 + digit;
            digits += 1;
        }
        if digits > 0 {
            push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER), out);
            rest = after.get(digits..).unwrap_or_default();
            rest = match rest {
                [b'\r', b'\n', rest @ ..] => rest,
                [space, rest @ ..] if is_css_space(*space) => rest,
                rest => rest,
            };
        } else if let Some((byte, after)) = after.split_first() {
            out.push(*byte);
            rest = after;
        }
    }
    out.extend_from_slice(rest);
}

/// Numbers, colors, names and the like, but nothing that could end the value
/// or run a script.
fn css_value(text: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    css_decoded(text, out);
    let value = out.get(start..).unwrap_or_default();
    let marks = |b: &u8| {
        matches!(
            b,
            0 | b'"'
                | b'\''
                | b'('
                | b')'
                | b'/'
                | b';'
                | b'<'
                | b'>'
                | b'@'
                | b'['
                | b'\\'
                | b']'
                | b'`'
                | b'{'
                | b'}'
        )
    };
    let comment = value.windows(2).any(|two| two == b"--");
    let letters = || value.iter().filter(|b| is_css_word(**b)).map(u8::to_ascii_lowercase);
    if value.iter().any(marks) || comment || has(letters(), b"expression") || has(letters(), b"mozbinding") {
        out.truncate(start);
        out.extend_from_slice(UNSAFE);
    }
}

fn is_css_word(byte: u8) -> bool {
    byte.is_ascii_alphabetic()
}

/// Whether `word` is somewhere in `text`.
fn has(text: impl Iterator<Item = u8> + Clone, word: &[u8]) -> bool {
    let mut from = text;
    loop {
        if word.iter().copied().eq(from.clone().take(word.len())) {
            return true;
        }
        if from.next().is_none() {
            return false;
        }
    }
}

/// For the inside of a string, with U+2028 and U+2029, which end lines in
/// JavaScript, escaped too.
fn js_string(text: &[u8], table: &Table, out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some(at) = rest.windows(3).position(|three| matches!(three, [0xe2, 0x80, 0xa8 | 0xa9])) {
        let Some((before, [_, _, last, after @ ..])) = rest.split_at_checked(at) else { break };
        replace(before, table, out);
        out.extend_from_slice(if *last == 0xa8 { b"\\u2028" } else { b"\\u2029" });
        rest = after;
    }
    replace(rest, table, out);
}

/// The function `js`.
pub(super) fn js(text: &[u8], out: &mut Vec<u8>) {
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' | '\'' | '"' => {
                    out.push(b'\\');
                    push(c, out);
                }
                '<' | '>' | '&' | '=' | '\0'..='\x1f' => {
                    let _ = write!(Text(out), "\\u{:04X}", u32::from(c));
                }
                c if c.is_ascii() || printable(c) => push(c, out),
                c => {
                    let _ = write!(Text(out), "\\u{:04X}", u32::from(c));
                }
            }
        }
        for _ in chunk.invalid() {
            push(char::REPLACEMENT_CHARACTER, out);
        }
    }
}

/// A value as JavaScript source.
fn js_value(shape: Shape<'_>, out: &mut Vec<u8>, printer: &mut Printer) {
    let start = out.len();
    let bare = matches!(
        shape,
        Shape::Nil | Shape::Bool(_) | Shape::Int(_) | Shape::Byte(_) | Shape::Float(_) | Shape::Complex(..)
    );
    let limit = printer.limit.saturating_add(start);
    // What is before or after it could be a word, too.
    if bare {
        out.push(b' ');
    }
    let bad = match shape {
        Shape::Complex(..) => Some("type: complex128"),
        Shape::Float(value) => not_finite(value).map(|name| match name {
            "+Inf" => "value: +Inf",
            "-Inf" => "value: -Inf",
            _ => "value: NaN",
        }),
        _ => None,
    };
    match (bad, shape) {
        (Some(bad), _) => {
            let _ = write!(Text(out), "/* json: unsupported {bad} */null");
        }
        (_, Shape::Month(month)) => json_string(month_name(month).as_bytes(), out),
        (_, Shape::Weekday(day)) => json_string(weekday_name(day).as_bytes(), out),
        (_, Shape::Time(time)) => {
            out.push(b'"');
            write_rfc3339(time, out);
            out.push(b'"');
        }
        _ => json(shape, 0, limit, out, printer),
    }
    if bare {
        out.push(b' ');
    }
}

fn json_string(text: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    for chunk in text.utf8_chunks() {
        js_string(chunk.valid().as_bytes(), &JSON, out);
        for _ in chunk.invalid() {
            out.extend_from_slice(b"\\ufffd");
        }
    }
    out.push(b'"');
}

fn json(shape: Shape<'_>, depth: usize, limit: usize, out: &mut Vec<u8>, printer: &mut Printer) {
    if depth > super::printf::MAX_DATA_DEPTH {
        printer.failed = Some(super::printf::TOO_DEEP);
    }
    if out.len() > limit && printer.failed.is_none() {
        printer.failed = Some(super::run::TOO_MUCH);
    }
    if printer.failed.is_some() {
        return;
    }
    match shape {
        Shape::Bool(value) => out.extend_from_slice(if value { b"true" } else { b"false" }),
        Shape::Int(value) => write_int(value, out),
        Shape::Byte(value) => write_int(value.into(), out),
        Shape::Float(value) => json_number(value, out),
        Shape::Str(value) => json_string(value, out),
        Shape::List(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                json(Shape::from(item), depth + 1, limit, out, printer);
            }
            out.push(b']');
        }
        Shape::Map(members) => {
            out.push(b'{');
            let sorted = sort_members(members, &mut printer.order);
            for at in sorted.clone() {
                let member = printer.order.get(at).and_then(|index| members.get(*index as usize));
                let Some((name, value)) = member else { break };
                if at > sorted.start {
                    out.push(b',');
                }
                json_string(name.as_bytes(), out);
                out.push(b':');
                json(Shape::from(value), depth + 1, limit, out, printer);
            }
            printer.order.truncate(sorted.start);
            out.push(b'}');
        }
        _ => out.extend_from_slice(b"null"),
    }
}

fn json_number(value: f64, out: &mut Vec<u8>) {
    if not_finite(value).is_some() {
        // Only inside of other values, which Go then cannot write at all.
        return out.extend_from_slice(b"null");
    }
    let size = value.abs();
    if size != 0.0 && !(1e-6..1e21).contains(&size) {
        if value < 0.0 {
            out.push(b'-');
        }
        Decimal::shortest(value).write_scientific(1, out);
    } else {
        crate::number::write_plain(value, out);
    }
}
