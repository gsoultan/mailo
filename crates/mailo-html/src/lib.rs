//! Outlook-compatible HTML for mail bodies, as gsmail's `outlook` package
//! builds it, and gsmail's `IsHTML` test.
//!
//! [`to_outlook_html`] is the conversion panmail runs on every HTML body
//! before sending: it adds the Office namespaces, the head block Word's
//! engine needs, a container table around the body, presentation
//! attributes on tables and borders on images, and `&nbsp;` in empty
//! cells. It writes into the caller's buffers, so warm calls allocate
//! nothing. The `mso_*` builders compose Outlook-safe fragments (VML
//! buttons, ghost-table columns, preheaders); their text and attribute
//! arguments are escaped and their HTML arguments are trusted, as in Go.
//!
//! One deliberate difference: a document whose `<head>` comes before its
//! `<html>` made gsmail panic (a slice out of range); here the head block
//! goes in after the `<html>` tag instead.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use mailo_url::Url;

mod head;
use head::OUTLOOK_HEAD_TAGS;

/// Marks a converted document; a comment, so every client ignores it.
const SENTINEL: &[u8] = b"<!--gsmail:outlook-->";

const CONTAINER_OPEN: &[u8] =
    br#"<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr><td>"#;
const CONTAINER_CLOSE: &[u8] = b"</td></tr></table>";

/// Whether [`to_outlook_html`] has already been applied.
pub fn already_converted(html: &[u8]) -> bool {
    // Anchored on the '!', which HTML has far fewer of than '<'.
    let mut from = 0;
    while let Some(i) = find_byte(html, from, b'!') {
        if i >= 1 && html.get(i - 1..i - 1 + SENTINEL.len()) == Some(SENTINEL) {
            return true;
        }
        from = i + 1;
    }
    false
}

/// Whether the HTML carries markers of an Outlook-compatible template.
pub fn is_outlook_compatible(html: &[u8]) -> bool {
    !html.is_empty()
        && [
            &b"urn:schemas-microsoft-com:vml"[..],
            b"urn:schemas-microsoft-com:office:office",
            b"mso-line-height-rule: exactly",
            b"<!--[if gte mso 9]>",
        ]
        .iter()
        .any(|m| find(html, m).is_some())
}

/// Rewrite an HTML document so Outlook renders it as intended, appending
/// the result to `out`. `scratch` holds the document between the rewrite
/// and the empty-cell fix; keep both buffers to convert without
/// allocating. Empty or already converted input is copied unchanged.
pub fn to_outlook_html_into(html: &[u8], out: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    if html.is_empty() || already_converted(html) {
        out.extend_from_slice(html);
        return;
    }
    scratch.clear();
    convert(html, scratch);
    fix_empty_tds(scratch, out);
}

/// [`to_outlook_html_into`] returning a new buffer.
pub fn to_outlook_html(html: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(html.len() + OUTLOOK_HEAD_TAGS.len() + 512);
    to_outlook_html_into(html, &mut out, &mut Vec::new());
    out
}

const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

/// Bytes of `w` equal to the byte splatted in `splat`, as high bits.
#[inline(always)]
fn eq_mask(w: &[u8], splat: u64) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(w.get(..8).unwrap_or(&[0; 8]));
    let x = u64::from_le_bytes(b) ^ splat;
    x.wrapping_sub(LO) & !x & HI
}

/// The first `b` in `hay`, eight bytes at a time.
#[inline]
fn memchr(hay: &[u8], b: u8) -> Option<usize> {
    let splat = LO.wrapping_mul(u64::from(b));
    let mut i = 0;
    while let Some(w) = hay.get(i..i + 8) {
        let z = eq_mask(w, splat);
        if z != 0 {
            return Some(i + (z.trailing_zeros() / 8) as usize);
        }
        i += 8;
    }
    hay.get(i..)?.iter().position(|&c| c == b).map(|k| i + k)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut from = 0;
    while let Some(off) = memchr(hay.get(from..)?, first) {
        let i = from + off;
        if hay.get(i + 1..i + needle.len()) == Some(rest) {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

fn find_byte(hay: &[u8], from: usize, b: u8) -> Option<usize> {
    memchr(hay.get(from..)?, b).map(|i| i + from)
}

/// gsmail's `findTag`: the lowercase spelling, else the uppercase one.
fn find_tag(html: &[u8], lower: &[u8], upper: &[u8]) -> Option<usize> {
    find(html, lower).or_else(|| find(html, upper))
}

const VML_NAMESPACES: [(&[u8], &[u8]); 4] = [
    (b"xmlns:v=", br#" xmlns:v="urn:schemas-microsoft-com:vml""#),
    (b"xmlns:o=", br#" xmlns:o="urn:schemas-microsoft-com:office:office""#),
    (b"xmlns:w=", br#" xmlns:w="urn:schemas-microsoft-com:office:word""#),
    (b"xmlns:m=", br#" xmlns:m="http://schemas.microsoft.com/office/2004/12/omml""#),
];

fn convert(html: &[u8], buf: &mut Vec<u8>) {
    let html_idx = find_tag(html, b"<html", b"<HTML");
    let head_idx = find_tag(html, b"<head", b"<HEAD");
    let body_idx = find_tag(html, b"<body", b"<BODY");

    if html_idx.is_none() && head_idx.is_none() {
        buf.extend_from_slice(b"<!DOCTYPE html><html lang=\"en\"><head>");
        buf.extend_from_slice(OUTLOOK_HEAD_TAGS);
        buf.extend_from_slice(b"</head><body id=\"OutlookHolder\">");
        buf.extend_from_slice(CONTAINER_OPEN);
        append_normalized(buf, html);
        buf.extend_from_slice(b"</td></tr></table></body></html>");
        return;
    }

    let mut curr = 0;
    if let Some(end) = html_idx.and_then(|i| find_byte(html, i, b'>')) {
        let open = html.get(..=end).unwrap_or_default();
        buf.extend_from_slice(html.get(..end).unwrap_or_default());
        for (prefix, decl) in VML_NAMESPACES {
            if find(open, prefix).is_none() {
                buf.extend_from_slice(decl);
            }
        }
        if find(open, b"lang=").is_none() {
            buf.extend_from_slice(b" lang=\"en\"");
        }
        buf.push(b'>');
        curr = end + 1;
    }

    match head_idx.map(|i| (i, find_byte(html, i, b'>'))) {
        Some((_, Some(end))) if end + 1 >= curr => {
            buf.extend_from_slice(html.get(curr..=end).unwrap_or_default());
            buf.extend_from_slice(OUTLOOK_HEAD_TAGS);
            curr = end + 1;
        }
        // The <head> tag came before <html> and has been copied already
        // (gsmail panics here): add the head block as if there were none.
        Some((_, Some(_))) | None if html_idx.is_some() => {
            buf.extend_from_slice(b"\n<head>");
            buf.extend_from_slice(OUTLOOK_HEAD_TAGS);
            buf.extend_from_slice(b"</head>");
        }
        _ => {}
    }

    if let Some(body) = body_idx.filter(|&b| b >= curr) {
        if let Some(end) = find_byte(html, body, b'>') {
            buf.extend_from_slice(html.get(curr..=end).unwrap_or_default());
            buf.extend_from_slice(CONTAINER_OPEN);
            curr = end + 1;
            let rest = html.get(curr..).unwrap_or_default();
            if let Some(close) = find(rest, b"</body>").or_else(|| find(rest, b"</BODY>")) {
                append_normalized(buf, rest.get(..close).unwrap_or_default());
                buf.extend_from_slice(CONTAINER_CLOSE);
                curr += close;
            }
        }
    }
    append_normalized(buf, html.get(curr..).unwrap_or_default());
}

fn tag_name_is(tag: &[u8], name: &[u8]) -> bool {
    tag.len() > name.len() + 1
        && tag.get(1..=name.len()).is_some_and(|n| n.eq_ignore_ascii_case(name))
        && matches!(tag.get(name.len() + 1), Some(b' ' | b'>'))
}

/// gsmail's `appendNormalized`: presentation attributes on `<table>`, a
/// zero border on `<img>`, comments copied whole.
fn append_normalized(dest: &mut Vec<u8>, src: &[u8]) {
    // Copied up to `done`; tags that stay as they are are copied in bulk.
    let (mut done, mut curr) = (0, 0);
    while let Some(idx) = find_byte(src, curr, b'<') {
        let at = src.get(idx..).unwrap_or_default();
        if at.starts_with(b"<!--") {
            if let Some(e) = find(at, b"-->") {
                curr = idx + e + 3;
                continue;
            }
        }
        let Some(end) = find_byte(src, idx, b'>') else { break };
        let tag = src.get(idx..=end).unwrap_or_default();
        let extra: &[u8] = if tag_name_is(tag, b"table") && find(tag, b"role=").is_none() {
            br#" role="presentation" cellspacing="0" cellpadding="0" border="0""#
        } else if tag_name_is(tag, b"img") && find(tag, b"border=").is_none() {
            br#" border="0""#
        } else {
            b""
        };
        if !extra.is_empty() {
            let closing = if src.get(end.wrapping_sub(1)) == Some(&b'/') { end - 1 } else { end };
            dest.extend_from_slice(src.get(done..closing).unwrap_or_default());
            dest.extend_from_slice(extra);
            done = closing;
        }
        curr = end + 1;
    }
    dest.extend_from_slice(src.get(done..).unwrap_or_default());
}

/// `(?i)<td([^>]*)>\s*</td>` replaced by `<td$1>&nbsp;</td>`, as Go's
/// regexp does it, in one pass.
fn fix_empty_tds(src: &[u8], out: &mut Vec<u8>) {
    let (mut done, mut i) = (0, 0);
    // The first '>' at or after the last place looked from (None: none
    // left), so a run of "<td" without one stays linear.
    let mut gt_cache: Option<Option<usize>> = None;
    while let Some(lt) = find_byte(src, i, b'<') {
        i = lt + 1;
        if !src.get(lt + 1..lt + 3).is_some_and(|n| n.eq_ignore_ascii_case(b"td")) {
            continue;
        }
        let gt = match gt_cache {
            Some(g) if g.is_none_or(|g| g >= lt + 3) => g,
            _ => {
                let g = find_byte(src, lt + 3, b'>');
                gt_cache = Some(g);
                g
            }
        };
        let Some(gt) = gt else { break };
        let mut k = gt + 1;
        while matches!(src.get(k), Some(b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')) {
            k += 1;
        }
        if src.get(k..k + 2) == Some(b"</")
            && src.get(k + 2..k + 4).is_some_and(|n| n.eq_ignore_ascii_case(b"td"))
            && src.get(k + 4) == Some(&b'>')
        {
            out.extend_from_slice(src.get(done..lt).unwrap_or_default());
            out.extend_from_slice(b"<td");
            out.extend_from_slice(src.get(lt + 3..gt).unwrap_or_default());
            out.extend_from_slice(b">&nbsp;</td>");
            i = k + 5;
            done = i;
        }
    }
    out.extend_from_slice(src.get(done..).unwrap_or_default());
}

/// gsmail's `IsHTML`: whether the first 1024 bytes hold `<html`, `<body`,
/// `<div`, `<p`, `<!doctype` or `<h1`..`<h6` as a tag (any case).
pub fn is_html(b: &[u8]) -> bool {
    let prefix = b.get(..b.len().min(1024)).unwrap_or(b);
    [(&b"<html"[..], false), (b"<body", false), (b"<div", false), (b"<p", false), (b"<!doctype", false), (b"<h", true)]
        .iter()
        .any(|&(tag, heading)| contains_tag(prefix, tag, heading))
}

fn contains_tag(b: &[u8], tag: &[u8], heading: bool) -> bool {
    let n = tag.len();
    (0..b.len().saturating_sub(n - 1).min(b.len())).any(|i| {
        if !b.get(i..i + n).is_some_and(|s| s.eq_ignore_ascii_case(tag)) {
            return false;
        }
        let mut j = i + n;
        if heading {
            if !matches!(b.get(j), Some(b'1'..=b'6')) {
                return false;
            }
            j += 1;
        }
        matches!(b.get(j), Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
    })
}

// ---- builders ----

/// Go's `html.EscapeString`, appended to `out`.
fn escape_into(out: &mut String, s: &str) {
    let mut done = 0;
    for (i, c) in s.bytes().enumerate() {
        let r = match c {
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'&' => "&amp;",
            b'\'' => "&#39;",
            b'"' => "&#34;",
            _ => continue,
        };
        out.push_str(s.get(done..i).unwrap_or(""));
        out.push_str(r);
        done = i + 1;
    }
    out.push_str(s.get(done..).unwrap_or(""));
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    escape_into(&mut out, s);
    out
}

/// gsmail's `safeURL`: a relative URL, or an absolute one with scheme
/// http, https, mailto, tel or cid, printed as Go's `URL.String` and
/// escaped for an attribute; `""` for blank input and `"#"` for anything
/// else.
pub fn safe_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(u) = Url::parse(trimmed) else { return "#".into() };
    if !u.scheme().is_empty() {
        if !["http", "https", "mailto", "tel", "cid"].iter().any(|s| u.scheme().eq_ignore_ascii_case(s)) {
            return "#".into();
        }
    } else if let Some(colon) = trimmed.find(':') {
        if colon < trimmed.find('/').unwrap_or(trimmed.len()) {
            return "#".into();
        }
    }
    let mut b = Vec::new();
    u.write(&mut b);
    escape(&String::from_utf8_lossy(&b))
}

/// Go's `strings.ToLower` of one rune, as far as the ASCII patterns of
/// [`escape_style`] care: the two non-ASCII letters that lowercase to ASCII.
fn lower_for_match(c: char) -> char {
    match c {
        '\u{130}' => 'i',
        '\u{212a}' => 'k',
        c if c.is_ascii() => c.to_ascii_lowercase(),
        _ => '\u{80}',
    }
}

fn contains_lowered(s: &str, pat: &str) -> bool {
    let n = pat.chars().count();
    let lowered: Vec<char> = s.chars().map(lower_for_match).collect();
    let pat: Vec<char> = pat.chars().collect();
    lowered.windows(n).any(|w| w == pat.as_slice())
}

/// gsmail's `escapeStyle`: `""` when the CSS could reopen a tag or run
/// script, else attribute-escaped.
fn escape_style(s: &str) -> String {
    if s.is_empty()
        || ["javascript:", "expression(", "</", "<script", "behavior:", "-moz-binding"]
            .iter()
            .any(|p| contains_lowered(s, p))
    {
        return String::new();
    }
    escape(s)
}

fn or_nbsp(content: &str) -> &str {
    if content.trim().is_empty() { "&nbsp;" } else { content }
}

/// A table with email-safe attributes around trusted `content`
/// (`&nbsp;` when blank). `width` defaults to 100%, `align` to left.
pub fn mso_table(width: &str, align: &str, style: &str, content: &str) -> String {
    let align = if align.is_empty() { "left" } else { align };
    let width = if width.is_empty() { "100%" } else { width };
    format!(
        r#"<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="{}" align="{}" style="{}"><tr><td>{}</td></tr></table>"#,
        escape(width),
        escape(align),
        escape_style(style),
        or_nbsp(content)
    )
}

/// A vertical spacer `height` pixels tall; empty for zero or less.
pub fn mso_spacer(height: i64) -> String {
    if height <= 0 {
        return String::new();
    }
    let h = height;
    format!(
        "<!--[if mso]>\n    <table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" border=\"0\" width=\"100%\">\n    <tr>\n    <td height=\"{h}\" style=\"font-size:{h}px; line-height:{h}px;\">&nbsp;</td>\n    </tr>\n    </table>\n    <![endif]-->\n    <div style=\"height:{h}px; line-height:{h}px; font-size:1px;\">&nbsp;</div>"
    )
}

/// Trusted `html` in an Outlook-only table that enforces `width`
/// (a "ghost table"). `align` defaults to center.
pub fn wrap_in_ghost_table(html: &str, width: &str, align: &str) -> String {
    let align = if align.is_empty() { "center" } else { align };
    format!(
        "<!--[if mso]>\n    <table role=\"presentation\" width=\"{}\" cellspacing=\"0\" cellpadding=\"0\" border=\"0\" align=\"{}\">\n    <tr>\n    <td>\n    <![endif]-->\n    {}\n    <!--[if mso]>\n    </td>\n    </tr>\n    </table>\n    <![endif]-->",
        escape(width),
        escape(align),
        or_nbsp(html)
    )
}

/// Trusted `html` shown only by Outlook.
pub fn mso_only(html: &str) -> String {
    format!("<!--[if mso]>{html}<![endif]-->")
}

/// Trusted `html` hidden from Outlook.
pub fn hide_from_mso(html: &str) -> String {
    format!("<!--[if !mso]><!-->{html}<!--<![endif]-->")
}

/// A common limit for preheader text; clients cut it around 50 to 130.
pub const MSO_PREHEADER_MAX_LENGTH: i64 = 130;

/// Hidden inbox-preview text (escaped); empty for empty text.
pub fn mso_preheader(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    format!(r#"<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">{}</div>"#, escape(text))
}

/// [`mso_preheader`] of `text` cut to `max_len` characters (the last one
/// `…`) when longer; no cut for `max_len` of zero or less.
pub fn mso_preheader_truncated(text: &str, max_len: i64) -> String {
    if text.is_empty() {
        return String::new();
    }
    let max = usize::try_from(max_len).unwrap_or(0);
    if max > 0 && text.chars().count() > max {
        let mut cut: String = text.chars().take(max - 1).collect();
        cut.push('…');
        return mso_preheader(&cut);
    }
    mso_preheader(text)
}

/// Text (escaped) in a span whose fonts render emoji in Outlook 2016+.
pub fn mso_emoji(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    format!(
        r#"<span class="mso-emoji" style="font-family:'Segoe UI Emoji','Segoe UI Symbol',Arial,sans-serif;">{}</span>"#,
        escape(text)
    )
}

/// An Outlook-safe font stack.
pub fn mso_safe_font_stack() -> &'static str {
    "Arial, Helvetica, sans-serif"
}

/// Preheader, then header, body and footer (trusted HTML) in a ghost
/// table `width` pixels wide (600 for zero or less). Empty parts are left
/// out.
pub fn mso_email_layout(width: i64, preheader: &str, header: &str, body: &str, footer: &str) -> String {
    let width = if width <= 0 { 600 } else { width };
    let mut content = String::with_capacity(header.len() + body.len() + footer.len());
    content.push_str(header);
    content.push_str(body);
    content.push_str(footer);
    if content.is_empty() {
        content.push_str("&nbsp;");
    }
    let wrapped = wrap_in_ghost_table(&content, &format!("{width}px"), "center");
    if preheader.is_empty() { wrapped } else { format!("{}\n{wrapped}", mso_preheader(preheader)) }
}

/// The parts of a [`mso_button`]. Zero and empty fields take gsmail's
/// defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ButtonConfig {
    /// Label (escaped).
    pub text: String,
    /// Target, vetted by [`safe_url`].
    pub link: String,
    /// Width in pixels (200).
    pub width: i64,
    /// Height in pixels (40).
    pub height: i64,
    /// Text colour (#ffffff).
    pub color: String,
    /// Background colour (#007bff).
    pub bg_color: String,
    /// Corner radius in pixels.
    pub border_radius: i64,
    /// Font size in pixels (16).
    pub font_size: i64,
    /// Font family (the safe stack).
    pub font_family: String,
    /// Font weight (bold).
    pub font_weight: String,
}

/// A "bulletproof" button: VML for Outlook, a styled link elsewhere.
pub fn mso_button(cfg: &ButtonConfig) -> String {
    let or = |s: &str, d: &'static str| if s.is_empty() { String::from(d) } else { String::from(s) };
    let color = or(&cfg.color, "#ffffff");
    let bg = or(&cfg.bg_color, "#007bff");
    let family = or(&cfg.font_family, mso_safe_font_stack());
    let weight = or(&cfg.font_weight, "bold");
    let font_size = if cfg.font_size == 0 { 16 } else { cfg.font_size };
    let width = if cfg.width == 0 { 200 } else { cfg.width };
    let height = if cfg.height == 0 { 40 } else { cfg.height };
    let radius = cfg.border_radius;
    let mut arcsize = 0;
    if height > 0 && radius > 0 {
        arcsize = radius.wrapping_mul(100).checked_div(height).unwrap_or(0).min(100);
    }
    let link = safe_url(&cfg.link);
    let (bg, color, family, weight, text) =
        (escape(&bg), escape(&color), escape(&family), escape(&weight), escape(&cfg.text));
    format!(
        "<div><!--[if mso]>\n    <v:roundrect xmlns:v=\"urn:schemas-microsoft-com:vml\" xmlns:w=\"urn:schemas-microsoft-com:office:word\" href=\"{link}\" style=\"height:{height}px;v-text-anchor:middle;width:{width}px;\" arcsize=\"{arcsize}%\" stroke=\"f\" fillcolor=\"{bg}\">\n    <w:anchorlock/>\n    <center>\n    <![endif]-->\n    <a href=\"{link}\" style=\"background-color:{bg};border-radius:{radius}px;color:{color};display:inline-block;font-family:{family};font-size:{font_size}px;font-weight:{weight};line-height:{height}px;text-align:center;text-decoration:none;width:{width}px;-webkit-text-size-adjust:none;\">{text}</a>\n    <!--[if mso]>\n    </center>\n    </v:roundrect>\n    <![endif]--></div>"
    )
}

/// An image with Outlook's fixes; sizes of zero or less are left out.
pub fn mso_image(src: &str, alt: &str, width: i64, height: i64, style: &str) -> String {
    let w = if width > 0 { format!(r#" width="{width}""#) } else { String::new() };
    let h = if height > 0 { format!(r#" height="{height}""#) } else { String::new() };
    format!(
        r#"<img src="{}" alt="{}"{w}{h} style="display:block; border:0; outline:none; text-decoration:none; -ms-interpolation-mode:bicubic; {}">"#,
        safe_url(src),
        escape(alt),
        escape_style(style)
    )
}

/// A font stack with names that hold a space quoted; `sans-serif` when
/// empty.
pub fn mso_font_stack(fonts: &[&str]) -> String {
    if fonts.is_empty() {
        return "sans-serif".into();
    }
    let mut res = String::new();
    for (i, f) in fonts.iter().enumerate() {
        if i > 0 {
            res.push_str(", ");
        }
        let stripped: String = f.chars().filter(|c| !matches!(c, '\'' | '"' | ';')).collect();
        let e = escape(&stripped);
        if e.contains(' ') {
            res.push('\'');
            res.push_str(&e);
            res.push('\'');
        } else {
            res.push_str(&e);
        }
    }
    res
}

/// Trusted `content` over a background image or colour, with VML for
/// Outlook. Sizes default to 600 by 400 pixels.
pub fn mso_background(url: &str, color: &str, width: i64, height: i64, content: &str) -> String {
    let w = if width > 0 { width } else { 600 };
    let h = if height > 0 { height } else { 400 };
    let src = safe_url(url);
    let color = escape(color);
    let fill = if src.is_empty() {
        format!(r#"<v:fill color="{color}" />"#)
    } else {
        format!(r#"<v:fill type="tile" src="{src}" color="{color}" />"#)
    };
    format!(
        "\n<div style=\"background-color:{color}; background-image:url('{src}'); background-position:center; background-repeat:no-repeat; background-size:cover;\">\n  <!--[if gte mso 9]>\n  <v:rect xmlns:v=\"urn:schemas-microsoft-com:vml\" fill=\"true\" stroke=\"false\" style=\"width:{w}px;height:{h}px;\">\n    {fill}\n    <v:textbox inset=\"0,0,0,0\">\n  <![endif]-->\n  <div>\n    {}\n  </div>\n  <!--[if gte mso 9]>\n    </v:textbox>\n  </v:rect>\n  <![endif]-->\n</div>",
        or_nbsp(content)
    )
}

/// Trusted HTML columns side by side: inline blocks, and a ghost table
/// for Outlook. `widths` gives each column's pixels (none or zero: no
/// width).
pub fn mso_columns(widths: &[i64], cols: &[&str]) -> String {
    if cols.is_empty() {
        return String::new();
    }
    let mut b = String::from(r#"<div style="font-size:0; text-align:center;">"#);
    b.push_str(r#"<!--[if mso]><table role="presentation" border="0" cellspacing="0" cellpadding="0" width="100%"><tr><![endif]-->"#);
    for (i, col) in cols.iter().enumerate() {
        let w = widths.get(i).copied().unwrap_or(0);
        let w_str = if w > 0 { format!("width:{w}px;") } else { String::new() };
        if w > 0 {
            b.push_str(&format!(r#"<!--[if mso]><td style="width:{w}px;" valign="top"><![endif]-->"#));
        } else {
            b.push_str(r#"<!--[if mso]><td valign="top"><![endif]-->"#);
        }
        b.push_str(&format!(r#"<div style="display:inline-block; {w_str} vertical-align:top; font-size:16px; width:100%; max-width:{w}px;">"#));
        b.push_str(or_nbsp(col));
        b.push_str("</div><!--[if mso]></td><![endif]-->");
    }
    b.push_str("<!--[if mso]></tr></table><![endif]--></div>");
    b
}

/// A bulleted list as a table, which Outlook lays out evenly. Items and
/// `bullet` are text (escaped); the bullet defaults to `&#8226;`.
pub fn mso_bullet_list(items: &[&str], bullet: &str, style: &str) -> String {
    if items.is_empty() {
        return String::new();
    }
    let bullet = if bullet.is_empty() { String::from("&#8226;") } else { escape(bullet) };
    let style = escape_style(style);
    let mut b = String::from(r#"<table role="presentation" border="0" cellspacing="0" cellpadding="0">"#);
    for item in items {
        let content = if item.trim().is_empty() { String::from("&nbsp;") } else { escape(item) };
        b.push_str(&format!(
            r#"<tr><td style="padding:0 10px 0 0; vertical-align:top; {style}">{bullet}</td><td style="vertical-align:top; {style}">{content}</td></tr>"#
        ));
    }
    b.push_str("</table>");
    b
}
