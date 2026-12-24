//! panmail's template renderer (internal/email/usecases/template_renderer.go):
//! which engine renders a template, in which order, and what the caller is
//! told when none can.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::{Data, Error, GoTemplate, Handlebars, Scratch};

/// How many templates a [`Renderer`] keeps parsed, as panmail's caches.
const CACHE_ENTRIES: usize = 512;
/// How long an unused template stays cached, as panmail's caches.
const CACHE_TTL: Duration = Duration::from_secs(10 * 60);

/// What a template parsed into, for each way panmail may render it.
struct Entry {
    src: Box<str>,
    used: Instant,
    /// The Go source with its method calls rewritten, if it has any.
    rewrite: Option<Option<Box<str>>>,
    method: [Option<Result<GoTemplate, String>>; 2],
    /// raymond's parse; `None` inside when raymond cannot parse it.
    hb: Option<Option<Handlebars>>,
    go: [Option<Result<GoTemplate, String>>; 2],
}

impl Entry {
    fn new(src: &str, now: Instant) -> Entry {
        Entry { src: Box::from(src), used: now, rewrite: None, method: [None, None], hb: None, go: [None, None] }
    }
}

/// Renders templates as panmail does, caching what it parses.
///
/// [`Renderer::render`] tries, in panmail's order:
///
/// 1. A template that calls a date method (`{{ created_at.Format "date" }}`,
///    `{{ start_at.In "Asia/Jakarta" }}`, and the longhand
///    `.In (time.LoadLocation "…")`) has those calls rewritten to panmail's
///    `formatDate` and `inZone` and goes to Go's engine first. If it parses
///    as Go, its result is final: a failure there is an error, not a reason
///    to let Handlebars render the date as nothing.
/// 2. Handlebars (the raymond port). With `html` false, data strings are
///    not HTML-escaped, as panmail renders subjects and text bodies.
/// 3. Go's text/template, or html/template when `html` is true.
///
/// Errors carry panmail's messages in [`Error::Render`]. One `Renderer` is
/// meant per thread (it needs `&mut`); it keeps 512 templates, dropping
/// the least recently used, and forgets one unused for ten minutes once
/// room is needed.
pub struct Renderer {
    cache: HashMap<u64, Entry>,
}

impl Default for Renderer {
    fn default() -> Self {
        Renderer::new()
    }
}

impl core::fmt::Debug for Renderer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Renderer").field("cached", &self.cache.len()).finish()
    }
}

impl Renderer {
    /// An empty renderer.
    pub fn new() -> Renderer {
        Renderer { cache: HashMap::new() }
    }

    /// Render `tpl` with `data`, appending to `out`. On error nothing is
    /// appended.
    pub fn render(
        &mut self,
        tpl: &str,
        data: &Data,
        html: bool,
        out: &mut Vec<u8>,
        scratch: &mut Scratch,
    ) -> Result<(), Error> {
        let start = out.len();
        let r = self.render_inner(tpl, data, html, out, scratch);
        if r.is_err() {
            out.truncate(start);
        }
        r
    }

    /// Render into a new string.
    pub fn render_to_string(
        &mut self,
        tpl: &str,
        data: &Data,
        html: bool,
        scratch: &mut Scratch,
    ) -> Result<String, Error> {
        let mut out = Vec::new();
        self.render(tpl, data, html, &mut out, scratch)?;
        Ok(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    fn entry(&mut self, tpl: &str) -> &mut Entry {
        let now = Instant::now();
        let key = hash(tpl);
        let hit = self.cache.get(&key).is_some_and(|e| *e.src == *tpl);
        if !hit {
            if self.cache.len() >= CACHE_ENTRIES && !self.cache.contains_key(&key) {
                self.cache.retain(|_, e| now.duration_since(e.used) < CACHE_TTL);
                if self.cache.len() >= CACHE_ENTRIES {
                    if let Some(old) = self.cache.iter().min_by_key(|(_, e)| e.used).map(|(k, _)| *k) {
                        self.cache.remove(&old);
                    }
                }
            }
            self.cache.insert(key, Entry::new(tpl, now));
        }
        let e = self.cache.entry(key).or_insert_with(|| Entry::new(tpl, now));
        e.used = now;
        e
    }

    fn render_inner(
        &mut self,
        tpl: &str,
        data: &Data,
        html: bool,
        out: &mut Vec<u8>,
        scratch: &mut Scratch,
    ) -> Result<(), Error> {
        let e = self.entry(tpl);
        let h = usize::from(html);
        let mut method_err: Option<String> = None;
        if contains_method_call(tpl) {
            let rewrite = e.rewrite.get_or_insert_with(|| rewrite_method_calls(tpl).map(Box::from));
            if let Some(src) = rewrite {
                let slot = e.method.get_mut(h).ok_or_else(|| Error::Render(String::new()))?;
                let parsed = slot.get_or_insert_with(|| parse_go(src, html));
                match parsed {
                    Ok(t) => {
                        return t.execute(data, out, scratch).map_err(|err| match err {
                            Error::Render(m) => Error::Render(format!("failed to render template: {m}")),
                            other => other,
                        });
                    }
                    Err(m) => method_err = Some(m.clone()),
                }
            }
        }

        let hb = e.hb.get_or_insert_with(|| Handlebars::parse(tpl).ok());
        if let Some(t) = hb {
            if t.render(data, html, out, scratch).is_ok() {
                return Ok(());
            }
        }

        let slot = e.go.get_mut(h).ok_or_else(|| Error::Render(String::new()))?;
        if let Ok(t) = slot.get_or_insert_with(|| parse_go(tpl, html)) {
            if t.execute(data, out, scratch).is_ok() {
                return Ok(());
            }
        }

        Err(Error::Render(match method_err {
            Some(m) => format!("failed to render template: {m}"),
            None => "failed to render template with both raymond and go templates".into(),
        }))
    }
}

fn parse_go(src: &str, html: bool) -> Result<GoTemplate, String> {
    let r = if html { GoTemplate::parse_html(src) } else { GoTemplate::parse_text(src) };
    r.map_err(|e| match e {
        Error::Parse(m) | Error::Render(m) | Error::Json(m) => m,
    })
}

/// A fast 64-bit hash of a template (a hit is confirmed by comparing the
/// source, so a collision costs a parse, never a wrong render).
fn hash(s: &str) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let b = s.as_bytes();
    let mut h: u64 = b.len() as u64;
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        let mut w = [0u8; 8];
        w.copy_from_slice(c);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(K);
    }
    let mut w = [0u8; 8];
    for (d, s) in w.iter_mut().zip(chunks.remainder()) {
        *d = *s;
    }
    h = (h.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(K);
    h ^ (h >> 29)
}

/// `containsMethodCall`.
fn contains_method_call(s: &str) -> bool {
    s.contains(".Format") || s.contains(".format") || s.contains(".In")
}

/// `rewriteMethodCalls`: every method call in a `{{ … }}` action turned
/// into a call to `formatDate` or `inZone`, or `None` if there is none.
pub(crate) fn rewrite_method_calls(tpl: &str) -> Option<String> {
    let b = tpl.as_bytes();
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut rewrote = false;
    let (mut last, mut i) = (0, 0);
    while i + 1 < b.len() {
        if b.get(i) == Some(&b'{') && b.get(i + 1) == Some(&b'{') {
            let mut j = i + 2;
            while b.get(j).is_some_and(|&c| c != b'{' && c != b'}') {
                j += 1;
            }
            if b.get(j) == Some(&b'}') && b.get(j + 1) == Some(&b'}') {
                let action = tpl.get(i..j + 2).unwrap_or("");
                out.push_str(tpl.get(last..i).unwrap_or(""));
                if contains_method_call(action) {
                    let a = replace_all(action, in_call, &mut rewrote);
                    let a = replace_all(&a, format_call, &mut rewrote);
                    out.push_str(&a);
                } else {
                    out.push_str(action);
                }
                last = j + 2;
                i = j + 2;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(tpl.get(last..).unwrap_or(""));
    rewrote.then_some(out)
}

/// A match: where it ends, and what replaces it.
type Matcher = fn(&[u8], usize) -> Option<(usize, String)>;

/// `ReplaceAllStringFunc` for a pattern that never matches empty.
fn replace_all(s: &str, m: Matcher, rewrote: &mut bool) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 16);
    let (mut last, mut i) = (0, 0);
    while i < b.len() {
        if let Some((end, repl)) = m(b, i) {
            out.push_str(s.get(last..i).unwrap_or(""));
            out.push_str(&repl);
            *rewrote = true;
            last = end;
            i = end;
        } else {
            i += 1;
        }
    }
    out.push_str(s.get(last..).unwrap_or(""));
    out
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn text(b: &[u8], from: usize, to: usize) -> &str {
    b.get(from..to).and_then(|s| core::str::from_utf8(s).ok()).unwrap_or("")
}

/// `pathArg` (`\$?[A-Za-z_.][\w.]*`) at `s`, then `tail` after it: the
/// path's ends are tried longest first, as the greedy pattern would.
fn with_path(
    b: &[u8],
    s: usize,
    tail: impl Fn(&[u8], usize) -> Option<(usize, String)>,
) -> Option<(usize, String, &str)> {
    let p = if b.get(s) == Some(&b'$') { s + 1 } else { s };
    if !b.get(p).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b'.') {
        return None;
    }
    let mut max = p + 1;
    while b.get(max).is_some_and(|&c| is_word(c) || c == b'.') {
        max += 1;
    }
    for e in (p + 1..=max).rev() {
        if let Some((end, rest)) = tail(b, e) {
            return Some((end, rest, text(b, s, e)));
        }
    }
    None
}

/// `[ \t]+` (at least one) or `[ \t]*` from `i`.
fn spaces(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while matches!(b.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    j
}

/// `quotedArg`: `"…"`, `'…'`, `` `…` ``, `$path` or `.path`, at `i`.
fn quoted_arg(b: &[u8], i: usize) -> Option<usize> {
    match b.get(i)? {
        &q @ (b'"' | b'\'' | b'`') => {
            let n = b.get(i + 1..)?.iter().position(|&c| c == q)?;
            Some(i + 1 + n + 1)
        }
        b'$' | b'.' => {
            let mut j = i + 1;
            while b.get(j).is_some_and(|&c| is_word(c) || c == b'.') {
                j += 1;
            }
            (j > i + 1).then_some(j)
        }
        _ => None,
    }
}

/// `goPath`.
fn go_path(p: &str) -> String {
    if p.starts_with('.') || p.starts_with('$') { p.to_owned() } else { format!(".{p}") }
}

/// `goStringArg`.
fn go_string_arg(a: &str) -> String {
    if (a.starts_with('\'') || a.starts_with('`')) && a.len() >= 2 {
        return crate::gotpl::fmt::quote(a.get(1..a.len() - 1).unwrap_or(""));
    }
    a.to_owned()
}

/// `inCallRe`: `path.In "zone"` or `path.In (time.LoadLocation "zone")`.
fn in_call(b: &[u8], s: usize) -> Option<(usize, String)> {
    let (end, zone, path) = with_path(b, s, |b, e| {
        if b.get(e..e + 3)? != b".In" {
            return None;
        }
        let k = spaces(b, e + 3);
        if k == e + 3 {
            return None;
        }
        if b.get(k) == Some(&b'(') {
            let k2 = spaces(b, k + 1);
            const LL: &[u8] = b"time.LoadLocation";
            if b.get(k2..k2 + LL.len()) == Some(LL) {
                let k3 = spaces(b, k2 + LL.len());
                if k3 > k2 + LL.len() {
                    if let Some(qe) = quoted_arg(b, k3) {
                        let k4 = spaces(b, qe);
                        if b.get(k4) == Some(&b')') {
                            return Some((k4 + 1, text(b, k3, qe).to_owned()));
                        }
                    }
                }
            }
        }
        let qe = quoted_arg(b, k)?;
        Some((qe, text(b, k, qe).to_owned()))
    })?;
    Some((end, format!("inZone {} {}", go_path(path), go_string_arg(&zone))))
}

/// `formatCallRe`: `path.Format "layout"`, optionally with a zone.
fn format_call(b: &[u8], s: usize) -> Option<(usize, String)> {
    let (end, args, path) = with_path(b, s, |b, e| {
        if b.get(e) != Some(&b'.') || !matches!(b.get(e + 1), Some(b'F' | b'f')) || b.get(e + 2..e + 7)? != b"ormat" {
            return None;
        }
        let k = spaces(b, e + 7);
        if k == e + 7 {
            return None;
        }
        let qe = quoted_arg(b, k)?;
        let mut args = go_string_arg(text(b, k, qe));
        let k2 = spaces(b, qe);
        if k2 > qe {
            if let Some(qe2) = quoted_arg(b, k2) {
                args.push(' ');
                args.push_str(&go_string_arg(text(b, k2, qe2)));
                return Some((qe2, args));
            }
        }
        Some((qe, args))
    })?;
    Some((end, format!("formatDate {} {args}", go_path(path))))
}
