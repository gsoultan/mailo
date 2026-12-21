//! panmail's date helpers: `formatDate` and `inZone`, which back the
//! `{{ .created_at.Format "2026-12-01" }}` and `{{ .start_at.In
//! "Asia/Jakarta" }}` calls in templates (panmail's `template_time.go`), on
//! a port of Go's `time.Format`, `time.Parse` and zone database reading.
//!
//! Zones are read from the system zoneinfo (or the directory named by
//! `ZONEINFO`), as Go reads them; panmail also embeds a copy, which this
//! does not. The local zone is taken to be UTC, as on a server without a
//! TZ setting.

mod cal;
mod layout;
mod tz;

use crate::{Data, Error};
use std::sync::Arc;

/// A zone name kept inline: the abbreviations a timestamp can carry are
/// short. Longer ones go to the heap.
#[derive(Debug, Clone)]
enum Name {
    Inline([u8; 15], u8),
    Heap(Box<str>),
}

impl Name {
    fn new(s: &[u8]) -> Name {
        let mut buf = [0u8; 15];
        match buf.get_mut(..s.len()) {
            Some(dst) => {
                dst.copy_from_slice(s);
                Name::Inline(buf, s.len() as u8)
            }
            None => Name::Heap(Box::from(String::from_utf8_lossy(s).as_ref())),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Name::Inline(b, n) => core::str::from_utf8(b.get(..*n as usize).unwrap_or_default()).unwrap_or(""),
            Name::Heap(s) => s,
        }
    }
}

#[derive(Debug, Clone)]
enum Loc {
    Utc,
    Fixed(Name, i32),
    Zone(Arc<tz::Tz>),
}

impl Loc {
    fn fixed(name: &[u8], offset: i32) -> Loc {
        Loc::Fixed(Name::new(name), offset)
    }
}

const MAX_SEC: i64 = 8_000_000_000_000_000;

/// An instant and the zone it is read in, as Go's `time.Time`.
#[derive(Debug, Clone)]
pub struct Time {
    sec: i64,
    nsec: u32,
    loc: Loc,
}

impl Time {
    /// From Unix seconds and nanoseconds, in UTC. Seconds are held to
    /// within 250 million years of 1970, where the calendar arithmetic
    /// cannot overflow (Go's own wraps around past 292 billion years).
    pub fn from_unix(sec: i64, nsec: u32) -> Time {
        Time { sec: sec.clamp(-MAX_SEC, MAX_SEC), nsec: nsec.min(999_999_999), loc: Loc::Utc }
    }

    /// Unix seconds.
    pub fn unix(&self) -> i64 {
        self.sec
    }

    /// The zone abbreviation and offset in effect at this instant.
    fn zone(&self) -> (&str, i32) {
        match &self.loc {
            Loc::Utc => ("UTC", 0),
            Loc::Fixed(name, off) => (name.as_str(), *off),
            Loc::Zone(tz) => {
                let l = tz.lookup(self.sec);
                (l.name, l.offset)
            }
        }
    }

    /// The same instant read in `zone` (an IANA name, "UTC" or "").
    pub fn in_zone(&self, zone: &str) -> Result<Time, Error> {
        Ok(Time { loc: load_location(zone)?, ..self.clone() })
    }

    /// Go's `Time.Format` with this exact Go layout.
    pub fn format_go(&self, layout: &str, out: &mut Vec<u8>) {
        layout::format(self, layout, out);
    }

    /// panmail's `zonedTime.Format`: the layout as an author writes it
    /// (a name such as "date", a token layout such as "DD/MM/YYYY", an
    /// example date, or a Go layout).
    pub fn format(&self, layout: &str, out: &mut Vec<u8>) {
        with_compiled(layout, |c| c.format(self, out));
    }

    /// Go's `time.Parse` with this exact Go layout, the local zone taken
    /// as UTC. `None` where Go returns an error.
    pub fn parse_go(layout: &str, value: &str) -> Option<Time> {
        layout::parse(layout, value)
    }

    /// The calendar fields in this time's zone: year, month (1-12), day,
    /// hour, minute, second, day of the year (1-366), weekday (0 = Sunday).
    pub(crate) fn fields(&self) -> [i64; 8] {
        let (_, offset) = self.zone();
        let local = self.sec + i64::from(offset);
        let days = local.div_euclid(86_400);
        let secs = local.rem_euclid(86_400);
        let (y, m, d) = cal::civil_from_days(days);
        let yday = days - cal::days_from_civil(y, 1, 1) + 1;
        [y, m, d, secs / 3600, secs / 60 % 60, secs % 60, yday, cal::weekday(days)]
    }

    /// Nanoseconds within the second.
    pub(crate) fn nanosecond(&self) -> u32 {
        self.nsec
    }

    /// Go's `Time.String`.
    pub fn write_string(&self, out: &mut Vec<u8>) {
        layout::format(self, "2006-01-02 15:04:05.999999999 -0700 MST", out);
    }
}

fn load_location(name: &str) -> Result<Loc, Error> {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Ok(Loc::Utc);
    }
    match tz::load(name) {
        Some(tz) => Ok(Loc::Zone(tz)),
        None => Err(Error::Render(format!(
            "{} is not a known time zone; use an IANA name such as Asia/Jakarta",
            quote_for_error(name)
        ))),
    }
}

/// panmail's `quoteForError`: at most 40 bytes of a value, quoted.
fn quote_for_error(v: &str) -> String {
    let mut end = v.len().min(40);
    while !v.is_char_boundary(end) {
        end -= 1;
    }
    let cut = v.get(..end).unwrap_or("");
    if end < v.len() { format!("{cut:?}...") } else { format!("{cut:?}") }
}

/// A value handed to `formatDate` or `inZone` from a Go template.
pub(crate) enum TimeArg<'x> {
    Nil,
    Str(&'x str),
    Num(f64),
    /// Any other type, by its Go name.
    Other(&'x str),
}

/// `asTime` over a template value.
pub(crate) fn as_time_arg(value: TimeArg<'_>) -> Result<Time, Error> {
    match value {
        TimeArg::Nil => Err(Error::Render("there is no value here to format as a date".into())),
        TimeArg::Str(s) => parse_timestamp(s).ok_or_else(|| {
            Error::Render(format!(
                "{} is not a date panmail can read; send it as RFC 3339, like 2026-12-01T09:30:00Z",
                quote_for_error(s)
            ))
        }),
        TimeArg::Num(n) => from_unix(n),
        TimeArg::Other(t) => Err(Error::Render(format!("a {t} is not a date"))),
    }
}

/// `formatDate` over a template value.
pub(crate) fn format_date_arg(
    value: TimeArg<'_>,
    layout: &str,
    zone: Option<&str>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut when = as_time_arg(value)?;
    if let Some(z) = zone.filter(|z| !z.is_empty()) {
        when.loc = load_location(z)?;
    }
    when.format(layout, out);
    Ok(())
}

/// `inZone` over a template value.
pub(crate) fn in_zone_arg(value: TimeArg<'_>, zone: &str) -> Result<Time, Error> {
    let mut when = as_time_arg(value)?;
    when.loc = load_location(zone)?;
    Ok(when)
}

/// panmail's `asTime`: the shapes a timestamp arrives in.
pub fn as_time(value: &Data) -> Result<Time, Error> {
    match value {
        Data::Null => Err(Error::Render("there is no value here to format as a date".into())),
        Data::Str(s) => parse_timestamp(s).ok_or_else(|| {
            Error::Render(format!(
                "{} is not a date panmail can read; send it as RFC 3339, like 2026-12-01T09:30:00Z",
                quote_for_error(s)
            ))
        }),
        Data::Num(n) => from_unix(*n),
        Data::Int(n) => from_unix(*n as f64),
        Data::Bool(_) => Err(Error::Render("a bool is not a date".into())),
        Data::Array(_) => Err(Error::Render("a []interface {} is not a date".into())),
        Data::Object(_) => Err(Error::Render("a map[string]interface {} is not a date".into())),
    }
}

/// A bare number is seconds from 2001 to 2286, or milliseconds over the
/// same span; anything else is refused rather than guessed.
fn from_unix(n: f64) -> Result<Time, Error> {
    if (1e9..1e10).contains(&n) {
        Ok(Time::from_unix(n as i64, 0))
    } else if (1e12..1e13).contains(&n) {
        let ms = n as i64;
        Ok(Time::from_unix(ms.div_euclid(1000), (ms.rem_euclid(1000) * 1_000_000) as u32))
    } else {
        let mut v = Vec::new();
        crate::value::write_float_g(n, &mut v);
        Err(Error::Render(format!(
            "{} is not a Unix timestamp in seconds or milliseconds; send the date as RFC 3339, like 2026-12-01T09:30:00Z",
            String::from_utf8_lossy(&v)
        )))
    }
}

const RFC3339: &str = "2006-01-02T15:04:05Z07:00";
const RFC3339_NANO: &str = "2006-01-02T15:04:05.999999999Z07:00";
const RFC1123: &str = "Mon, 02 Jan 2006 15:04:05 MST";
const RFC1123Z: &str = "Mon, 02 Jan 2006 15:04:05 -0700";

const INPUT_LAYOUTS: [&str; 12] = [
    RFC3339_NANO,
    RFC3339,
    "2006-01-02T15:04:05",
    "2006-01-02 15:04:05.999999999 -0700 MST",
    "2006-01-02 15:04:05 -0700 MST",
    "2006-01-02 15:04:05Z07:00",
    "2006-01-02 15:04:05",
    "2006-01-02 15:04",
    "2006-01-02",
    "2006/01/02",
    RFC1123Z,
    RFC1123,
];

/// panmail's `parseTimestamp`.
fn parse_timestamp(s: &str) -> Option<Time> {
    if s.len() < 10 || s.len() > 40 {
        return None;
    }
    // Only the layouts that can match: the first nine begin "2006-01-02"
    // (a four-digit year and two-digit month and day, so a '-' at 4 and 7)
    // and part on the byte after it; "2006/01/02" needs a '/' at 4; the
    // RFC 1123 pair begin with a weekday name. Same answer as trying all
    // twelve in order, without the ones that would fail.
    let b = s.as_bytes();
    let range = match (b.get(4), b.get(7), b.get(10)) {
        (Some(b'-'), Some(b'-'), Some(b'T')) => 0..3,
        (Some(b'-'), Some(b'-'), Some(b' ')) => 3..8,
        (Some(b'-'), Some(b'-'), None) => 8..9,
        (Some(b'-'), _, _) => 0..0,
        (Some(b'/'), _, _) => 9..10,
        _ => 10..12,
    };
    static COMPILED: std::sync::OnceLock<Vec<layout::Compiled>> = std::sync::OnceLock::new();
    let compiled = COMPILED.get_or_init(|| INPUT_LAYOUTS.iter().map(|l| layout::Compiled::new(l)).collect());
    compiled.get(range).unwrap_or_default().iter().find_map(|l| l.parse(s))
}

const NAMED: [(&str, &str); 11] = [
    ("date", "2006-01-02"),
    ("time", "15:04:05"),
    ("datetime", "2006-01-02 15:04:05"),
    ("iso", RFC3339),
    ("iso8601", RFC3339),
    ("rfc3339", RFC3339),
    ("rfc1123", RFC1123),
    ("kitchen", "3:04PM"),
    ("short", "Jan 2, 2006"),
    ("long", "January 2, 2006"),
    ("human", "Jan 2, 2006 3:04 PM"),
];

const TOKENS: [(&str, &str); 22] = [
    ("YYYY", "2006"),
    ("YY", "06"),
    ("MMMM", "January"),
    ("MMM", "Jan"),
    ("MM", "01"),
    ("M", "1"),
    ("DDDD", "Monday"),
    ("DDD", "Mon"),
    ("DD", "02"),
    ("D", "2"),
    ("HH", "15"),
    ("hh", "03"),
    ("h", "3"),
    ("mm", "04"),
    ("m", "4"),
    ("ss", "05"),
    ("s", "5"),
    ("SSS", "000"),
    ("ZZZ", "MST"),
    ("ZZ", "-0700"),
    ("A", "PM"),
    ("a", "pm"),
];

const EXAMPLE_LAYOUTS: [&str; 26] = [
    RFC3339,
    RFC3339_NANO,
    "2006-01-02T15:04:05",
    "2006-01-02 15:04:05",
    "2006-01-02 15:04",
    "2006-01-02",
    "2006/01/02",
    "01/02/2006 15:04:05",
    "01/02/2006 15:04",
    "01/02/2006",
    "02/01/2006",
    "02-01-2006",
    "01-02-2006",
    "January 2, 2006",
    "January 2 2006",
    "Jan 2, 2006",
    "Jan 2 2006",
    "2 January 2006",
    "2 Jan 2006",
    "15:04:05",
    "15:04",
    "03:04 PM",
    "3:04 PM",
    RFC1123Z,
    RFC1123,
    "2006",
];

/// Go's `strings.TrimSpace`.
fn trim_space(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}

/// `strings.ToLower(s) == name`, without building the lowered string.
fn lower_eq(s: &str, name: &str) -> bool {
    let mut lowered = s.chars().map(|c| c.to_lowercase().next().unwrap_or(c));
    let mut want = name.chars();
    loop {
        match (lowered.next(), want.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// panmail's `goLayout`, handing the Go layout to `f`. A token layout is
/// translated into a stack buffer, so this allocates nothing.
/// Layouts a thread has formatted with, resolved and cut into chunks:
/// templates use a handful, over and over. Long layouts are not kept.
const CACHED_LAYOUTS: usize = 64;
const CACHED_LAYOUT_LEN: usize = 128;

type LayoutCache = (Vec<(Box<str>, layout::Compiled)>, usize);

thread_local! {
    static LAYOUTS: std::cell::RefCell<LayoutCache> =
        const { std::cell::RefCell::new((Vec::new(), 0)) };
}

fn with_compiled(layout: &str, f: impl FnOnce(&layout::Compiled)) {
    LAYOUTS.with(|cell| {
        let Ok(mut cache) = cell.try_borrow_mut() else {
            return f(&with_go_layout(layout, layout::Compiled::new));
        };
        let (entries, next) = &mut *cache;
        let at = match entries.iter().position(|(k, _)| **k == *layout) {
            Some(at) => at,
            None if layout.len() > CACHED_LAYOUT_LEN => return f(&with_go_layout(layout, layout::Compiled::new)),
            None => {
                let entry = (Box::from(layout), with_go_layout(layout, layout::Compiled::new));
                if entries.len() < CACHED_LAYOUTS {
                    entries.push(entry);
                    entries.len() - 1
                } else {
                    *next = (*next + 1) % CACHED_LAYOUTS;
                    if let Some(slot) = entries.get_mut(*next) {
                        *slot = entry;
                    }
                    *next
                }
            }
        };
        match entries.get(at) {
            Some((_, c)) => f(c),
            None => f(&with_go_layout(layout, layout::Compiled::new)),
        }
    });
}

fn with_go_layout<T>(layout: &str, f: impl FnOnce(&str) -> T) -> T {
    let trimmed = trim_space(layout);
    if trimmed.is_empty() {
        return f(RFC3339);
    }
    if let Some((_, l)) = NAMED.iter().find(|(n, _)| lower_eq(trimmed, n)) {
        return f(l);
    }
    let mut buf = [0u8; 512];
    if let Some(n) = token_layout(layout, &mut buf) {
        if let Some(l) = buf.get(..n).and_then(|b| core::str::from_utf8(b).ok()) {
            return f(l);
        }
    }
    if let Some(l) = EXAMPLE_LAYOUTS.iter().find(|c| layout::parse(c, layout).is_some()) {
        return f(l);
    }
    f(layout)
}

/// panmail's `tokenLayout`: the translated length in `buf`, or `None` when
/// the layout is not written in the token dialect (or does not fit).
fn token_layout(layout: &str, buf: &mut [u8]) -> Option<usize> {
    let b = layout.as_bytes();
    let mut i = 0;
    let mut n = 0;
    let mut saw = false;
    let mut put = |s: &[u8], n: &mut usize| -> Option<()> {
        buf.get_mut(*n..*n + s.len())?.copy_from_slice(s);
        *n += s.len();
        Some(())
    };
    while let Some(&c) = b.get(i) {
        if !c.is_ascii_alphabetic() {
            put(&[c], &mut n)?;
            i += 1;
            continue;
        }
        let rest = b.get(i..).unwrap_or_default();
        let (tok, go) = TOKENS.iter().find(|(t, _)| rest.starts_with(t.as_bytes()))?;
        put(go.as_bytes(), &mut n)?;
        i += tok.len();
        saw = true;
    }
    saw.then_some(n)
}

/// panmail's `formatDate`: `value` formatted with `layout`, read in `zone`
/// when one is given, appended to `out`.
pub fn format_date(value: &Data, layout: &str, zone: Option<&str>, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut when = as_time(value)?;
    if let Some(z) = zone.filter(|z| !z.is_empty()) {
        when.loc = load_location(z)?;
    }
    when.format(layout, out);
    Ok(())
}

/// panmail's `inZone`: `value` read in `zone`.
pub fn in_zone(value: &Data, zone: &str) -> Result<Time, Error> {
    let mut when = as_time(value)?;
    when.loc = load_location(zone)?;
    Ok(when)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt(v: &str, layout: &str, zone: Option<&str>) -> String {
        let mut out = Vec::new();
        match format_date(&Data::Str(v.into()), layout, zone, &mut out) {
            Ok(()) => String::from_utf8(out).unwrap_or_default(),
            Err(e) => format!("error: {e}"),
        }
    }

    #[test]
    fn basics() {
        assert_eq!(fmt("2026-12-01T09:30:00Z", "date", None), "2026-12-01");
        assert_eq!(fmt("2026-12-01T09:30:00Z", "2026-12-01", None), "2026-12-01");
        assert_eq!(fmt("2026-12-01T09:30:00Z", "DD/MM/YYYY HH:mm", None), "01/12/2026 09:30");
        assert_eq!(fmt("2026-12-01T09:30:00Z", "Mon, 02 Jan 2006 15:04:05 MST", None), "Tue, 01 Dec 2026 09:30:00 UTC");
        assert_eq!(fmt("2026-12-01T09:30:00+07:00", "rfc3339", None), "2026-12-01T09:30:00+07:00");
        assert_eq!(fmt("2026-12-01T09:30:00Z", "kitchen", None), "9:30AM");
        assert!(fmt("yesterday", "date", None).starts_with("error"));
    }
}
