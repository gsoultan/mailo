//! Dates in templates: panmail's `formatDate` and `inZone` helpers, and the
//! calendar, layouts and time zones they stand on.
//!
//! A layout can be a name (`date`, `long`), tokens (`DD/MM/YYYY`), an example
//! date, or an example in the style of Go's `time` package.

mod civil;
mod layout;
mod zone;

use std::sync::{Arc, OnceLock};

use layout::Layout;
use zone::{Abbrev, Zone};

use crate::{Data, Error};

/// Where a moment is read.
#[derive(Debug, Clone)]
enum Where {
    Utc,
    /// An offset that came with the text, and its name if it had one.
    Fixed(Abbrev, i32),
    Zone(Arc<Zone>),
}

/// The calendar arithmetic cannot overflow within this many seconds of 1970,
/// which is 250 million years.
const MAX_SEC: i64 = 8_000_000_000_000_000;

/// A moment, and the time zone to show it in.
#[derive(Debug, Clone)]
pub struct Time {
    sec: i64,
    nsec: u32,
    place: Where,
}

impl Time {
    /// From Unix seconds and nanoseconds, in UTC. Seconds are held to within
    /// 250 million years of 1970, and nanoseconds to below one second.
    pub fn from_unix(sec: i64, nsec: u32) -> Time {
        Time { sec: sec.clamp(-MAX_SEC, MAX_SEC), nsec: nsec.min(999_999_999), place: Where::Utc }
    }

    /// Unix seconds.
    pub fn unix(&self) -> i64 {
        self.sec
    }

    /// Nanoseconds within the second.
    pub(crate) fn nanosecond(&self) -> u32 {
        self.nsec
    }

    /// The same moment read in `zone` (an IANA name, "UTC" or "").
    pub fn in_zone(&self, zone: &str) -> Result<Time, Error> {
        Ok(Time { place: load_location(zone)?, ..*self })
    }

    /// Append the time in the layout an example in the style of Go's `time`
    /// package gives, such as `Jan 2, 2006 15:04`.
    pub fn format_go(&self, layout: &str, out: &mut Vec<u8>) {
        Layout::new(layout).write(self, out);
    }

    /// Append the time in a layout as an author writes it: a name such as
    /// "date", tokens such as "DD/MM/YYYY", an example date, or what
    /// [`Time::format_go`] takes.
    pub fn format(&self, layout: &str, out: &mut Vec<u8>) {
        with_layout(layout, |l| l.write(self, out));
    }

    /// Read `value` in exactly the layout [`Time::format_go`] would write.
    /// Without a zone it is taken as UTC.
    pub fn parse_go(layout: &str, value: &str) -> Option<Time> {
        Layout::new(layout).read(value)
    }

    /// Append the time in full: `2006-01-02 15:04:05.999999999 -0700 MST`.
    pub fn write_string(&self, out: &mut Vec<u8>) {
        static FULL: OnceLock<Layout> = OnceLock::new();
        FULL.get_or_init(|| Layout::new("2006-01-02 15:04:05.999999999 -0700 MST")).write(self, out);
    }

    /// The zone's abbreviation, if it has one, and its offset in seconds.
    fn zone(&self) -> (&[u8], i32) {
        match &self.place {
            Where::Utc => (b"UTC", 0),
            Where::Fixed(name, offset) => (name.as_bytes(), *offset),
            Where::Zone(zone) => {
                let period = zone.at(self.sec);
                (period.name.as_bytes(), period.offset)
            }
        }
    }

    /// The IANA name of the zone; empty for an offset that came with the text.
    pub(crate) fn zone_name(&self) -> &str {
        match &self.place {
            Where::Utc => "UTC",
            Where::Fixed(..) => "",
            Where::Zone(zone) => &zone.name,
        }
    }

    /// Whether it is the same moment, shown in the same zone.
    pub(crate) fn same(&self, other: &Time) -> bool {
        let zones = || self.zone_name() == other.zone_name() && self.zone() == other.zone();
        self.sec == other.sec && self.nsec == other.nsec && zones()
    }

    /// The calendar and clock where the time is read.
    pub(crate) fn clock(&self) -> Clock<'_> {
        let (zone, offset) = self.zone();
        let local = self.sec + i64::from(offset);
        let (days, second) = (local.div_euclid(86_400), local.rem_euclid(86_400) as u32);
        let civil::Date { year, month, day } = civil::date(days);
        Clock {
            days,
            year,
            month: month.into(),
            day: day.into(),
            hour: second / 3_600,
            minute: second / 60 % 60,
            second: second % 60,
            offset,
            zone,
        }
    }
}

/// What a calendar and a clock on the wall show.
pub(crate) struct Clock<'a> {
    days: i64,
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    offset: i32,
    zone: &'a [u8],
}

impl Clock<'_> {
    /// From 1.
    pub fn year_day(&self) -> u32 {
        (self.days - civil::days(self.year, 1, 1) + 1) as u32
    }

    /// 0 for Sunday.
    pub fn weekday(&self) -> u32 {
        civil::weekday(self.days).into()
    }
}

fn load_location(name: &str) -> Result<Where, Error> {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Ok(Where::Utc);
    }
    match zone::load(name) {
        Some(zone) => Ok(Where::Zone(zone)),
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
    let dots = if end < v.len() { "..." } else { "" };
    format!("{}{dots}", crate::gotemplate::text::quote(cut))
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
        when.place = load_location(z)?;
    }
    when.format(layout, out);
    Ok(())
}

/// `inZone` over a template value.
pub(crate) fn in_zone_arg(value: TimeArg<'_>, zone: &str) -> Result<Time, Error> {
    let mut when = as_time_arg(value)?;
    when.place = load_location(zone)?;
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
        crate::number::write_g(n, &mut v);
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
        // With a zone it would be longer than this, or end in `Z`.
        (Some(b'-'), Some(b'-'), Some(b' ')) if s.len() <= 19 && !s.ends_with('Z') => 6..8,
        (Some(b'-'), Some(b'-'), Some(b' ')) => 3..8,
        (Some(b'-'), Some(b'-'), None) => 8..9,
        (Some(b'-'), _, _) => 0..0,
        (Some(b'/'), _, _) => 9..10,
        _ => 10..12,
    };
    static LAYOUTS: OnceLock<Vec<Layout>> = OnceLock::new();
    let layouts = LAYOUTS.get_or_init(|| INPUT_LAYOUTS.iter().map(|l| Layout::new(l)).collect());
    layouts.get(range).unwrap_or_default().iter().find_map(|l| l.read(s))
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

/// `layout` without the white space around it.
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

/// Layouts a thread has formatted with, resolved and cut up: templates use a
/// handful, over and over. Long layouts are not kept.
const CACHED_LAYOUTS: usize = 64;
const CACHED_LAYOUT_LEN: usize = 128;

type LayoutCache = (Vec<(Box<str>, Layout)>, usize);

thread_local! {
    static LAYOUTS: std::cell::RefCell<LayoutCache> =
        const { std::cell::RefCell::new((Vec::new(), 0)) };
}

fn with_layout(layout: &str, f: impl FnOnce(&Layout)) {
    LAYOUTS.with(|cell| {
        let Ok(mut cache) = cell.try_borrow_mut() else {
            return f(&with_go_layout(layout, Layout::new));
        };
        let (entries, next) = &mut *cache;
        let at = match entries.iter().position(|(k, _)| **k == *layout) {
            Some(at) => at,
            None if layout.len() > CACHED_LAYOUT_LEN => return f(&with_go_layout(layout, Layout::new)),
            None => {
                let entry = (Box::from(layout), with_go_layout(layout, Layout::new));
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
            None => f(&with_go_layout(layout, Layout::new)),
        }
    });
}

/// panmail's `goLayout`, handing the layout it settles on to `f`.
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
    if let Some(l) = EXAMPLE_LAYOUTS.iter().find(|l| Layout::new(l).read(layout).is_some()) {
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
        when.place = load_location(z)?;
    }
    when.format(layout, out);
    Ok(())
}

/// panmail's `inZone`: `value` read in `zone`.
pub fn in_zone(value: &Data, zone: &str) -> Result<Time, Error> {
    let mut when = as_time(value)?;
    when.place = load_location(zone)?;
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
