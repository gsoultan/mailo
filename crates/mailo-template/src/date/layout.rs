//! Go's reference-time layouts: `time.Time.Format` and `time.Parse`,
//! ported from Go's `time/format.go`.

use super::cal::{civil_from_days, days_from_civil, days_in, is_leap, weekday};
use super::{Loc, Time};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Std {
    Month,
    LongMonth,
    NumMonth,
    ZeroMonth,
    WeekDay,
    LongWeekDay,
    Day,
    UnderDay,
    ZeroDay,
    UnderYearDay,
    ZeroYearDay,
    Hour,
    Hour12,
    ZeroHour12,
    Minute,
    ZeroMinute,
    Second,
    ZeroSecond,
    LongYear,
    Year,
    PM,
    Pm,
    Tz,
    Iso8601Tz,
    Iso8601SecondsTz,
    Iso8601ShortTz,
    Iso8601ColonTz,
    Iso8601ColonSecondsTz,
    NumTz,
    NumSecondsTz,
    NumShortTz,
    NumColonTz,
    NumColonSecondsTz,
    /// `.000` (exact digits) or `.999` (trimmed); digits, and ',' or '.'.
    Frac {
        trim: bool,
        digits: usize,
        comma: bool,
    },
}

const STD0X: [Std; 6] = [Std::ZeroMonth, Std::ZeroDay, Std::ZeroHour12, Std::ZeroMinute, Std::ZeroSecond, Std::Year];

pub(crate) const LONG_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const SHORT_MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const LONG_DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn starts_lower(s: &[u8]) -> bool {
    s.first().is_some_and(u8::is_ascii_lowercase)
}

fn digit_at(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// `nextStdChunk`: the literal text before the next element, the element,
/// and the rest. `None` for the element when the layout has no more.
pub(crate) fn next_std_chunk(layout: &str) -> (&str, Option<Std>, &str) {
    let b = layout.as_bytes();
    let at = |i: usize, n: usize| b.get(i..i + n);
    let cut =
        |i: usize, std: Std, n: usize| (layout.get(..i).unwrap_or(""), Some(std), layout.get(i + n..).unwrap_or(""));
    for i in 0..b.len() {
        let c = b.get(i).copied().unwrap_or(0);
        match c {
            b'J' => {
                if at(i, 3) == Some(b"Jan") {
                    if at(i, 7) == Some(b"January") {
                        return cut(i, Std::LongMonth, 7);
                    }
                    if !starts_lower(b.get(i + 3..).unwrap_or_default()) {
                        return cut(i, Std::Month, 3);
                    }
                }
            }
            b'M' => {
                if at(i, 3) == Some(b"Mon") {
                    if at(i, 6) == Some(b"Monday") {
                        return cut(i, Std::LongWeekDay, 6);
                    }
                    if !starts_lower(b.get(i + 3..).unwrap_or_default()) {
                        return cut(i, Std::WeekDay, 3);
                    }
                }
                if at(i, 3) == Some(b"MST") {
                    return cut(i, Std::Tz, 3);
                }
            }
            b'0' => {
                if let Some(&d) = b.get(i + 1) {
                    if (b'1'..=b'6').contains(&d) {
                        if let Some(&std) = STD0X.get((d - b'1') as usize) {
                            return cut(i, std, 2);
                        }
                    }
                }
                if at(i + 1, 2) == Some(b"02") {
                    return cut(i, Std::ZeroYearDay, 3);
                }
            }
            b'1' => {
                if b.get(i + 1) == Some(&b'5') {
                    return cut(i, Std::Hour, 2);
                }
                return cut(i, Std::NumMonth, 1);
            }
            b'2' => {
                if at(i, 4) == Some(b"2006") {
                    return cut(i, Std::LongYear, 4);
                }
                return cut(i, Std::Day, 1);
            }
            b'_' => {
                if b.get(i + 1) == Some(&b'2') {
                    if at(i + 1, 4) == Some(b"2006") {
                        return cut(i + 1, Std::LongYear, 4);
                    }
                    return cut(i, Std::UnderDay, 2);
                }
                if at(i + 1, 2) == Some(b"_2") {
                    return cut(i, Std::UnderYearDay, 3);
                }
            }
            b'3' => return cut(i, Std::Hour12, 1),
            b'4' => return cut(i, Std::Minute, 1),
            b'5' => return cut(i, Std::Second, 1),
            b'P' => {
                if b.get(i + 1) == Some(&b'M') {
                    return cut(i, Std::PM, 2);
                }
            }
            b'p' => {
                if b.get(i + 1) == Some(&b'm') {
                    return cut(i, Std::Pm, 2);
                }
            }
            b'-' => {
                for (pat, std) in [
                    (&b"-070000"[..], Std::NumSecondsTz),
                    (b"-07:00:00", Std::NumColonSecondsTz),
                    (b"-0700", Std::NumTz),
                    (b"-07:00", Std::NumColonTz),
                    (b"-07", Std::NumShortTz),
                ] {
                    if at(i, pat.len()) == Some(pat) {
                        return cut(i, std, pat.len());
                    }
                }
            }
            b'Z' => {
                for (pat, std) in [
                    (&b"Z070000"[..], Std::Iso8601SecondsTz),
                    (b"Z07:00:00", Std::Iso8601ColonSecondsTz),
                    (b"Z0700", Std::Iso8601Tz),
                    (b"Z07:00", Std::Iso8601ColonTz),
                    (b"Z07", Std::Iso8601ShortTz),
                ] {
                    if at(i, pat.len()) == Some(pat) {
                        return cut(i, std, pat.len());
                    }
                }
            }
            b'.' | b',' => {
                if let Some(&ch) = b.get(i + 1) {
                    if ch == b'0' || ch == b'9' {
                        let mut j = i + 1;
                        while b.get(j) == Some(&ch) {
                            j += 1;
                        }
                        if !digit_at(b, j) {
                            let std = Std::Frac { trim: ch == b'9', digits: (j - (i + 1)) & 0xfff, comma: c == b',' };
                            return cut(i, std, j - i);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (layout, None, "")
}

/// Go's `appendInt`: `x` zero-padded to `width` digits.
pub(crate) fn append_int(b: &mut Vec<u8>, x: i64, width: usize) {
    // Most fields: two digits, or a four-digit year.
    if (0..100).contains(&x) && width <= 2 {
        if x >= 10 || width == 2 {
            b.push(b'0' + (x / 10) as u8);
        }
        b.push(b'0' + (x % 10) as u8);
        return;
    }
    if (1000..10_000).contains(&x) && width <= 4 {
        let x = x as u16;
        b.extend_from_slice(&[
            b'0' + (x / 1000) as u8,
            b'0' + (x / 100 % 10) as u8,
            b'0' + (x / 10 % 10) as u8,
            b'0' + (x % 10) as u8,
        ]);
        return;
    }
    let mut u = x.unsigned_abs();
    if x < 0 {
        b.push(b'-');
    }
    let mut buf = [0u8; 20];
    let mut at = buf.len();
    loop {
        at -= 1;
        if let Some(slot) = buf.get_mut(at) {
            *slot = b'0' + (u % 10) as u8;
        }
        u /= 10;
        if u == 0 || at == 0 {
            break;
        }
    }
    let digits = buf.get(at..).unwrap_or_default();
    for _ in digits.len()..width {
        b.push(b'0');
    }
    b.extend_from_slice(digits);
}

/// `Time.Format`.
pub(crate) fn format(t: &Time, layout: &str, b: &mut Vec<u8>) {
    format_chunks(t, Chunks(Some(layout)), b);
}

/// A layout's chunks, as `next_std_chunk` cuts them.
struct Chunks<'a>(Option<&'a str>);

impl<'a> Iterator for Chunks<'a> {
    type Item = (&'a str, Option<Std>);
    fn next(&mut self) -> Option<Self::Item> {
        let (prefix, std, rest) = next_std_chunk(self.0?);
        self.0 = std.map(|_| rest);
        Some((prefix, std))
    }
}

/// A layout cut into its chunks once, to format with many times.
pub(crate) struct Compiled {
    text: Box<str>,
    items: Box<[(usize, usize, Option<Std>)]>,
}

impl Compiled {
    pub(crate) fn new(layout: &str) -> Compiled {
        let mut items = Vec::new();
        let mut rest = layout;
        loop {
            let (prefix, std, after) = next_std_chunk(rest);
            let start = layout.len() - rest.len();
            items.push((start, start + prefix.len(), std));
            match std {
                Some(_) => rest = after,
                None => break,
            }
        }
        Compiled { text: Box::from(layout), items: items.into_boxed_slice() }
    }

    fn chunks(&self) -> impl Iterator<Item = (&str, Option<Std>)> {
        self.items.iter().map(|&(s, e, std)| (self.text.get(s..e).unwrap_or(""), std))
    }

    pub(crate) fn parse(&self, value: &str) -> Option<Time> {
        parse_chunks(self.chunks(), value)
    }

    pub(crate) fn format(&self, t: &Time, b: &mut Vec<u8>) {
        format_chunks(t, self.chunks(), b);
    }
}

fn format_chunks<'a>(t: &Time, chunks: impl Iterator<Item = (&'a str, Option<Std>)>, b: &mut Vec<u8>) {
    let (name, offset) = t.zone();
    let local = t.sec + i64::from(offset);
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let yday = days - days_from_civil(year, 1, 1) + 1;
    let (hour, min, sec) = (secs / 3600, secs / 60 % 60, secs % 60);
    let month_name = LONG_MONTHS.get((month - 1) as usize).copied().unwrap_or("");
    let day_name = LONG_DAYS.get(weekday(days) as usize).copied().unwrap_or("");
    let hr12 = if hour % 12 == 0 { 12 } else { hour % 12 };
    for (prefix, std) in chunks {
        b.extend_from_slice(prefix.as_bytes());
        let Some(std) = std else { continue };
        match std {
            Std::Year => append_int(b, year.abs() % 100, 2),
            Std::LongYear => append_int(b, year, 4),
            Std::Month => b.extend_from_slice(month_name.get(..3).unwrap_or("").as_bytes()),
            Std::LongMonth => b.extend_from_slice(month_name.as_bytes()),
            Std::NumMonth => append_int(b, month, 0),
            Std::ZeroMonth => append_int(b, month, 2),
            Std::WeekDay => b.extend_from_slice(day_name.get(..3).unwrap_or("").as_bytes()),
            Std::LongWeekDay => b.extend_from_slice(day_name.as_bytes()),
            Std::Day => append_int(b, day, 0),
            Std::UnderDay => {
                if day < 10 {
                    b.push(b' ');
                }
                append_int(b, day, 0);
            }
            Std::ZeroDay => append_int(b, day, 2),
            Std::UnderYearDay => {
                if yday < 100 {
                    b.push(b' ');
                    if yday < 10 {
                        b.push(b' ');
                    }
                }
                append_int(b, yday, 0);
            }
            Std::ZeroYearDay => append_int(b, yday, 3),
            Std::Hour => append_int(b, hour, 2),
            Std::Hour12 => append_int(b, hr12, 0),
            Std::ZeroHour12 => append_int(b, hr12, 2),
            Std::Minute => append_int(b, min, 0),
            Std::ZeroMinute => append_int(b, min, 2),
            Std::Second => append_int(b, sec, 0),
            Std::ZeroSecond => append_int(b, sec, 2),
            Std::PM => b.extend_from_slice(if hour >= 12 { b"PM" } else { b"AM" }),
            Std::Pm => b.extend_from_slice(if hour >= 12 { b"pm" } else { b"am" }),
            Std::Iso8601Tz
            | Std::Iso8601ColonTz
            | Std::Iso8601SecondsTz
            | Std::Iso8601ShortTz
            | Std::Iso8601ColonSecondsTz
            | Std::NumTz
            | Std::NumColonTz
            | Std::NumSecondsTz
            | Std::NumShortTz
            | Std::NumColonSecondsTz => {
                let iso = matches!(
                    std,
                    Std::Iso8601Tz
                        | Std::Iso8601ColonTz
                        | Std::Iso8601SecondsTz
                        | Std::Iso8601ShortTz
                        | Std::Iso8601ColonSecondsTz
                );
                if offset == 0 && iso {
                    b.push(b'Z');
                    continue;
                }
                let mut zone = i64::from(offset) / 60;
                let mut abs = i64::from(offset);
                if zone < 0 {
                    b.push(b'-');
                    zone = -zone;
                    abs = -abs;
                } else {
                    b.push(b'+');
                }
                append_int(b, zone / 60, 2);
                if matches!(
                    std,
                    Std::Iso8601ColonTz | Std::NumColonTz | Std::Iso8601ColonSecondsTz | Std::NumColonSecondsTz
                ) {
                    b.push(b':');
                }
                if !matches!(std, Std::NumShortTz | Std::Iso8601ShortTz) {
                    append_int(b, zone % 60, 2);
                }
                if matches!(
                    std,
                    Std::Iso8601SecondsTz | Std::NumSecondsTz | Std::NumColonSecondsTz | Std::Iso8601ColonSecondsTz
                ) {
                    if matches!(std, Std::NumColonSecondsTz | Std::Iso8601ColonSecondsTz) {
                        b.push(b':');
                    }
                    append_int(b, abs % 60, 2);
                }
            }
            Std::Tz => {
                if !name.is_empty() {
                    b.extend_from_slice(name.as_bytes());
                    continue;
                }
                let mut zone = i64::from(offset) / 60;
                if zone < 0 {
                    b.push(b'-');
                    zone = -zone;
                } else {
                    b.push(b'+');
                }
                append_int(b, zone / 60, 2);
                append_int(b, zone % 60, 2);
            }
            Std::Frac { trim, digits, comma } => append_nano(b, i64::from(t.nsec), trim, digits, comma),
        }
    }
}

fn append_nano(b: &mut Vec<u8>, nsec: i64, trim: bool, n: usize, comma: bool) {
    if trim && (n == 0 || nsec == 0) {
        return;
    }
    let dot = if comma { b',' } else { b'.' };
    b.push(dot);
    let start = b.len();
    append_int(b, nsec, 9);
    if n < 9 {
        b.truncate(start + n);
    }
    if trim {
        while b.last() == Some(&b'0') {
            b.pop();
        }
        if b.last() == Some(&dot) {
            b.pop();
        }
    }
}

// ---- parsing ----------------------------------------------------------------

fn cutspace(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&c| c == b' ').count();
    s.get(n..).unwrap_or_default()
}

fn skip<'v>(mut value: &'v [u8], prefix: &str) -> Option<&'v [u8]> {
    let mut prefix = prefix.as_bytes();
    while let Some(&p) = prefix.first() {
        if p == b' ' {
            if value.first().is_some_and(|&c| c != b' ') {
                return None;
            }
            prefix = cutspace(prefix);
            value = cutspace(value);
            continue;
        }
        if value.first() != Some(&p) {
            return None;
        }
        prefix = prefix.get(1..).unwrap_or_default();
        value = value.get(1..).unwrap_or_default();
    }
    Some(value)
}

fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    let d0 = i64::from(*s.first().filter(|c| c.is_ascii_digit())? - b'0');
    match s.get(1).filter(|c| c.is_ascii_digit()) {
        None if fixed => None,
        None => Some((d0, s.get(1..).unwrap_or_default())),
        Some(&d1) => Some((d0 * 10 + i64::from(d1 - b'0'), s.get(2..).unwrap_or_default())),
    }
}

fn getnum3(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    let mut n = 0i64;
    let mut i = 0;
    while i < 3 && digit_at(s, i) {
        n = n * 10 + i64::from(s.get(i).copied().unwrap_or(b'0') - b'0');
        i += 1;
    }
    if i == 0 || (fixed && i != 3) {
        return None;
    }
    Some((n, s.get(i..).unwrap_or_default()))
}

/// Go's `leadingInt`.
fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut x: u64 = 0;
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if !c.is_ascii_digit() {
            break;
        }
        if x > (1u64 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(c - b'0');
        if x > 1u64 << 63 {
            return None;
        }
        i += 1;
    }
    Some((x, s.get(i..).unwrap_or_default()))
}

/// Go's `atoi` in package time.
fn atoi(s: &[u8]) -> Option<i64> {
    let (neg, s) = match s.first() {
        Some(b'-') => (true, s.get(1..).unwrap_or_default()),
        Some(b'+') => (false, s.get(1..).unwrap_or_default()),
        _ => (false, s),
    };
    let (q, rem) = leading_int(s)?;
    if !rem.is_empty() {
        return None;
    }
    let x = q as i64;
    Some(if neg { x.wrapping_neg() } else { x })
}

fn lookup<'v>(tab: &[&str], val: &'v [u8]) -> Option<(i64, &'v [u8])> {
    for (i, v) in tab.iter().enumerate() {
        let v = v.as_bytes();
        if let Some(head) = val.get(..v.len()) {
            if head
                .iter()
                .zip(v)
                .all(|(&a, &b)| a == b || ((a | 0x20) == (b | 0x20) && (a | 0x20).is_ascii_lowercase()))
            {
                return Some((i as i64, val.get(v.len()..).unwrap_or_default()));
            }
        }
    }
    None
}

fn parse_signed_offset(value: &[u8]) -> usize {
    match value.first() {
        Some(b'-' | b'+') => {}
        _ => return 0,
    }
    let rest = value.get(1..).unwrap_or_default();
    let Some((x, rem)) = leading_int(rest) else { return 0 };
    if rem.len() == rest.len() || x > 23 {
        return 0;
    }
    value.len() - rem.len()
}

fn parse_time_zone(value: &[u8]) -> Option<usize> {
    if value.len() < 3 {
        return None;
    }
    if matches!(value.get(..4), Some(b"ChST" | b"MeST")) {
        return Some(4);
    }
    if value.get(..3) == Some(b"GMT") {
        let rest = value.get(3..).unwrap_or_default();
        return Some(if rest.is_empty() { 3 } else { 3 + parse_signed_offset(rest) });
    }
    if matches!(value.first(), Some(b'+' | b'-')) {
        let n = parse_signed_offset(value);
        return (n > 0).then_some(n);
    }
    let upper = value.iter().take(6).take_while(|c| c.is_ascii_uppercase()).count();
    match upper {
        5 if value.get(4) == Some(&b'T') => Some(5),
        4 if value.get(3) == Some(&b'T') || value.get(..4) == Some(b"WITA") => Some(4),
        3 => Some(3),
        _ => None,
    }
}

fn parse_nanoseconds(value: &[u8], nbytes: usize) -> Option<i64> {
    if !matches!(value.first(), Some(b'.' | b',')) {
        return None;
    }
    let nbytes = nbytes.min(10);
    let mut ns = atoi(value.get(1..nbytes)?)?;
    if ns < 0 {
        return None;
    }
    for _ in 0..10 - nbytes {
        ns *= 10;
    }
    Some(ns)
}

/// `time.Parse(layout, value)`, with the local zone taken to be UTC (as on
/// a server without a TZ setting). `None` where Go returns an error.
pub(crate) fn parse(layout: &str, value: &str) -> Option<Time> {
    parse_chunks(Chunks(Some(layout)), value)
}

fn parse_chunks<'a>(chunks: impl Iterator<Item = (&'a str, Option<Std>)>, value: &str) -> Option<Time> {
    let mut chunks = chunks.peekable();
    let mut value = value.as_bytes();
    let (mut year, mut month, mut day, mut yday) = (0i64, -1i64, -1i64, -1i64);
    let (mut hour, mut min, mut sec, mut nsec) = (0i64, 0i64, 0i64, 0i64);
    let (mut am, mut pm) = (false, false);
    let mut utc = false;
    let mut zone_offset: Option<i64> = None;
    let mut zone_name: &[u8] = b"";
    while let Some((prefix, std)) = chunks.next() {
        value = skip(value, prefix)?;
        let Some(std) = std else {
            if !value.is_empty() {
                return None;
            }
            break;
        };
        match std {
            Std::Year => {
                let p = value.get(..2)?;
                value = value.get(2..)?;
                year = atoi(p)?;
                year += if year >= 69 { 1900 } else { 2000 };
            }
            Std::LongYear => {
                if value.len() < 4 || !digit_at(value, 0) {
                    return None;
                }
                year = atoi(value.get(..4)?)?;
                value = value.get(4..)?;
            }
            Std::Month => {
                let (m, rest) = lookup(&SHORT_MONTHS, value)?;
                month = m + 1;
                value = rest;
            }
            Std::LongMonth => {
                let (m, rest) = lookup(&LONG_MONTHS, value)?;
                month = m + 1;
                value = rest;
            }
            Std::NumMonth | Std::ZeroMonth => {
                let (m, rest) = getnum(value, std == Std::ZeroMonth)?;
                if m <= 0 || m > 12 {
                    return None;
                }
                month = m;
                value = rest;
            }
            Std::WeekDay => value = lookup(&SHORT_DAYS, value)?.1,
            Std::LongWeekDay => value = lookup(&LONG_DAYS, value)?.1,
            Std::Day | Std::UnderDay | Std::ZeroDay => {
                if std == Std::UnderDay && value.first() == Some(&b' ') {
                    value = value.get(1..)?;
                }
                let (d, rest) = getnum(value, std == Std::ZeroDay)?;
                day = d;
                value = rest;
            }
            Std::UnderYearDay | Std::ZeroYearDay => {
                for _ in 0..2 {
                    if std == Std::UnderYearDay && value.first() == Some(&b' ') {
                        value = value.get(1..)?;
                    }
                }
                let (d, rest) = getnum3(value, std == Std::ZeroYearDay)?;
                yday = d;
                value = rest;
            }
            Std::Hour => {
                let (h, rest) = getnum(value, false)?;
                if h >= 24 {
                    return None;
                }
                hour = h;
                value = rest;
            }
            Std::Hour12 | Std::ZeroHour12 => {
                let (h, rest) = getnum(value, std == Std::ZeroHour12)?;
                if h > 12 {
                    return None;
                }
                hour = h;
                value = rest;
            }
            Std::Minute | Std::ZeroMinute => {
                let (m, rest) = getnum(value, std == Std::ZeroMinute)?;
                if m >= 60 {
                    return None;
                }
                min = m;
                value = rest;
            }
            Std::Second | Std::ZeroSecond => {
                let (s, rest) = getnum(value, std == Std::ZeroSecond)?;
                if s >= 60 {
                    return None;
                }
                sec = s;
                value = rest;
                // A fractional second in the input but not in the layout.
                if value.len() >= 2 && matches!(value.first(), Some(b'.' | b',')) && digit_at(value, 1) {
                    if matches!(chunks.peek(), Some((_, Some(Std::Frac { .. })))) {
                        continue;
                    }
                    let mut n = 2;
                    while digit_at(value, n) {
                        n += 1;
                    }
                    nsec = parse_nanoseconds(value, n)?;
                    value = value.get(n..)?;
                }
            }
            Std::PM | Std::Pm => {
                let p = value.get(..2)?;
                value = value.get(2..)?;
                let (am_s, pm_s): (&[u8], &[u8]) = if std == Std::PM { (b"AM", b"PM") } else { (b"am", b"pm") };
                if p == pm_s {
                    pm = true;
                } else if p == am_s {
                    am = true;
                } else {
                    return None;
                }
            }
            Std::Iso8601Tz
            | Std::Iso8601ShortTz
            | Std::Iso8601ColonTz
            | Std::Iso8601SecondsTz
            | Std::Iso8601ColonSecondsTz
            | Std::NumTz
            | Std::NumShortTz
            | Std::NumColonTz
            | Std::NumSecondsTz
            | Std::NumColonSecondsTz => {
                let iso = matches!(
                    std,
                    Std::Iso8601Tz
                        | Std::Iso8601ShortTz
                        | Std::Iso8601ColonTz
                        | Std::Iso8601SecondsTz
                        | Std::Iso8601ColonSecondsTz
                );
                if iso && value.first() == Some(&b'Z') {
                    value = value.get(1..)?;
                    utc = true;
                    continue;
                }
                let v = value;
                let (sign, hh, mm, ss, rest): (u8, &[u8], &[u8], &[u8], &[u8]) = match std {
                    Std::Iso8601ColonTz | Std::NumColonTz => {
                        if v.len() < 6 || v.get(3) != Some(&b':') {
                            return None;
                        }
                        (*v.first()?, v.get(1..3)?, v.get(4..6)?, b"00", v.get(6..)?)
                    }
                    Std::NumShortTz | Std::Iso8601ShortTz => {
                        if v.len() < 3 {
                            return None;
                        }
                        (*v.first()?, v.get(1..3)?, b"00", b"00", v.get(3..)?)
                    }
                    Std::Iso8601ColonSecondsTz | Std::NumColonSecondsTz => {
                        if v.len() < 9 || v.get(3) != Some(&b':') || v.get(6) != Some(&b':') {
                            return None;
                        }
                        (*v.first()?, v.get(1..3)?, v.get(4..6)?, v.get(7..9)?, v.get(9..)?)
                    }
                    Std::Iso8601SecondsTz | Std::NumSecondsTz => {
                        if v.len() < 7 {
                            return None;
                        }
                        (*v.first()?, v.get(1..3)?, v.get(3..5)?, v.get(5..7)?, v.get(7..)?)
                    }
                    _ => {
                        if v.len() < 5 {
                            return None;
                        }
                        (*v.first()?, v.get(1..3)?, v.get(3..5)?, b"00", v.get(5..)?)
                    }
                };
                value = rest;
                let hr = getnum(hh, true)?.0;
                let mi = getnum(mm, true)?.0;
                let se = getnum(ss, true)?.0;
                if hr > 24 || mi > 60 || se > 60 {
                    return None;
                }
                let off = (hr * 60 + mi) * 60 + se;
                zone_offset = Some(match sign {
                    b'+' => off,
                    b'-' => -off,
                    _ => return None,
                });
            }
            Std::Tz => {
                if value.get(..3) == Some(b"UTC") {
                    utc = true;
                    value = value.get(3..)?;
                    continue;
                }
                let n = parse_time_zone(value)?;
                zone_name = value.get(..n)?;
                value = value.get(n..)?;
            }
            Std::Frac { digits, trim: false, .. } => {
                let n = 1 + digits;
                if value.len() < n {
                    return None;
                }
                nsec = parse_nanoseconds(value, n)?;
                value = value.get(n..)?;
            }
            Std::Frac { trim: true, .. } => {
                if value.len() < 2 || !matches!(value.first(), Some(b'.' | b',')) || !digit_at(value, 1) {
                    continue;
                }
                let mut i = 0;
                while digit_at(value, i + 1) {
                    i += 1;
                }
                nsec = parse_nanoseconds(value, 1 + i)?;
                value = value.get(1 + i..)?;
            }
        }
    }
    if pm && hour < 12 {
        hour += 12;
    } else if am && hour == 12 {
        hour = 0;
    }
    if yday >= 0 {
        let mut y = yday;
        let mut m = 0;
        let mut d = 0;
        if is_leap(year) {
            if y == 31 + 29 {
                m = 2;
                d = 29;
            } else if y > 31 + 29 {
                y -= 1;
            }
        }
        if !(1..=365).contains(&y) {
            return None;
        }
        if m == 0 {
            m = (y - 1) / 31 + 1;
            if days_before(m + 1) < y {
                m += 1;
            }
            d = y - days_before(m);
        }
        if month >= 0 && month != m {
            return None;
        }
        month = m;
        if day >= 0 && day != d {
            return None;
        }
        day = d;
    } else {
        if month < 0 {
            month = 1;
        }
        if day < 0 {
            day = 1;
        }
    }
    if day < 1 || day > days_in(month, year) {
        return None;
    }
    let base = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    let nsec = nsec as u32;
    if utc {
        return Some(Time { sec: base, nsec, loc: Loc::Utc });
    }
    if let Some(off) = zone_offset {
        // The local zone is UTC: an offset of zero with no other name is it.
        let sec = base - off;
        if off == 0 && zone_name.is_empty() {
            return Some(Time { sec, nsec, loc: Loc::Utc });
        }
        return Some(Time { sec, nsec, loc: Loc::fixed(zone_name, off as i32) });
    }
    if !zone_name.is_empty() {
        let mut offset = 0;
        if zone_name.len() > 3 && zone_name.get(..3) == Some(b"GMT") {
            offset = atoi(zone_name.get(3..)?).unwrap_or(0) * 3600;
        }
        return Some(Time { sec: base, nsec, loc: Loc::fixed(zone_name, offset as i32) });
    }
    Some(Time { sec: base, nsec, loc: Loc::Utc })
}

/// Go's `daysBefore`: days in the months before `m` (1..=13), non-leap.
fn days_before(m: i64) -> i64 {
    const T: [i64; 14] = [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    T.get(m as usize).copied().unwrap_or(365)
}
