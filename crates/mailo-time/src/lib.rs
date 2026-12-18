//! Dates for email and HTTP, without a calendar library.
//!
//! * [`write_rfc5322`]: `Date:` header values (`Fri, 18 Dec 2026 12:20:36 +0000`).
//! * [`parse_rfc5322`]: the same, plus the obsolete forms RFC 5322 §4.3 allows.
//! * [`parse_http_date`]: `Retry-After` and other HTTP dates (RFC 9110 §5.6.7).
//! * [`write_amz_date`]: AWS SigV4's `YYYYMMDDTHHMMSSZ`.
//!
//! Everything works on Unix seconds in UTC and writes into a caller buffer.
#![forbid(unsafe_code)]
#![no_std]

/// A UTC calendar date and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    /// Year, e.g. 2026.
    pub year: i64,
    /// 1–12.
    pub month: u8,
    /// 1–31.
    pub day: u8,
    /// 0–23.
    pub hour: u8,
    /// 0–59.
    pub minute: u8,
    /// 0–60 (60 for a leap second in parsed input).
    pub second: u8,
    /// 0 = Sunday … 6 = Saturday.
    pub weekday: u8,
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
pub const fn days_from_civil(y: i64, m: u8, d: u8) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The UTC date and time of a Unix timestamp.
pub const fn from_unix(secs: i64) -> DateTime {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    DateTime {
        year: y,
        month: m as u8,
        day: d as u8,
        hour: (rem / 3600) as u8,
        minute: (rem / 60 % 60) as u8,
        second: (rem % 60) as u8,
        weekday: (days + 4).rem_euclid(7) as u8,
    }
}

/// Unix seconds of a UTC date and time. Does not check ranges.
pub const fn to_unix(dt: &DateTime) -> i64 {
    days_from_civil(dt.year, dt.month, dt.day) * 86_400
        + dt.hour as i64 * 3600
        + dt.minute as i64 * 60
        + dt.second as i64
}

const DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8; 3]; 12] =
    [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];

#[inline]
fn two(v: u8) -> [u8; 2] {
    [b'0' + v / 10 % 10, b'0' + v % 10]
}

/// Bytes written by [`write_rfc5322`] for years 1000–9999.
pub const RFC5322_LEN: usize = 31;

/// Write `Fri, 18 Dec 2026 12:20:36 +0000` into `out` and return the
/// number of bytes written. `out` must hold [`RFC5322_LEN`] bytes; years
/// outside 0–9999 are clamped.
pub fn write_rfc5322(secs: i64, out: &mut [u8; RFC5322_LEN]) -> usize {
    let dt = from_unix(secs);
    let wd = DAYS.get(dt.weekday as usize).copied().unwrap_or(b"Thu");
    let mo = MONTHS.get(dt.month.saturating_sub(1) as usize).copied().unwrap_or(b"Jan");
    let y = dt.year.clamp(0, 9999) as u16;
    let [d0, d1] = two(dt.day);
    let [h0, h1] = two(dt.hour);
    let [m0, m1] = two(dt.minute);
    let [s0, s1] = two(dt.second);
    let y = [b'0' + (y / 1000) as u8, b'0' + (y / 100 % 10) as u8, b'0' + (y / 10 % 10) as u8, b'0' + (y % 10) as u8];
    *out = [
        wd[0], wd[1], wd[2], b',', b' ', d0, d1, b' ', mo[0], mo[1], mo[2], b' ', y[0], y[1], y[2], y[3], b' ', h0, h1,
        b':', m0, m1, b':', s0, s1, b' ', b'+', b'0', b'0', b'0', b'0',
    ];
    RFC5322_LEN
}

/// Write AWS SigV4's `20261218T122036Z` (16 bytes).
pub fn write_amz_date(secs: i64, out: &mut [u8; 16]) {
    let dt = from_unix(secs);
    let y = dt.year.clamp(0, 9999) as u16;
    let [mo0, mo1] = two(dt.month);
    let [d0, d1] = two(dt.day);
    let [h0, h1] = two(dt.hour);
    let [m0, m1] = two(dt.minute);
    let [s0, s1] = two(dt.second);
    *out = [
        b'0' + (y / 1000) as u8,
        b'0' + (y / 100 % 10) as u8,
        b'0' + (y / 10 % 10) as u8,
        b'0' + (y % 10) as u8,
        mo0,
        mo1,
        d0,
        d1,
        b'T',
        h0,
        h1,
        m0,
        m1,
        s0,
        s1,
        b'Z',
    ];
}

/// A date that could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError;

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid date")
    }
}

struct Cursor<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    /// Skip whitespace and RFC 5322 comments.
    fn skip_cfws(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.i += 1,
                Some(b'(') => {
                    let mut depth = 0u32;
                    while let Some(c) = self.peek() {
                        self.i += 1;
                        match c {
                            b'(' => depth += 1,
                            b')' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    break;
                                }
                            }
                            b'\\' => self.i += 1,
                            _ => {}
                        }
                    }
                }
                _ => return,
            }
        }
    }
    fn number(&mut self, min: usize, max: usize) -> Option<u32> {
        let start = self.i;
        let mut v: u32 = 0;
        while let Some(c @ b'0'..=b'9') = self.peek() {
            if self.i - start >= max {
                return None;
            }
            v = v * 10 + u32::from(c - b'0');
            self.i += 1;
        }
        if self.i - start < min { None } else { Some(v) }
    }
    fn word(&mut self) -> &'a [u8] {
        let start = self.i;
        while let Some(b'a'..=b'z' | b'A'..=b'Z') = self.peek() {
            self.i += 1;
        }
        self.s.get(start..self.i).unwrap_or_default()
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
}

fn month_of(w: &[u8]) -> Option<u8> {
    MONTHS
        .iter()
        .position(|m| w.len() >= 3 && w.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(m.as_slice())))
        .map(|i| i as u8 + 1)
}

fn days_in_month(y: i64, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

fn zone_offset(c: &mut Cursor<'_>) -> Option<i64> {
    match c.peek() {
        Some(sign @ (b'+' | b'-')) => {
            c.i += 1;
            let v = c.number(4, 4)? as i64;
            let off = (v / 100) * 3600 + (v % 100) * 60;
            Some(if sign == b'-' { -off } else { off })
        }
        _ => {
            let w = c.word();
            let up = |s: &[u8]| w.eq_ignore_ascii_case(s);
            Some(if up(b"UT") || up(b"GMT") || up(b"Z") || w.is_empty() {
                0
            } else if up(b"EDT") {
                -4 * 3600
            } else if up(b"EST") || up(b"CDT") {
                -5 * 3600
            } else if up(b"CST") || up(b"MDT") {
                -6 * 3600
            } else if up(b"MST") || up(b"PDT") {
                -7 * 3600
            } else if up(b"PST") {
                -8 * 3600
            } else {
                // Military and unknown zones mean "no information" (§4.3).
                0
            })
        }
    }
}

/// Parse an RFC 5322 date-time (also RFC 2822 and the obsolete forms) into
/// Unix seconds.
pub fn parse_rfc5322(s: &[u8]) -> Result<i64, ParseError> {
    let mut c = Cursor { s, i: 0 };
    c.skip_cfws();
    // Optional day-of-week.
    let save = c.i;
    let w = c.word();
    if !w.is_empty() {
        c.skip_cfws();
        if !c.eat(b',') {
            c.i = save;
        }
    }
    c.skip_cfws();
    let day = c.number(1, 2).ok_or(ParseError)? as u8;
    c.skip_cfws();
    let month = month_of(c.word()).ok_or(ParseError)?;
    c.skip_cfws();
    let ystart = c.i;
    let mut year = i64::from(c.number(2, 4).ok_or(ParseError)?);
    match c.i - ystart {
        2 => year += if year < 50 { 2000 } else { 1900 },
        3 => year += 1900,
        _ => {}
    }
    c.skip_cfws();
    let hour = c.number(1, 2).ok_or(ParseError)? as u8;
    c.skip_cfws();
    if !c.eat(b':') {
        return Err(ParseError);
    }
    c.skip_cfws();
    let minute = c.number(1, 2).ok_or(ParseError)? as u8;
    c.skip_cfws();
    let second = if c.eat(b':') {
        c.skip_cfws();
        c.number(1, 2).ok_or(ParseError)? as u8
    } else {
        0
    };
    c.skip_cfws();
    let off = zone_offset(&mut c).ok_or(ParseError)?;
    if day == 0 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 60 {
        return Err(ParseError);
    }
    let dt = DateTime { year, month, day, hour, minute, second, weekday: 0 };
    Ok(to_unix(&dt) - off)
}

/// Parse an HTTP date (IMF-fixdate, RFC 850 or asctime) into Unix seconds.
pub fn parse_http_date(s: &[u8]) -> Result<i64, ParseError> {
    if let Ok(v) = parse_rfc5322(s) {
        return Ok(v);
    }
    let mut c = Cursor { s, i: 0 };
    c.skip_cfws();
    let _ = c.word();
    c.skip_cfws();
    if c.eat(b',') {
        // RFC 850: Sunday, 06-Nov-94 08:49:37 GMT
        c.skip_cfws();
        let day = c.number(2, 2).ok_or(ParseError)? as u8;
        if !c.eat(b'-') {
            return Err(ParseError);
        }
        let month = month_of(c.word()).ok_or(ParseError)?;
        if !c.eat(b'-') {
            return Err(ParseError);
        }
        let y = i64::from(c.number(2, 2).ok_or(ParseError)?);
        let year = if y < 70 { 2000 + y } else { 1900 + y };
        c.skip_cfws();
        let hour = c.number(2, 2).ok_or(ParseError)? as u8;
        let minute = if c.eat(b':') { c.number(2, 2).ok_or(ParseError)? as u8 } else { return Err(ParseError) };
        let second = if c.eat(b':') { c.number(2, 2).ok_or(ParseError)? as u8 } else { return Err(ParseError) };
        if day == 0 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 60 {
            return Err(ParseError);
        }
        return Ok(to_unix(&DateTime { year, month, day, hour, minute, second, weekday: 0 }));
    }
    // asctime: Sun Nov  6 08:49:37 1994
    let month = month_of(c.word()).ok_or(ParseError)?;
    c.skip_cfws();
    let day = c.number(1, 2).ok_or(ParseError)? as u8;
    c.skip_cfws();
    let hour = c.number(2, 2).ok_or(ParseError)? as u8;
    let minute = if c.eat(b':') { c.number(2, 2).ok_or(ParseError)? as u8 } else { return Err(ParseError) };
    let second = if c.eat(b':') { c.number(2, 2).ok_or(ParseError)? as u8 } else { return Err(ParseError) };
    c.skip_cfws();
    let year = i64::from(c.number(4, 4).ok_or(ParseError)?);
    if day == 0 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 60 {
        return Err(ParseError);
    }
    Ok(to_unix(&DateTime { year, month, day, hour, minute, second, weekday: 0 }))
}

/// The current Unix time in seconds, or 0 if the clock is before 1970.
#[cfg(feature = "std")]
pub fn now() -> i64 {
    extern crate std;
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_every_day_for_600_years() {
        let mut secs = days_from_civil(1700, 1, 1) * 86_400 + 3_661;
        let end = days_from_civil(2300, 1, 1) * 86_400;
        while secs < end {
            let dt = from_unix(secs);
            assert_eq!(to_unix(&dt), secs);
            let mut buf = [0u8; RFC5322_LEN];
            write_rfc5322(secs, &mut buf);
            assert_eq!(parse_rfc5322(&buf), Ok(secs), "{}", core::str::from_utf8(&buf).unwrap_or(""));
            secs += 86_400 + 7;
        }
    }

    #[test]
    fn known_values() {
        let mut b = [0u8; RFC5322_LEN];
        write_rfc5322(1_797_596_436, &mut b);
        assert_eq!(&b, b"Fri, 18 Dec 2026 12:20:36 +0000");
        let mut a = [0u8; 16];
        write_amz_date(1_797_596_436, &mut a);
        assert_eq!(&a, b"20261218T122036Z");
        assert_eq!(from_unix(0).weekday, 4);
    }

    #[test]
    fn parses_variants() {
        let base = parse_rfc5322(b"Fri, 18 Dec 2026 12:20:36 +0000");
        assert_eq!(base, Ok(1_797_596_436));
        assert_eq!(parse_rfc5322(b"18 Dec 2026 13:20:36 +0100"), base);
        assert_eq!(parse_rfc5322(b"Fri, 18 Dec 2026 07:20:36 EST"), base);
        assert_eq!(parse_rfc5322(b" Fri , 18 Dec 26 12:20:36 GMT (comment)"), base);
        assert_eq!(parse_http_date(b"Friday, 18-Dec-26 12:20:36 GMT"), base);
        assert_eq!(parse_http_date(b"Fri Dec 18 12:20:36 2026"), base);
        assert!(parse_rfc5322(b"31 Feb 2026 00:00:00 +0000").is_err());
        assert!(parse_rfc5322(b"").is_err());
        assert!(parse_rfc5322(b"((((((").is_err());
    }
}
