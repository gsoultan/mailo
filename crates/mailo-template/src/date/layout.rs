//! Date layouts written as an example: the way `Mon, 02 Jan 2006 15:04 MST`
//! shows one particular moment is the way any other will be shown. The
//! elements a layout may use are those the documentation of Go's `time`
//! package lists, and reading and writing agree with that package.
//!
//! A layout is cut into [`Piece`]s once and then used many times.

use super::zone::Abbrev;
use super::{Time, Where, civil};

const MONTHS: [&str; 12] = [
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
const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/// How a number narrower than its field is filled up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    None,
    Zero,
    Space,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece {
    /// Text between elements: a range of the layout.
    Text(usize, usize),
    Year,
    YearOfCentury,
    MonthName {
        short: bool,
    },
    Month(Fill),
    WeekdayName {
        short: bool,
    },
    Day(Fill),
    DayOfYear(Fill),
    Hour,
    HalfDayHour(Fill),
    HalfDay {
        upper: bool,
    },
    Minute(Fill),
    /// `fraction` says whether the next element, past any text, is one.
    Second {
        fill: Fill,
        fraction: bool,
    },
    /// `.000` or `.999`: with nines, trailing zeros are dropped.
    Fraction {
        mark: u8,
        digits: usize,
        trim: bool,
    },
    /// `-07:00` and its kin. `z` writes UTC as `Z`; `fields` counts hours,
    /// minutes and seconds.
    Offset {
        z: bool,
        colons: bool,
        fields: u8,
    },
    ZoneName,
}

const fn offset(z: bool, colons: bool, fields: u8) -> Piece {
    Piece::Offset { z, colons, fields }
}

/// Every fixed spelling. Where one is the start of another the longer comes
/// first.
const ELEMENTS: [(&str, Piece); 33] = [
    ("2006", Piece::Year),
    ("January", Piece::MonthName { short: false }),
    ("Jan", Piece::MonthName { short: true }),
    ("Monday", Piece::WeekdayName { short: false }),
    ("Mon", Piece::WeekdayName { short: true }),
    ("MST", Piece::ZoneName),
    ("002", Piece::DayOfYear(Fill::Zero)),
    ("01", Piece::Month(Fill::Zero)),
    ("02", Piece::Day(Fill::Zero)),
    ("03", Piece::HalfDayHour(Fill::Zero)),
    ("04", Piece::Minute(Fill::Zero)),
    ("05", Piece::Second { fill: Fill::Zero, fraction: false }),
    ("06", Piece::YearOfCentury),
    ("15", Piece::Hour),
    ("1", Piece::Month(Fill::None)),
    ("2", Piece::Day(Fill::None)),
    ("3", Piece::HalfDayHour(Fill::None)),
    ("4", Piece::Minute(Fill::None)),
    ("5", Piece::Second { fill: Fill::None, fraction: false }),
    ("__2", Piece::DayOfYear(Fill::Space)),
    ("_2", Piece::Day(Fill::Space)),
    ("PM", Piece::HalfDay { upper: true }),
    ("pm", Piece::HalfDay { upper: false }),
    ("-07:00:00", offset(false, true, 3)),
    ("-07:00", offset(false, true, 2)),
    ("-070000", offset(false, false, 3)),
    ("-0700", offset(false, false, 2)),
    ("-07", offset(false, false, 1)),
    ("Z07:00:00", offset(true, true, 3)),
    ("Z07:00", offset(true, true, 2)),
    ("Z070000", offset(true, false, 3)),
    ("Z0700", offset(true, false, 2)),
    ("Z07", offset(true, false, 1)),
];

/// The element `rest` starts with, and its length.
fn element(rest: &str) -> Option<(Piece, usize)> {
    let b = rest.as_bytes();
    if let [mark @ (b'.' | b','), digit @ (b'0' | b'9'), ..] = b {
        let digits = b.iter().skip(1).take_while(|c| *c == digit).count();
        // `.05` is a dot and the seconds.
        if b.get(1 + digits).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        return Some((Piece::Fraction { mark: *mark, digits, trim: *digit == b'9' }, 1 + digits));
    }
    if b.starts_with(b"_2006") {
        return None;
    }
    let (text, piece) = ELEMENTS.iter().find(|(text, _)| rest.starts_with(text))?;
    // `Janet` and `Month` are words.
    let is_short_name = matches!(piece, Piece::MonthName { short: true } | Piece::WeekdayName { short: true });
    if is_short_name && b.get(text.len()).is_some_and(u8::is_ascii_lowercase) {
        return None;
    }
    Some((*piece, text.len()))
}

/// A layout, cut into its elements.
#[derive(Debug, Clone)]
pub(super) struct Layout {
    text: Box<str>,
    pieces: Vec<Piece>,
}

impl Layout {
    pub fn new(layout: &str) -> Layout {
        let mut pieces = Vec::new();
        let (mut text_from, mut at) = (0, 0);
        while let Some(rest) = layout.get(at..).filter(|r| !r.is_empty()) {
            match element(rest) {
                Some((piece, len)) => {
                    if text_from < at {
                        pieces.push(Piece::Text(text_from, at));
                    }
                    pieces.push(piece);
                    at += len;
                    text_from = at;
                }
                None => at += rest.chars().next().map_or(1, char::len_utf8),
            }
        }
        if text_from < at {
            pieces.push(Piece::Text(text_from, at));
        }
        let mut before_fraction = false;
        for piece in pieces.iter_mut().rev() {
            match piece {
                Piece::Text(..) => {}
                Piece::Second { fraction, .. } => {
                    *fraction = before_fraction;
                    before_fraction = false;
                }
                other => before_fraction = matches!(other, Piece::Fraction { .. }),
            }
        }
        Layout { text: Box::from(layout), pieces }
    }

    fn text(&self, from: usize, to: usize) -> &[u8] {
        self.text.as_bytes().get(from..to).unwrap_or_default()
    }

    // ---- writing ----

    pub fn write(&self, t: &Time, out: &mut Vec<u8>) {
        let clock = t.clock();
        for piece in &self.pieces {
            match *piece {
                Piece::Text(from, to) => out.extend_from_slice(self.text(from, to)),
                Piece::Year => {
                    if clock.year < 0 {
                        out.push(b'-');
                    }
                    number(clock.year.unsigned_abs(), 4, b'0', out);
                }
                Piece::YearOfCentury => number(clock.year.unsigned_abs() % 100, 2, b'0', out),
                Piece::MonthName { short } => name(&MONTHS, clock.month.wrapping_sub(1), short, out),
                Piece::WeekdayName { short } => name(&WEEKDAYS, clock.weekday(), short, out),
                Piece::Month(fill) => filled(clock.month, 2, fill, out),
                Piece::Day(fill) => filled(clock.day, 2, fill, out),
                Piece::DayOfYear(fill) => filled(clock.year_day(), 3, fill, out),
                Piece::Hour => filled(clock.hour, 2, Fill::Zero, out),
                Piece::HalfDayHour(fill) => filled((clock.hour + 11) % 12 + 1, 2, fill, out),
                Piece::HalfDay { upper } => out.extend_from_slice(half_day(clock.hour >= 12, upper)),
                Piece::Minute(fill) => filled(clock.minute, 2, fill, out),
                Piece::Second { fill, .. } => filled(clock.second, 2, fill, out),
                Piece::Fraction { mark, digits, trim } => fraction(t.nsec, mark, digits, trim, out),
                Piece::Offset { z: true, .. } if clock.offset == 0 => out.push(b'Z'),
                Piece::Offset { colons, fields, .. } => write_offset(clock.offset, colons, fields, out),
                Piece::ZoneName if clock.zone.is_empty() => write_offset(clock.offset, false, 2, out),
                Piece::ZoneName => out.extend_from_slice(clock.zone),
            }
        }
    }

    // ---- reading ----

    pub fn read(&self, value: &str) -> Option<Time> {
        let mut r = Reader(value.as_bytes());
        let mut found = Found::default();
        for piece in &self.pieces {
            match *piece {
                Piece::Text(from, to) => r.text(self.text(from, to))?,
                Piece::Second { fill, fraction } => {
                    found.second = r.field(fill, 0, 59)?;
                    // A fraction may follow the seconds unannounced.
                    if !fraction {
                        found.nsec = r.any_fraction().unwrap_or(found.nsec);
                    }
                }
                Piece::Fraction { trim: true, .. } => found.nsec = r.any_fraction().unwrap_or(found.nsec),
                Piece::Fraction { digits, trim: false, .. } => found.nsec = r.fraction(digits)?,
                other => found.element(other, &mut r)?,
            }
        }
        if r.0.is_empty() { found.time() } else { None }
    }
}

fn number(mut n: u64, width: usize, fill: u8, out: &mut Vec<u8>) {
    let mut text = [fill; 20];
    let mut used = 0;
    for slot in text.iter_mut().rev() {
        *slot = b'0' + (n % 10) as u8;
        n /= 10;
        used += 1;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(text.get(20 - used.max(width)..).unwrap_or_default());
}

fn filled(n: u32, width: usize, fill: Fill, out: &mut Vec<u8>) {
    if fill == Fill::Zero && width == 2 && n < 100 {
        return out.extend_from_slice(&[b'0' + (n / 10) as u8, b'0' + (n % 10) as u8]);
    }
    match fill {
        Fill::None => number(n.into(), 1, b'0', out),
        Fill::Zero => number(n.into(), width, b'0', out),
        Fill::Space => number(n.into(), width, b' ', out),
    }
}

fn name(names: &[&str], n: u32, short: bool, out: &mut Vec<u8>) {
    let full = names.get(n as usize).copied().unwrap_or("");
    out.extend_from_slice(if short { short_name(full) } else { full.as_bytes() });
}

fn short_name(full: &str) -> &[u8] {
    full.as_bytes().get(..3).unwrap_or_default()
}

fn half_day(after_noon: bool, upper: bool) -> &'static [u8] {
    match (after_noon, upper) {
        (false, true) => b"AM",
        (true, true) => b"PM",
        (false, false) => b"am",
        (true, false) => b"pm",
    }
}

fn fraction(nsec: u32, mark: u8, digits: usize, trim: bool, out: &mut Vec<u8>) {
    let start = out.len();
    out.push(mark);
    number(nsec.into(), 9, b'0', out);
    out.truncate(start + 1 + digits.min(9));
    if trim {
        while out.len() > start + 1 && out.last() == Some(&b'0') {
            out.pop();
        }
        if out.len() == start + 1 {
            out.pop();
        }
    }
}

fn write_offset(offset: i32, colons: bool, fields: u8, out: &mut Vec<u8>) {
    let seconds = u64::from(offset.unsigned_abs());
    // Less than a minute west counts as none.
    out.push(if offset <= -60 { b'-' } else { b'+' });
    for (i, n) in [seconds / 3_600, seconds / 60 % 60, seconds % 60].into_iter().take(fields.into()).enumerate() {
        if colons && i > 0 {
            out.push(b':');
        }
        number(n, 2, b'0', out);
    }
}

/// Text being read from the front.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn eat(&mut self, text: &[u8]) -> bool {
        match self.0.strip_prefix(text) {
            Some(rest) => {
                self.0 = rest;
                true
            }
            None => false,
        }
    }

    /// Text of the layout: a run of spaces stands for one of any length, or
    /// for the end.
    fn text(&mut self, mut want: &[u8]) -> Option<()> {
        if !want.contains(&b' ') {
            return self.eat(want).then_some(());
        }
        while let Some((&c, rest)) = want.split_first() {
            if c == b' ' {
                if self.0.first().is_some_and(|&c| c != b' ') {
                    return None;
                }
                want = after_spaces(want);
                self.0 = after_spaces(self.0);
            } else {
                if self.take(1)? != [c] {
                    return None;
                }
                want = rest;
            }
        }
        Some(())
    }

    /// Exactly `n` digits.
    fn digits(&mut self, n: usize) -> Option<u32> {
        self.take(n)?
            .iter()
            .try_fold(0u32, |sum, c| c.is_ascii_digit().then(|| sum.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))))
    }

    /// A number `n` characters long, the first of which may be a sign: Go
    /// lets one through in a two-digit year and in a fraction.
    fn signed(&mut self, n: usize) -> Option<i32> {
        let sign = match self.0.first()? {
            b'-' => -1,
            b'+' => 1,
            _ => return Some(self.digits(n)? as i32),
        };
        self.take(1)?;
        let digits = n.checked_sub(1).filter(|n| *n > 0)?;
        Some(sign * self.digits(digits)? as i32)
    }

    /// A number of one or two digits, two if it is zero-filled.
    fn field(&mut self, fill: Fill, min: u32, max: u32) -> Option<u32> {
        if fill == Fill::Space {
            self.eat(b" ");
        }
        let two = self.0.get(1).is_some_and(u8::is_ascii_digit);
        let n = self.digits(if two || fill == Fill::Zero { 2 } else { 1 })?;
        (min..=max).contains(&n).then_some(n)
    }

    /// One of `names`, in any case: its place in the list.
    fn name(&mut self, names: &[&str], short: bool) -> Option<u32> {
        let at = names.iter().position(|full| {
            let want = if short { short_name(full) } else { full.as_bytes() };
            self.0.get(..want.len()).is_some_and(|got| got.eq_ignore_ascii_case(want))
        })?;
        self.take(if short { 3 } else { names.get(at)?.len() })?;
        Some(at as u32)
    }

    /// A mark and `digits` digits, in nanoseconds.
    fn fraction(&mut self, digits: usize) -> Option<u32> {
        if !matches!(self.take(1)?, b"." | b",") {
            return None;
        }
        let kept = digits.min(9);
        let n = u32::try_from(self.signed(kept)?).ok()?;
        self.take(digits - kept)?;
        Some(n * 10u32.pow(9 - kept as u32))
    }

    /// A fraction with however many digits are there, if there is one.
    fn any_fraction(&mut self) -> Option<u32> {
        let digits = self.0.iter().skip(1).take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || !matches!(self.0.first(), Some(b'.' | b',')) {
            return None;
        }
        self.fraction(digits)
    }

    /// `+hh`, `+hhmm`, `+hh:mm`…, in seconds.
    fn offset(&mut self, colons: bool, fields: u8) -> Option<i32> {
        let west = match self.take(1)? {
            b"-" => true,
            b"+" => false,
            _ => return None,
        };
        let mut seconds = 0;
        for (i, (max, unit)) in [(24, 3_600), (60, 60), (60, 1)].into_iter().take(fields.into()).enumerate() {
            if colons && i > 0 && !self.eat(b":") {
                return None;
            }
            let n = self.digits(2).filter(|n| *n <= max)?;
            seconds += n as i32 * unit;
        }
        Some(if west { -seconds } else { seconds })
    }

    /// A zone abbreviation.
    fn zone_name(&mut self) -> Option<&'a str> {
        let b = self.0;
        if b.len() < 3 {
            return None;
        }
        let capitals = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
        let len = if b.starts_with(b"UTC") {
            3
        } else if b.starts_with(b"ChST") || b.starts_with(b"MeST") {
            4
        } else if b.starts_with(b"GMT") {
            3 + b.get(3..).map_or(0, signed_hours)
        } else if matches!(b.first(), Some(b'+' | b'-')) {
            signed_hours(b)
        } else {
            match capitals {
                3 => 3,
                4 if b.get(3) == Some(&b'T') || b.starts_with(b"WITA") => 4,
                5 if b.get(4) == Some(&b'T') => 5,
                _ => 0,
            }
        };
        if len == 0 {
            return None;
        }
        core::str::from_utf8(self.take(len)?).ok()
    }
}

fn after_spaces(b: &[u8]) -> &[u8] {
    b.get(b.iter().take_while(|&&c| c == b' ').count()..).unwrap_or_default()
}

/// The length of a sign and a whole number of hours below 24, or 0.
fn signed_hours(b: &[u8]) -> usize {
    let digits = b.iter().skip(1).take_while(|c| c.is_ascii_digit()).count();
    match hours(b) {
        Some(_) if digits > 0 => 1 + digits,
        _ => 0,
    }
}

fn hours(b: &[u8]) -> Option<i32> {
    let (sign, rest) = match b.split_first()? {
        (b'+', rest) => (1, rest),
        (b'-', rest) => (-1, rest),
        _ => return None,
    };
    let n = rest.iter().take_while(|c| c.is_ascii_digit()).fold(0i32, |n, c| (n * 10 + i32::from(c - b'0')).min(1_000));
    (n < 24).then_some(sign * n)
}

/// What reading has found. What is absent is the first or zero.
#[derive(Default)]
struct Found<'a> {
    year: i64,
    month: Option<u32>,
    day: Option<u32>,
    year_day: Option<u32>,
    hour: u32,
    minute: u32,
    second: u32,
    nsec: u32,
    before_noon: bool,
    after_noon: bool,
    utc: bool,
    offset: Option<i32>,
    zone_name: &'a str,
}

impl<'a> Found<'a> {
    fn element(&mut self, piece: Piece, r: &mut Reader<'a>) -> Option<()> {
        match piece {
            Piece::Year => self.year = i64::from(r.digits(4)?),
            Piece::YearOfCentury => {
                let n = i64::from(r.signed(2)?);
                self.year = if n >= 69 { 1900 + n } else { 2000 + n };
            }
            Piece::MonthName { short } => self.month = Some(r.name(&MONTHS, short)? + 1),
            Piece::Month(fill) => self.month = Some(r.field(fill, 1, 12)?),
            // Not checked against the date.
            Piece::WeekdayName { short } => {
                r.name(&WEEKDAYS, short)?;
            }
            // `time` checks it, against the month.
            Piece::Day(fill) => self.day = Some(r.field(fill, 0, 99)?),
            Piece::DayOfYear(fill) => {
                let mut len = 3;
                if fill == Fill::Space {
                    let _ = r.eat(b" ") && r.eat(b" ");
                    len = r.0.iter().take(3).take_while(|c| c.is_ascii_digit()).count().max(1);
                }
                self.year_day = Some(r.digits(len)?);
            }
            Piece::Hour => self.hour = r.field(Fill::None, 0, 23)?,
            Piece::HalfDayHour(fill) => self.hour = r.field(fill, 0, 12)?,
            Piece::HalfDay { upper } => {
                let got = r.take(2)?;
                if got == half_day(true, upper) {
                    self.after_noon = true;
                } else if got == half_day(false, upper) {
                    self.before_noon = true;
                } else {
                    return None;
                }
            }
            Piece::Minute(fill) => self.minute = r.field(fill, 0, 59)?,
            Piece::Offset { z: true, .. } if r.eat(b"Z") => self.utc = true,
            Piece::Offset { colons, fields, .. } => self.offset = Some(r.offset(colons, fields)?),
            Piece::ZoneName => match r.zone_name()? {
                "UTC" => self.utc = true,
                name => self.zone_name = name,
            },
            // `Layout::read` deals with these.
            Piece::Text(..) | Piece::Second { .. } | Piece::Fraction { .. } => {}
        }
        Some(())
    }

    fn time(self) -> Option<Time> {
        let hour = match self.hour {
            h if self.after_noon && h < 12 => h + 12,
            12 if self.before_noon && !self.after_noon => 0,
            h => h,
        };
        let day = match self.year_day {
            Some(n) => {
                let leap = u32::from(civil::is_leap(self.year));
                if !(1..=365 + leap).contains(&n) {
                    return None;
                }
                let day = civil::days(self.year, 1, 1) + i64::from(n) - 1;
                let date = civil::date(day);
                let agrees = self.month.is_none_or(|m| m == u32::from(date.month))
                    && self.day.is_none_or(|d| d == u32::from(date.day));
                if !agrees {
                    return None;
                }
                day
            }
            None => {
                let (month, day) = (self.month.unwrap_or(1) as u8, self.day.unwrap_or(1) as u8);
                if !(1..=civil::days_in_month(self.year, month)).contains(&day) {
                    return None;
                }
                civil::days(self.year, month, day)
            }
        };
        let clock = day * 86_400 + i64::from(hour * 3_600 + self.minute * 60 + self.second);
        let (sec, place) = match (self.offset, self.zone_name) {
            _ if self.utc => (clock, Where::Utc),
            (None | Some(0), "") => (clock, Where::Utc),
            (Some(offset), name) => (clock - i64::from(offset), Where::Fixed(Abbrev::new(name), offset)),
            // A name alone does not move the clock: it is read as UTC. The
            // hours in `GMT+3` then count when the time is shown, which is
            // odd, but what Go does and so what templates have come to show.
            (None, name) => {
                let hours = name.strip_prefix("GMT").and_then(|h| hours(h.as_bytes())).unwrap_or(0);
                (clock, Where::Fixed(Abbrev::new(name), hours * 3_600))
            }
        };
        Some(Time { sec, nsec: self.nsec, place })
    }
}
