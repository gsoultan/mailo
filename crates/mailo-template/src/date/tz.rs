//! Time zones, read from the system's zoneinfo as Go's `time.LoadLocation`
//! reads them, and looked up as `Location.lookup` does, POSIX TZ footer
//! rules included.

use super::cal::{days_in, is_leap, year_yday};
use std::sync::{Arc, Mutex};

const SECS_PER_DAY: i64 = 86_400;

/// One of a zone's local time types.
#[derive(Debug, Clone)]
pub(crate) struct ZoneType {
    pub name: Box<str>,
    pub offset: i32,
    pub dst: bool,
}

/// A zone read from a TZif file.
#[derive(Debug)]
pub(crate) struct Tz {
    types: Vec<ZoneType>,
    /// Transition times and the type each starts.
    tx: Vec<(i64, u8)>,
    extend: Box<str>,
}

/// What a zone says about one instant: its abbreviation and offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Local<'a> {
    pub name: &'a str,
    pub offset: i32,
}

impl Tz {
    /// `Location.lookup`.
    pub fn lookup(&self, sec: i64) -> Local<'_> {
        let Some(&(first_when, _)) = self.tx.first() else {
            return self.first_zone();
        };
        if sec < first_when {
            return self.first_zone();
        }
        // The last transition at or before `sec`.
        let lo = self.tx.partition_point(|&(when, _)| when <= sec).saturating_sub(1);
        let Some(&(_, index)) = self.tx.get(lo) else {
            return self.first_zone();
        };
        if lo + 1 == self.tx.len() && !self.extend.is_empty() {
            if let Some(local) = tzset(&self.extend, sec) {
                return local;
            }
        }
        self.ty(index as usize)
    }

    fn ty(&self, i: usize) -> Local<'_> {
        match self.types.get(i) {
            Some(t) => Local { name: &t.name, offset: t.offset },
            None => Local { name: "UTC", offset: 0 },
        }
    }

    /// `lookupFirstZone`.
    fn first_zone(&self) -> Local<'_> {
        let used = self.tx.iter().any(|&(_, i)| i == 0);
        if !used {
            return self.ty(0);
        }
        if let Some(&(_, first)) = self.tx.first() {
            if self.types.get(first as usize).is_some_and(|t| t.dst) {
                for zi in (0..first as usize).rev() {
                    if self.types.get(zi).is_some_and(|t| !t.dst) {
                        return self.ty(zi);
                    }
                }
            }
        }
        match self.types.iter().position(|t| !t.dst) {
            Some(zi) => self.ty(zi),
            None => self.ty(0),
        }
    }

    /// `LoadLocationFromTZData`.
    pub fn parse(data: &[u8]) -> Option<Tz> {
        let mut d = Reader { data, at: 0 };
        if d.read(4)? != b"TZif" {
            return None;
        }
        let version = match d.read(16)?.first()? {
            0 => 1,
            b'2' => 2,
            b'3' => 3,
            _ => return None,
        };
        let mut n = [0usize; 6];
        for slot in &mut n {
            *slot = d.big4()? as usize;
        }
        let [n_utc, n_std, n_leap, n_time, n_zone, n_char] = n;
        let mut size = 4;
        if version > 1 {
            let skip = n_time * 4 + n_time + n_zone * 6 + n_char + n_leap * 8 + n_std + n_utc + 4 + 16;
            d.read(skip)?;
            for slot in &mut n {
                *slot = d.big4()? as usize;
            }
            size = 8;
        }
        let [n_utc, n_std, n_leap, n_time, n_zone, n_char] = n;
        let times = d.read(n_time.checked_mul(size)?)?;
        let idx = d.read(n_time)?;
        let zonedata = d.read(n_zone.checked_mul(6)?)?;
        let abbrev = d.read(n_char)?;
        d.read(n_leap.checked_mul(size + 4)?)?;
        d.read(n_std)?;
        d.read(n_utc)?;
        let rest = d.data.get(d.at..)?;
        let extend = if rest.len() > 2 && rest.first() == Some(&b'\n') && rest.last() == Some(&b'\n') {
            core::str::from_utf8(rest.get(1..rest.len() - 1)?).ok()?
        } else {
            ""
        };
        if n_zone == 0 {
            return None;
        }
        let mut types = Vec::with_capacity(n_zone);
        for z in zonedata.chunks_exact(6) {
            let offset = i32::from_be_bytes(z.get(..4)?.try_into().ok()?);
            let dst = *z.get(4)? != 0;
            let ai = *z.get(5)? as usize;
            if ai >= abbrev.len() {
                return None;
            }
            let name = abbrev.get(ai..)?;
            let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            let name = String::from_utf8_lossy(name.get(..end)?);
            types.push(ZoneType { name: Box::from(name.as_ref()), offset, dst });
        }
        let mut tx = Vec::with_capacity(n_time.max(1));
        for (i, &zi) in idx.iter().enumerate() {
            let at = i * size;
            let when = if size == 4 {
                i64::from(i32::from_be_bytes(times.get(at..at + 4)?.try_into().ok()?))
            } else {
                i64::from_be_bytes(times.get(at..at + 8)?.try_into().ok()?)
            };
            if zi as usize >= types.len() {
                return None;
            }
            tx.push((when, zi));
        }
        if tx.is_empty() {
            tx.push((i64::MIN, 0));
        }
        Some(Tz { types, tx, extend: Box::from(extend) })
    }
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn read(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.data.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    fn big4(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.read(4)?.try_into().ok()?))
    }
}

// ---- POSIX TZ rules (Go's tzset) --------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Rule {
    Julian { day: i64, time: i64 },
    Doy { day: i64, time: i64 },
    MonthWeekDay { mon: i64, week: i64, day: i64, time: i64 },
}

/// The local time a TZ rule string gives for `sec`.
fn tzset(s: &str, sec: i64) -> Option<Local<'_>> {
    let (std_name, s) = tzset_name(s)?;
    let (std_off, s) = tzset_offset(s)?;
    let std_off = -std_off;
    if s.is_empty() || s.starts_with(',') {
        return Some(Local { name: std_name, offset: std_off as i32 });
    }
    let (dst_name, s) = tzset_name(s)?;
    let (dst_off, s) = if s.is_empty() || s.starts_with(',') {
        (std_off + 3600, s)
    } else {
        let (o, s) = tzset_offset(s)?;
        (-o, s)
    };
    let s = if s.is_empty() { ",M3.2.0,M11.1.0" } else { s };
    if !s.starts_with([',', ';']) {
        return None;
    }
    let (start_rule, s) = tzset_rule(s.get(1..)?)?;
    let s = s.strip_prefix(',')?;
    let (end_rule, s) = tzset_rule(s)?;
    if !s.is_empty() {
        return None;
    }
    let (year, yday) = year_yday(sec.div_euclid(SECS_PER_DAY));
    let ysec = (yday - 1) * SECS_PER_DAY + sec % SECS_PER_DAY;
    let mut start = rule_time(year, start_rule, std_off);
    let mut end = rule_time(year, end_rule, dst_off);
    let (mut std_name, mut dst_name, mut std_off, mut dst_off) = (std_name, dst_name, std_off, dst_off);
    if end < start {
        core::mem::swap(&mut start, &mut end);
        core::mem::swap(&mut std_name, &mut dst_name);
        core::mem::swap(&mut std_off, &mut dst_off);
    }
    Some(if ysec < start || ysec >= end {
        Local { name: std_name, offset: std_off as i32 }
    } else {
        Local { name: dst_name, offset: dst_off as i32 }
    })
}

fn tzset_name(s: &str) -> Option<(&str, &str)> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('<') {
        let i = rest.find('>')?;
        return Some((rest.get(..i)?, rest.get(i + 1..)?));
    }
    for (i, c) in s.char_indices() {
        if matches!(c, '0'..='9' | ',' | '-' | '+') {
            if i < 3 {
                return None;
            }
            return Some((s.get(..i)?, s.get(i..)?));
        }
    }
    if s.len() < 3 {
        return None;
    }
    Some((s, ""))
}

fn tzset_offset(s: &str) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let (neg, s) = match s.as_bytes().first() {
        Some(b'+') => (false, s.get(1..)?),
        Some(b'-') => (true, s.get(1..)?),
        _ => (false, s),
    };
    let sign = |v: i64| if neg { -v } else { v };
    let (hours, s) = tzset_num(s, 0, 24 * 7)?;
    let mut off = hours * 3600;
    let Some(s) = s.strip_prefix(':') else {
        return Some((sign(off), s));
    };
    let (mins, s) = tzset_num(s, 0, 59)?;
    off += mins * 60;
    let Some(s) = s.strip_prefix(':') else {
        return Some((sign(off), s));
    };
    let (secs, s) = tzset_num(s, 0, 59)?;
    Some((sign(off + secs), s))
}

fn tzset_rule(s: &str) -> Option<(Rule, &str)> {
    let first = *s.as_bytes().first()?;
    let (mut rule, s) = if first == b'J' {
        let (day, s) = tzset_num(s.get(1..)?, 1, 365)?;
        (Rule::Julian { day, time: 0 }, s)
    } else if first == b'M' {
        let (mon, s) = tzset_num(s.get(1..)?, 1, 12)?;
        let s = s.strip_prefix('.')?;
        let (week, s) = tzset_num(s, 1, 5)?;
        let s = s.strip_prefix('.')?;
        let (day, s) = tzset_num(s, 0, 6)?;
        (Rule::MonthWeekDay { mon, week, day, time: 0 }, s)
    } else {
        let (day, s) = tzset_num(s, 0, 365)?;
        (Rule::Doy { day, time: 0 }, s)
    };
    let (t, s) = match s.strip_prefix('/') {
        Some(s) => tzset_offset(s)?,
        None => (2 * 3600, s),
    };
    match &mut rule {
        Rule::Julian { time, .. } | Rule::Doy { time, .. } | Rule::MonthWeekDay { time, .. } => *time = t,
    }
    Some((rule, s))
}

fn tzset_num(s: &str, min: i64, max: i64) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut num = 0i64;
    for (i, c) in s.char_indices() {
        if !c.is_ascii_digit() {
            if i == 0 || num < min {
                return None;
            }
            return Some((num, s.get(i..)?));
        }
        num = num * 10 + i64::from(c as u8 - b'0');
        if num > max {
            return None;
        }
    }
    if num < min {
        return None;
    }
    Some((num, ""))
}

/// Days before the start of each month (Go's `daysBefore`), index 1..=12.
const DAYS_BEFORE: [i64; 13] = [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

fn rule_time(year: i64, r: Rule, off: i64) -> i64 {
    let (s, time) = match r {
        Rule::Julian { day, time } => {
            let mut s = (day - 1) * SECS_PER_DAY;
            if is_leap(year) && day >= 60 {
                s += SECS_PER_DAY;
            }
            (s, time)
        }
        Rule::Doy { day, time } => (day * SECS_PER_DAY, time),
        Rule::MonthWeekDay { mon, week, day, time } => {
            let m1 = (mon + 9) % 12 + 1;
            let yy0 = if mon <= 2 { year - 1 } else { year };
            let yy1 = yy0 / 100;
            let yy2 = yy0 % 100;
            let mut dow = ((26 * m1 - 2) / 10 + 1 + yy2 + yy2 / 4 + yy1 / 4 - 2 * yy1) % 7;
            if dow < 0 {
                dow += 7;
            }
            let mut d = day - dow;
            if d < 0 {
                d += 7;
            }
            for _ in 1..week {
                if d + 7 >= days_in(mon, year) {
                    break;
                }
                d += 7;
            }
            d += DAYS_BEFORE.get(mon as usize).copied().unwrap_or(0);
            if is_leap(year) && mon > 2 {
                d += 1;
            }
            (d * SECS_PER_DAY, time)
        }
    };
    s + time - off
}

// ---- loading ----------------------------------------------------------------

/// Where Go looks for zoneinfo on Unix systems.
const SOURCES: [&str; 4] =
    ["/usr/share/zoneinfo/", "/usr/share/lib/zoneinfo/", "/usr/lib/locale/TZ/", "/etc/zoneinfo/"];

/// Zones that loaded, kept for the life of the process: bounded by the
/// number of real zone names.
static CACHE: Mutex<Vec<(Box<str>, Arc<Tz>)>> = Mutex::new(Vec::new());

/// `time.LoadLocation` for a zone other than UTC. `None` if the name is not
/// a zone this system knows.
pub(crate) fn load(name: &str) -> Option<Arc<Tz>> {
    if name.is_empty() || name.contains("..") || name.contains(":") || name.starts_with(['/', '\\']) {
        return None;
    }
    if let Ok(cache) = CACHE.lock() {
        if let Some((_, tz)) = cache.iter().find(|(n, _)| **n == *name) {
            return Some(Arc::clone(tz));
        }
    }
    let tz = Arc::new(read(name)?);
    if let Ok(mut cache) = CACHE.lock() {
        if !cache.iter().any(|(n, _)| **n == *name) {
            cache.push((Box::from(name), Arc::clone(&tz)));
        }
    }
    Some(tz)
}

fn read(name: &str) -> Option<Tz> {
    let env = std::env::var_os("ZONEINFO");
    let dirs = env.iter().map(std::path::PathBuf::from).chain(SOURCES.iter().map(std::path::PathBuf::from));
    for dir in dirs {
        // As Go: a ZONEINFO that names a zip of the database is read as one.
        if dir.as_os_str().to_string_lossy().ends_with(".zip") {
            let Ok(meta) = std::fs::metadata(&dir) else { continue };
            if !meta.is_file() || meta.len() > 16 << 20 {
                continue;
            }
            if let Some(tz) = std::fs::read(&dir).ok().as_deref().and_then(|z| from_zip(z, name)).and_then(Tz::parse) {
                return Some(tz);
            }
            continue;
        }
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        // A zone file is small; refuse anything that is not.
        if !meta.is_file() || meta.len() > 1 << 20 {
            continue;
        }
        if let Some(tz) = std::fs::read(&path).ok().and_then(|d| Tz::parse(&d)) {
            return Some(tz);
        }
    }
    embedded(name)
}

/// The zone database built in, as panmail builds in Go's `time/tzdata`:
/// the same zoneinfo.zip (IANA 2025a), read when the system has no zone
/// files (a scratch or distroless image, Windows).
#[cfg(feature = "tzdata")]
fn embedded(name: &str) -> Option<Tz> {
    static ZIP: &[u8] = include_bytes!("../../data/zoneinfo.zip");
    from_zip(ZIP, name).and_then(Tz::parse)
}

#[cfg(not(feature = "tzdata"))]
fn embedded(_: &str) -> Option<Tz> {
    None
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    let s = b.get(at..at + 2)?;
    Some(usize::from(u16::from_le_bytes([*s.first()?, *s.get(1)?])))
}

fn le32(b: &[u8], at: usize) -> Option<usize> {
    let s = b.get(at..at + 4)?;
    Some(u32::from_le_bytes([*s.first()?, *s.get(1)?, *s.get(2)?, *s.get(3)?]) as usize)
}

/// Go's `loadTzinfoFromZip`: a stored (uncompressed) entry of a zip with
/// no archive comment.
fn from_zip<'a>(z: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let end = z.len().checked_sub(22)?;
    if le32(z, end)? != 0x0605_4b50 {
        return None;
    }
    let n = le16(z, end + 10)?;
    let mut at = le32(z, end + 16)?;
    for _ in 0..n {
        if le32(z, at)? != 0x0201_4b50 {
            return None;
        }
        let meth = le16(z, at + 10)?;
        let size = le32(z, at + 24)?;
        let namelen = le16(z, at + 28)?;
        let xlen = le16(z, at + 30)?;
        let fclen = le16(z, at + 32)?;
        let off = le32(z, at + 42)?;
        let zname = z.get(at + 46..at + 46 + namelen)?;
        at += 46 + namelen + xlen + fclen;
        if zname != name.as_bytes() {
            continue;
        }
        if meth != 0 || le32(z, off)? != 0x0403_4b50 {
            return None;
        }
        let start = off + 30 + le16(z, off + 26)? + le16(z, off + 28)?;
        return z.get(start..start.checked_add(size)?);
    }
    None
}

#[cfg(all(test, feature = "tzdata"))]
mod embedded_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn every_built_in_zone_parses() {
        let zip: &[u8] = include_bytes!("../../data/zoneinfo.zip");
        // Walk the central directory for the names.
        let end = zip.len() - 22;
        let (n, mut at) = (le16(zip, end + 10).unwrap(), le32(zip, end + 16).unwrap());
        let mut names = Vec::new();
        for _ in 0..n {
            let namelen = le16(zip, at + 28).unwrap();
            let name = core::str::from_utf8(&zip[at + 46..at + 46 + namelen]).unwrap().to_owned();
            at += 46 + namelen + le16(zip, at + 30).unwrap() + le16(zip, at + 32).unwrap();
            names.push(name);
        }
        assert!(names.len() > 500, "{}", names.len());
        for name in names.iter().filter(|n| !n.ends_with('/')) {
            assert!(embedded(name).is_some(), "{name}");
        }
        let tz = embedded("Asia/Jakarta").unwrap();
        let jkt = tz.lookup(1_764_581_400);
        assert_eq!((jkt.name, jkt.offset), ("WIB", 7 * 3600));
        assert!(embedded("Not/AZone").is_none());
    }
}
