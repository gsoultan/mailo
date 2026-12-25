//! Time zones: the compiled files (TZif, RFC 9636) the IANA database is
//! distributed as, and the rules (POSIX `TZ` strings) that carry a zone past
//! the last change its file lists.
//!
//! A zone is looked for in the directory named by `ZONEINFO`, then in the
//! system's own directories, then, with the `tzdata` feature, in the copy
//! built into this crate (`data/zones.bin`).

use std::cell::RefCell;
use std::io::Read as _;
use std::sync::Arc;

use super::civil;

const DAY: i64 = 86_400;

/// A zone abbreviation. Real ones are short and stay inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Abbrev {
    Short(u8, [u8; 14]),
    Long(Arc<str>),
}

impl Abbrev {
    pub fn new(name: &str) -> Abbrev {
        let mut text = [0; 14];
        match text.get_mut(..name.len()) {
            Some(t) => {
                t.copy_from_slice(name.as_bytes());
                Abbrev::Short(name.len() as u8, text)
            }
            None => Abbrev::Long(Arc::from(name)),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Abbrev::Short(n, text) => text.get(..usize::from(*n)).unwrap_or_default(),
            Abbrev::Long(s) => s.as_bytes(),
        }
    }
}

/// What a clock in the zone shows for a while.
#[derive(Debug, Clone)]
pub(super) struct Period {
    /// Seconds east of UTC.
    pub offset: i32,
    pub name: Abbrev,
}

#[derive(Debug)]
pub(super) struct Zone {
    /// The IANA name.
    pub name: Box<str>,
    /// When each period starts, in order, and which one it is.
    changes: Vec<(i64, u16)>,
    /// Never empty. The first one covers the time before any change.
    periods: Vec<Period>,
    /// What happens after the last change.
    rule: Option<Rule>,
}

/// A POSIX `TZ` string.
#[derive(Debug)]
struct Rule {
    standard: Period,
    summer: Option<Summer>,
}

#[derive(Debug)]
struct Summer {
    period: Period,
    start: Change,
    end: Change,
}

/// A yearly change: a day, and seconds after its midnight.
#[derive(Debug, Clone, Copy)]
struct Change {
    day: YearDay,
    time: i32,
}

#[derive(Debug, Clone, Copy)]
enum YearDay {
    /// `Jn`: 1 to 365, where February 29 is never counted.
    Fixed(i64),
    /// `n`: 0 to 365, where it is.
    Counted(i64),
    /// `Mm.w.d`: weekday `d` of week `w` (5 is the last) of month `m`.
    Weekday { month: u8, week: u8, weekday: u8 },
}

impl Change {
    /// The change in `year`, in seconds since 1970 on the clock that is
    /// running before it.
    fn at(self, year: i64) -> i64 {
        let day = match self.day {
            YearDay::Fixed(n) => civil::days(year, 1, 1) + n - 1 + i64::from(n >= 60 && civil::is_leap(year)),
            YearDay::Counted(n) => civil::days(year, 1, 1) + n,
            YearDay::Weekday { month, week, weekday } => {
                let first = civil::days(year, month, 1);
                let ahead = (i64::from(weekday) - i64::from(civil::weekday(first))).rem_euclid(7);
                let day = ahead + 7 * (i64::from(week) - 1);
                let last = i64::from(civil::days_in_month(year, month)) - 1;
                first + if day > last { day - 7 } else { day }
            }
        };
        day * DAY + i64::from(self.time)
    }
}

impl Rule {
    fn at(&self, unix: i64) -> &Period {
        let Some(summer) = &self.summer else { return &self.standard };
        let year = civil::date((unix + i64::from(self.standard.offset)).div_euclid(DAY)).year;
        let start = summer.start.at(year) - i64::from(self.standard.offset);
        let end = summer.end.at(year) - i64::from(summer.period.offset);
        // South of the equator summer spans the new year.
        let is_summer = if start < end { start <= unix && unix < end } else { unix < end || start <= unix };
        if is_summer { &summer.period } else { &self.standard }
    }

    fn parse(text: &[u8]) -> Option<Rule> {
        let mut r = Reader(text);
        let name = r.rule_name()?;
        let offset = -r.rule_time()?;
        let standard = Period { offset, name };
        if r.0.is_empty() {
            return Some(Rule { standard, summer: None });
        }
        let name = r.rule_name()?;
        let offset = if matches!(r.0.first(), Some(b',') | None) { offset + 3_600 } else { -r.rule_time()? };
        let start = r.rule_change()?;
        let end = r.rule_change()?;
        let summer = Some(Summer { period: Period { offset, name }, start, end });
        r.0.is_empty().then_some(Rule { standard, summer })
    }
}

/// Bytes being read from the front.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn eat(&mut self, c: u8) -> bool {
        let found = self.0.first() == Some(&c);
        if found {
            self.take(1);
        }
        found
    }

    /// A big-endian number of up to eight bytes.
    fn be(&mut self, size: usize) -> Option<i64> {
        let raw = self.take(size)?;
        let negative = raw.first()? & 0x80 != 0;
        Some(raw.iter().fold(if negative { -1 } else { 0 }, |n, &b| n << 8 | i64::from(b)))
    }

    fn number(&mut self) -> Option<i32> {
        let len = self.0.iter().take_while(|c| c.is_ascii_digit()).count();
        if !(1..=3).contains(&len) {
            return None;
        }
        Some(self.take(len)?.iter().fold(0, |n, c| n * 10 + i32::from(c - b'0')))
    }

    /// `EST`, or `<+0330>` for a name that is not all letters.
    fn rule_name(&mut self) -> Option<Abbrev> {
        let quoted = self.eat(b'<');
        let len = self.0.iter().take_while(|&&c| if quoted { c != b'>' } else { c.is_ascii_alphabetic() }).count();
        let name = core::str::from_utf8(self.take(len)?).ok()?;
        if len < 3 || quoted && !self.eat(b'>') {
            return None;
        }
        Some(Abbrev::new(name))
    }

    /// `[+-]hh[:mm[:ss]]`, in seconds.
    fn rule_time(&mut self) -> Option<i32> {
        let sign = if self.eat(b'-') { -1 } else { 1 };
        if sign == 1 {
            self.eat(b'+');
        }
        let mut seconds = self.number()? * 3_600;
        for unit in [60, 1] {
            if self.eat(b':') {
                seconds += self.number()? * unit;
            } else {
                break;
            }
        }
        Some(sign * seconds)
    }

    /// `,date[/time]`.
    fn rule_change(&mut self) -> Option<Change> {
        if !self.eat(b',') {
            return None;
        }
        let day = if self.eat(b'M') {
            let month = self.number()?;
            let week = self.eat(b'.').then(|| self.number())??;
            let weekday = self.eat(b'.').then(|| self.number())??;
            if !(1..=12).contains(&month) || !(1..=5).contains(&week) || !(0..=6).contains(&weekday) {
                return None;
            }
            YearDay::Weekday { month: month as u8, week: week as u8, weekday: weekday as u8 }
        } else if self.eat(b'J') {
            YearDay::Fixed(i64::from(self.number().filter(|n| (1..=365).contains(n))?))
        } else {
            YearDay::Counted(i64::from(self.number().filter(|n| (0..=365).contains(n))?))
        };
        let time = if self.eat(b'/') { self.rule_time()? } else { 2 * 3_600 };
        Some(Change { day, time })
    }
}

impl Zone {
    pub fn at(&self, unix: i64) -> &Period {
        // Shown only for a file without periods, which `parse` refuses.
        static UTC: Period = Period { offset: 0, name: Abbrev::Short(3, *b"UTC\0\0\0\0\0\0\0\0\0\0\0") };
        let next = match self.changes.last() {
            Some(&(last, _)) if unix < last => self.changes.partition_point(|&(at, _)| at <= unix),
            _ => {
                if let Some(rule) = &self.rule {
                    return rule.at(unix);
                }
                self.changes.len()
            }
        };
        let which = next.checked_sub(1).and_then(|i| self.changes.get(i)).map_or(0, |&(_, p)| p);
        self.periods.get(usize::from(which)).unwrap_or(&UTC)
    }

    /// Read a TZif file.
    fn parse(file: &[u8]) -> Option<Zone> {
        let mut r = Reader(file);
        let mut head = Header::read(&mut r)?;
        let mut time_size = 4;
        if head.version >= b'2' {
            // The first block is for readers that only know 32-bit times.
            r.take(head.size(4)?)?;
            head = Header::read(&mut r)?;
            time_size = 8;
        }
        let mut times = Reader(r.take(head.changes.checked_mul(time_size)?)?);
        let which = r.take(head.changes)?;
        let kinds = r.take(head.periods.checked_mul(6)?)?;
        let names = r.take(head.names)?;
        r.take(head.leaps.checked_mul(time_size + 4)?)?;
        r.take(head.standard)?;
        r.take(head.universal)?;

        let mut periods = Vec::with_capacity(head.periods);
        for kind in kinds.chunks_exact(6) {
            let mut k = Reader(kind);
            let offset = k.be(4).filter(|o| o.abs() < 7 * DAY)? as i32;
            k.take(1)?;
            let name = names.get(usize::from(*k.take(1)?.first()?)..)?.split(|&b| b == 0).next()?;
            periods.push(Period { offset, name: Abbrev::new(core::str::from_utf8(name).ok()?) });
        }
        let mut changes = Vec::with_capacity(head.changes);
        for &p in which {
            let at = times.be(time_size)?;
            let in_order = changes.last().is_none_or(|&(before, _)| before < at);
            if usize::from(p) >= periods.len() || !in_order {
                return None;
            }
            changes.push((at, u16::from(p)));
        }
        let mut rule = None;
        if time_size == 8 && r.eat(b'\n') {
            rule = Rule::parse(r.0.split(|&b| b == b'\n').next()?);
        }
        if periods.is_empty() {
            return None;
        }
        let mut zone = Zone { name: Box::default(), changes, periods, rule };
        zone.write_out_rule();
        Some(zone)
    }

    /// Looking a change up beats working it out, so the rule's changes for
    /// this century join the list.
    fn write_out_rule(&mut self) {
        let Some(Rule { standard, summer: Some(summer) }) = &self.rule else { return };
        let last = self.changes.last().map_or(i64::MIN, |&(at, _)| at);
        let first = self.periods.len() as u16;
        let mut more = Vec::new();
        for year in 2000..2100 {
            let start = summer.start.at(year) - i64::from(standard.offset);
            let end = summer.end.at(year) - i64::from(summer.period.offset);
            more.extend([(start, first + 1), (end, first)]);
        }
        more.sort_unstable();
        let after = more.partition_point(|&(at, _)| at <= last);
        let ordered = more.windows(2).all(|w| matches!(w, [a, b] if a.0 < b.0 && a.1 != b.1));
        // The list must not skip changes between its own and the rule's.
        if !ordered || after == 0 {
            return;
        }
        self.changes.extend_from_slice(more.get(after..).unwrap_or_default());
        self.periods.extend([standard.clone(), summer.period.clone()]);
    }
}

/// How many of each thing a TZif block holds.
struct Header {
    version: u8,
    universal: usize,
    standard: usize,
    leaps: usize,
    changes: usize,
    periods: usize,
    names: usize,
}

impl Header {
    fn read(r: &mut Reader<'_>) -> Option<Header> {
        if r.take(4)? != b"TZif" {
            return None;
        }
        let version = *r.take(1)?.first()?;
        r.take(15)?;
        let mut count = || usize::try_from(r.be(4)?).ok();
        Some(Header {
            version,
            universal: count()?,
            standard: count()?,
            leaps: count()?,
            changes: count()?,
            periods: count()?,
            names: count()?,
        })
    }

    /// The size of the block after this header.
    fn size(&self, time_size: usize) -> Option<usize> {
        [(self.changes, time_size + 1), (self.periods, 6), (self.leaps, time_size + 4)]
            .into_iter()
            .try_fold(self.names, |sum, (n, each)| sum.checked_add(n.checked_mul(each)?))?
            .checked_add(self.standard)?
            .checked_add(self.universal)
    }
}

const SYSTEM: [&str; 4] = ["/usr/share/zoneinfo", "/usr/share/lib/zoneinfo", "/usr/lib/locale/TZ", "/etc/zoneinfo"];

/// No zone file is anywhere near this big.
const MAX_FILE: u64 = 256 * 1024;

/// How many zones a thread keeps loaded.
const CACHED: usize = 64;

struct Cache {
    zones: Vec<(Box<str>, Arc<Zone>)>,
    /// The entry to replace next, once full.
    next: usize,
}

thread_local! {
    static CACHE: RefCell<Cache> = const { RefCell::new(Cache { zones: Vec::new(), next: 0 }) };
}

/// The zone with this IANA name.
pub(super) fn load(name: &str) -> Option<Arc<Zone>> {
    CACHE.with_borrow_mut(|cache| {
        if let Some((_, zone)) = cache.zones.iter().find(|(n, _)| **n == *name) {
            return Some(zone.clone());
        }
        let zone = Arc::new(Zone { name: Box::from(name), ..read(name)? });
        let entry = (Box::from(name), zone.clone());
        if cache.zones.len() < CACHED {
            cache.zones.push(entry);
        } else if let Some(old) = cache.zones.get_mut(cache.next) {
            *old = entry;
            cache.next = (cache.next + 1) % CACHED;
        }
        Some(zone)
    })
}

/// Whether a name can be one the database uses. It becomes a path, so it must
/// not lead out of the directory.
fn is_plausible(name: &str) -> bool {
    name.len() <= 64
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+' | b'/' | b'.'))
        && name.split('/').all(|part| !part.is_empty() && !part.starts_with('.'))
}

fn read(name: &str) -> Option<Zone> {
    if !is_plausible(name) {
        return None;
    }
    let from_dir = |dir: &std::path::Path| {
        let path = dir.join(name);
        // Anything but a plain file (a pipe, say) could block.
        if !std::fs::metadata(&path).ok()?.is_file() {
            return None;
        }
        let mut file = Vec::new();
        std::fs::File::open(path).ok()?.take(MAX_FILE).read_to_end(&mut file).ok()?;
        Zone::parse(&file)
    };
    std::env::var_os("ZONEINFO")
        .and_then(|dir| from_dir(dir.as_ref()))
        .or_else(|| SYSTEM.iter().find_map(|dir| from_dir(dir.as_ref())))
        .or_else(|| built_in(name))
}

#[cfg(not(feature = "tzdata"))]
fn built_in(_: &str) -> Option<Zone> {
    None
}

/// `data/zones.bin`, made by `data/build.sh`: the number of names, then for
/// each its length, itself, and where its file is (offset and size), then
/// the files. Zones that are the same share one. Numbers are big-endian.
#[cfg(feature = "tzdata")]
fn built_in(name: &str) -> Option<Zone> {
    let all = include_bytes!("../../data/zones.bin");
    let mut r = Reader(all);
    let mut names = r.be(4)?;
    while names > 0 {
        let len = usize::from(*r.take(1)?.first()?);
        let found = r.take(len)? == name.as_bytes();
        let (at, size) = (usize::try_from(r.be(4)?).ok()?, usize::try_from(r.be(4)?).ok()?);
        if found {
            return Zone::parse(all.get(at..)?.get(..size)?);
        }
        names -= 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shows(zone: &Zone, unix: i64) -> (i32, String) {
        let p = zone.at(unix);
        (p.offset, String::from_utf8(p.name.as_bytes().to_vec()).unwrap())
    }

    #[cfg(feature = "tzdata")]
    #[test]
    fn built_in_zones() {
        let ny = built_in("America/New_York").unwrap();
        assert_eq!(shows(&ny, 1_772_953_199), (-18_000, "EST".into()));
        assert_eq!(shows(&ny, 1_772_953_200), (-14_400, "EDT".into()));
        assert_eq!(shows(&ny, 1_793_512_799), (-14_400, "EDT".into()));
        assert_eq!(shows(&ny, 1_793_512_800), (-18_000, "EST".into()));
        assert_eq!(shows(&ny, i64::MIN / 4), (-17_762, "LMT".into()));
        let lord_howe = built_in("Australia/Lord_Howe").unwrap();
        assert_eq!(shows(&lord_howe, 1_767_225_600), (39_600, "+11".into()));
        assert_eq!(shows(&lord_howe, 1_782_864_000), (37_800, "+1030".into()));
        assert!(built_in("Mars/Base").is_none());
        // Every one of them reads.
        let all = include_bytes!("../../data/zones.bin");
        let mut r = Reader(all);
        let n = r.be(4).unwrap();
        assert!(n > 590);
        for _ in 0..n {
            let len = usize::from(r.take(1).unwrap()[0]);
            let name = core::str::from_utf8(r.take(len).unwrap()).unwrap();
            assert!(is_plausible(name), "{name}");
            let zone = built_in(name).unwrap_or_else(|| panic!("{name}"));
            assert!(zone.rule.is_some(), "{name}");
            r.take(8).unwrap();
        }
    }

    #[test]
    fn rules() {
        let parse = |s: &str| Rule::parse(s.as_bytes());
        for good in
            ["UTC0", "<+0330>-3:30", "EST5EDT,M3.2.0,M11.1.0", "IST-2IDT,M3.4.4/26,M10.5.0", "<-02>2<-01>,J60/-1,300/0"]
        {
            assert!(parse(good).is_some(), "{good}");
        }
        for bad in
            ["", "UT0", "EST", "EST5EDT", "EST5EDT,M13.1.0,M11.1.0", "<+03", "EST5EDT,M3.2.0,M11.1.0x", "EST9999"]
        {
            assert!(parse(bad).is_none(), "{bad}");
        }
        let fixed = Change { day: YearDay::Fixed(60), time: 0 };
        assert_eq!(fixed.at(2024), civil::days(2024, 3, 1) * DAY);
        assert_eq!(fixed.at(2023), civil::days(2023, 3, 1) * DAY);
    }

    #[test]
    fn names_stay_inside_the_directory() {
        for bad in ["../etc/passwd", "/etc/localtime", "a/../b", "a//b", "a\\b", "", "a/", ".hidden", "a\0b"] {
            assert!(load(bad).is_none(), "{bad}");
        }
    }

    #[cfg(feature = "tzdata")]
    #[test]
    fn damaged_files_are_refused_or_read_but_never_panic() {
        let all = include_bytes!("../../data/zones.bin");
        let at = all.windows(4).position(|w| w == b"TZif").unwrap();
        let file = &all[at..at + 2_000];
        for cut in 0..file.len() {
            let _ = Zone::parse(&file[..cut]);
        }
        let mut seed = 1u64;
        for _ in 0..20_000 {
            let mut broken = file.to_vec();
            for _ in 0..3 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let i = (seed >> 33) as usize % 400;
                broken[i] = (seed >> 24) as u8;
            }
            if let Some(z) = Zone::parse(&broken) {
                for t in [i64::MIN / 1_000, -1, 0, 1 << 33, i64::MAX / 1_000] {
                    z.at(t);
                }
            }
        }
    }
}
