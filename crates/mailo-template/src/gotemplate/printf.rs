//! Values to text, as Go's `fmt` prints them.

use core::fmt::Write as _;

use super::text::{quote, write_escaped, write_quoted};
use super::value::{Shape, month_name, sort_members, weekday_name};
use crate::Data;
use crate::number::{Decimal, Text, not_finite, write_exponent, write_fixed, write_int};

/// Widths and precisions stop growing here, and values from arguments must
/// not be beyond.
const MAX_WIDTH: i64 = 1_000_000;
/// A float has fewer digits than this after its point.
const MAX_DIGITS: usize = 1_100;
/// Values within values that can be printed: as many as JSON text can hold.
pub(super) const MAX_DATA_DEPTH: usize = crate::json::MAX_DEPTH;
pub(super) const TOO_DEEP: &str = "the value nests too deeply to print";

/// What stands between a `%` and its verb.
#[derive(Clone, Copy, Default, Debug)]
struct Flags {
    plus: bool,
    minus: bool,
    sharp: bool,
    space: bool,
    zero: bool,
    /// `%#v`: print Go source.
    source: bool,
    width: Option<usize>,
    precision: Option<usize>,
}

#[derive(Default, Debug)]
pub(super) struct Printer {
    pub out: Vec<u8>,
    /// Room for text that is on its way to `out`.
    pub spare: Vec<u8>,
    /// Members of the objects being printed, sorted by name.
    pub order: Vec<u32>,
    /// How long `out` may get before padding stops.
    pub limit: usize,
    pub failed: Option<&'static str>,
    flags: Flags,
    depth: usize,
}

impl Printer {
    pub fn new(limit: usize) -> Printer {
        Printer { limit, ..Printer::default() }
    }

    /// Ready for another render.
    pub fn reset(&mut self) {
        self.out.clear();
        self.spare.clear();
        self.order.clear();
        self.failed = None;
        self.depth = 0;
    }

    /// `%v`.
    pub fn show(&mut self, value: Shape<'_>) {
        self.flags = Flags::default();
        match value {
            Shape::Str(text) => self.out.extend_from_slice(text),
            Shape::Int(value) => write_int(value, &mut self.out),
            Shape::Float(value) => crate::number::write_g(value, &mut self.out),
            value => self.value(value, 'v'),
        }
    }

    /// Whether there is room to go on.
    fn room(&mut self) -> bool {
        if self.out.len() > self.limit && self.failed.is_none() {
            self.failed = Some(super::run::TOO_MUCH);
        }
        self.failed.is_none()
    }

    /// What is in `out` from `start` on, made as wide as was asked for.
    fn pad(&mut self, start: usize) {
        let Some(width) = self.flags.width else { return };
        let zero = self.flags.zero && !self.flags.minus;
        self.pad_with(start, width, if zero { b'0' } else { b' ' });
    }

    fn pad_with(&mut self, start: usize, width: usize, filler: u8) {
        let text = self.out.get(start..).unwrap_or_default();
        let length = text.utf8_chunks().map(|c| c.valid().chars().count() + c.invalid().len()).sum::<usize>();
        if width <= length || !self.room() {
            return;
        }
        let missing = width - length;
        self.out.resize(self.out.len() + missing, filler);
        if !self.flags.minus {
            if let Some(text) = self.out.get_mut(start..) {
                text.rotate_right(missing);
            }
        }
    }

    fn padded(&mut self, text: &str) {
        let start = self.out.len();
        self.out.extend_from_slice(text.as_bytes());
        self.pad(start);
    }

    fn text(&mut self, text: &str) {
        self.out.extend_from_slice(text.as_bytes());
    }

    /// `%!d(int=42)`: the verb does not go with the value.
    fn mismatch(&mut self, value: Shape<'_>, verb: char) {
        let _ = write!(Text(&mut self.out), "%!{verb}(");
        if let Shape::Nil = value {
            self.text("<nil>");
        } else {
            self.text(value.type_name());
            self.text("=");
            self.value(value, 'v');
        }
        self.text(")");
    }

    /// An argument, or a part of one.
    fn value(&mut self, value: Shape<'_>, verb: char) {
        let nested = self.depth > 0;
        match value {
            Shape::Nil if nested => self.text(if self.flags.source { "interface {}(nil)" } else { "<nil>" }),
            Shape::Nil if verb == 'v' => self.padded("<nil>"),
            Shape::Nil => self.mismatch(value, verb),
            Shape::Bool(on) if matches!(verb, 'v' | 't') => self.padded(if on { "true" } else { "false" }),
            Shape::Int(int) => self.int(int, value, verb),
            Shape::Byte(byte) if verb == 'v' && self.flags.source => {
                let sharp = core::mem::replace(&mut self.flags.sharp, true);
                self.integer(byte.into(), false, 16, 'v');
                self.flags.sharp = sharp;
            }
            Shape::Byte(byte) => self.int(byte.into(), value, verb),
            Shape::Float(float) => match verb {
                'v' | 'b' | 'g' | 'G' | 'x' | 'X' | 'e' | 'E' | 'f' | 'F' => self.float(float, verb),
                _ => self.mismatch(value, verb),
            },
            Shape::Complex(real, imaginary) => match verb {
                'v' | 'b' | 'g' | 'G' | 'x' | 'X' | 'e' | 'E' | 'f' | 'F' => {
                    self.text("(");
                    self.float(real, verb);
                    let plus = core::mem::replace(&mut self.flags.plus, true);
                    self.float(imaginary, verb);
                    self.flags.plus = plus;
                    self.text("i)");
                }
                _ => self.mismatch(value, verb),
            },
            Shape::Str(text) if self.string(text, verb) => {}
            Shape::List(items) if verb != 'w' => self.list(items, verb),
            Shape::Map(members) if verb != 'w' => self.map(members, verb),
            Shape::Time(time) if self.flags.source && verb == 'v' => {
                let clock = time.clock();
                let mut source = String::new();
                let _ = write!(
                    source,
                    "time.Date({}, time.{}, {}, {}, {}, {}, {}, ",
                    clock.year,
                    month_name(clock.month),
                    clock.day,
                    clock.hour,
                    clock.minute,
                    clock.second,
                    time.nanosecond()
                );
                match time.zone_name() {
                    "UTC" => source.push_str("time.UTC)"),
                    name => {
                        let _ = write!(source, "time.Location({}))", quote(name));
                    }
                }
                self.flags.source = false;
                self.string(source.as_bytes(), 's');
                self.flags.source = true;
            }
            Shape::Time(time) if matches!(verb, 'v' | 's' | 'q' | 'x' | 'X') => {
                // Written at the end of the output first, then moved there.
                let start = self.out.len();
                time.write_string(&mut self.out);
                self.reprint(start, verb);
            }
            Shape::Month(number) | Shape::Weekday(number) => {
                let name = if let Shape::Month(_) = value { month_name(number) } else { weekday_name(number) };
                if matches!(verb, 'v' | 's' | 'q' | 'x' | 'X') && !self.flags.source {
                    self.string(name.as_bytes(), verb);
                } else {
                    self.int(number.into(), value, verb);
                }
            }
            _ => self.mismatch(value, verb),
        }
    }

    /// Print what was written since `start` with a verb for strings.
    fn reprint(&mut self, start: usize, verb: char) {
        let mut stack = [0; 128];
        let written = self.out.get(start..).unwrap_or_default();
        let length = written.len().min(stack.len());
        if let (Some(to), Some(from)) = (stack.get_mut(..length), written.get(..length)) {
            to.copy_from_slice(from);
        }
        self.out.truncate(start);
        self.string(stack.get(..length).unwrap_or_default(), verb);
    }

    fn nested(&mut self, value: Shape<'_>, verb: char) {
        if self.depth >= MAX_DATA_DEPTH {
            self.failed = Some(TOO_DEEP);
            return;
        }
        self.depth += 1;
        self.value(value, verb);
        self.depth -= 1;
    }

    fn list(&mut self, items: &[Data], verb: char) {
        if verb == 'p' {
            return self.text(ADDRESS);
        }
        let source = self.flags.source && verb == 'v';
        self.text(if source { "[]interface {}{" } else { "[" });
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                self.text(if source { ", " } else { " " });
            }
            self.nested(item.into(), verb);
            if !self.room() {
                return;
            }
        }
        self.text(if source { "}" } else { "]" });
    }

    fn map(&mut self, members: &[(String, Data)], verb: char) {
        if verb == 'p' {
            return self.text(ADDRESS);
        }
        let source = self.flags.source && verb == 'v';
        self.text(if source { "map[string]interface {}{" } else { "map[" });
        let sorted = sort_members(members, &mut self.order);
        for at in sorted.clone() {
            if at > sorted.start {
                self.text(if source { ", " } else { " " });
            }
            let member = self.order.get(at).and_then(|index| members.get(*index as usize));
            let Some((name, value)) = member else { break };
            self.nested(Shape::Str(name.as_bytes()), verb);
            self.text(":");
            self.nested(value.into(), verb);
            if !self.room() {
                return;
            }
        }
        self.order.truncate(sorted.start);
        self.text(if source { "}" } else { "]" });
    }

    /// Returns whether the verb goes with a string.
    fn string(&mut self, text: &[u8], verb: char) -> bool {
        let start = self.out.len();
        match verb {
            'v' if !self.flags.source => {
                self.out.extend_from_slice(self.cut(text));
                self.pad(start);
            }
            's' => {
                self.out.extend_from_slice(self.cut(text));
                self.pad(start);
            }
            'v' | 'q' => {
                let text = self.cut(text);
                if self.flags.sharp && fits_backquotes(text) {
                    self.out.push(b'`');
                    self.out.extend_from_slice(text);
                    self.out.push(b'`');
                } else {
                    write_quoted(text, '"', self.flags.plus, &mut self.out);
                }
                self.pad(start);
            }
            'x' | 'X' => self.hex(text, verb),
            _ => return false,
        }
        true
    }

    /// As much of a string as the precision allows, counted in characters.
    fn cut<'t>(&self, text: &'t [u8]) -> &'t [u8] {
        let Some(mut left) = self.flags.precision else { return text };
        let mut length = 0;
        for chunk in text.utf8_chunks() {
            for c in chunk.valid().chars() {
                if left == 0 {
                    return text.get(..length).unwrap_or_default();
                }
                left -= 1;
                length += c.len_utf8();
            }
            for _ in chunk.invalid() {
                if left == 0 {
                    return text.get(..length).unwrap_or_default();
                }
                left -= 1;
                length += 1;
            }
        }
        text
    }

    fn hex(&mut self, text: &[u8], verb: char) {
        let text = text.get(..self.flags.precision.unwrap_or(text.len())).unwrap_or(text);
        let start = self.out.len();
        let mark = if verb == 'x' { "0x" } else { "0X" };
        for (index, byte) in text.iter().enumerate() {
            if self.flags.space && index > 0 {
                self.out.push(b' ');
            }
            if self.flags.sharp && (self.flags.space || index == 0) {
                self.text(mark);
            }
            for digit in [byte >> 4, byte & 15] {
                self.out.push(hex_digit(digit, verb == 'X'));
            }
        }
        self.pad(start);
    }

    fn int(&mut self, int: i64, value: Shape<'_>, verb: char) {
        let negative = int < 0;
        match verb {
            'v' | 'd' => self.integer(int.unsigned_abs(), negative, 10, verb),
            'b' => self.integer(int.unsigned_abs(), negative, 2, verb),
            'o' | 'O' => self.integer(int.unsigned_abs(), negative, 8, verb),
            'x' | 'X' => self.integer(int.unsigned_abs(), negative, 16, verb),
            'c' | 'q' => {
                let c = u32::try_from(int).ok().and_then(char::from_u32).unwrap_or(char::REPLACEMENT_CHARACTER);
                let start = self.out.len();
                if verb == 'c' {
                    super::text::push(c, &mut self.out);
                } else {
                    self.out.push(b'\'');
                    write_escaped(c, '\'', self.flags.plus, &mut self.out);
                    self.out.push(b'\'');
                }
                self.pad(start);
            }
            'U' => {
                let start = self.out.len();
                let digits = self.flags.precision.unwrap_or(4).max(4);
                self.text("U+");
                let from = self.out.len();
                let _ = write!(Text(&mut self.out), "{int:X}");
                self.zeros_to(from, digits);
                if self.flags.sharp {
                    let c = u32::try_from(int).ok().and_then(char::from_u32);
                    if let Some(c) = c.filter(|c| crate::quote::printable(*c)) {
                        let _ = write!(Text(&mut self.out), " '{c}'");
                    }
                }
                self.pad_with(start, self.flags.width.unwrap_or(0), b' ');
            }
            _ => self.mismatch(value, verb),
        }
    }

    /// Put zeros before what was written since `from` until it is `digits`
    /// long.
    fn zeros_to(&mut self, from: usize, digits: usize) {
        let missing = digits.saturating_sub(self.out.len() - from);
        if missing > 0 && self.room() {
            self.out.resize(self.out.len() + missing, b'0');
            if let Some(text) = self.out.get_mut(from..) {
                text.rotate_right(missing);
            }
        }
    }

    fn integer(&mut self, magnitude: u64, negative: bool, base: u8, verb: char) {
        let flags = self.flags;
        let start = self.out.len();
        let width = flags.width.unwrap_or(0);
        if flags.precision == Some(0) && magnitude == 0 {
            return self.pad_with(start, width, b' ');
        }
        let sign = if negative {
            Some(b'-')
        } else if flags.plus {
            Some(b'+')
        } else {
            flags.space.then_some(b' ')
        };
        self.out.extend(sign);
        if flags.sharp {
            self.text(match (base, verb) {
                (2, _) => "0b",
                (16, 'X') => "0X",
                (16, _) => "0x",
                _ => "",
            });
        }
        if verb == 'O' {
            self.text("0o");
        }
        let from = self.out.len();
        let mut out = Text(&mut self.out);
        let _ = match (base, verb) {
            (2, _) => write!(out, "{magnitude:b}"),
            (8, _) => write!(out, "{magnitude:o}"),
            (16, 'X') => write!(out, "{magnitude:X}"),
            (16, _) => write!(out, "{magnitude:x}"),
            _ => write!(out, "{magnitude}"),
        };
        let digits = match flags.precision {
            Some(digits) => digits,
            None if flags.zero && !flags.minus => width.saturating_sub(usize::from(sign.is_some())),
            None => 0,
        };
        self.zeros_to(from, digits);
        if flags.sharp && base == 8 && self.out.get(from) != Some(&b'0') {
            self.out.insert(from, b'0');
        }
        self.pad_with(start, width, b' ');
    }

    fn float(&mut self, float: f64, verb: char) {
        let flags = self.flags;
        let start = self.out.len();
        if let Some(name) = not_finite(float) {
            match name.strip_prefix(['+', '-']) {
                Some(rest) if flags.space && !flags.plus && float > 0.0 => {
                    self.text(" ");
                    self.text(rest);
                }
                Some(_) => self.text(name),
                None => {
                    self.text(if flags.plus {
                        "+"
                    } else if flags.space {
                        " "
                    } else {
                        ""
                    });
                    self.text(name);
                }
            }
            return self.pad_with(start, flags.width.unwrap_or(0), b' ');
        }
        let sign = if float.is_sign_negative() {
            Some(b'-')
        } else if flags.plus {
            Some(b'+')
        } else {
            flags.space.then_some(b' ')
        };
        self.out.extend(sign);
        let from = self.out.len();
        match verb {
            'b' => {
                let bits = float.to_bits();
                let (exponent, fraction) = ((bits >> 52 & 0x7ff) as i32, bits & ((1 << 52) - 1));
                let (mantissa, exponent) =
                    if exponent == 0 { (fraction, -1074) } else { (fraction | 1 << 52, exponent - 1075) };
                let _ = write!(Text(&mut self.out), "{mantissa}p{exponent:+}");
            }
            'x' | 'X' => write_hex_float(float, flags.precision, &mut self.out),
            'e' | 'E' => write_scientific(float, flags.precision.unwrap_or(6), &mut self.out),
            'f' | 'F' => {
                let digits = flags.precision.unwrap_or(6);
                write_fixed(float, digits.min(MAX_DIGITS), &mut self.out);
                self.out.resize(self.out.len() + digits.saturating_sub(MAX_DIGITS), b'0');
            }
            _ => write_general(float, flags.precision, &mut self.out),
        }
        if flags.sharp && verb != 'b' {
            self.keep_zeros(from, verb);
        }
        if matches!(verb, 'X' | 'E' | 'G') {
            self.out.get_mut(from..).unwrap_or_default().make_ascii_uppercase();
        }
        if flags.zero && !flags.minus && sign.is_some() {
            // The zeros go after the sign.
            let width = flags.width.unwrap_or(0).saturating_sub(1);
            return self.pad_with(from, width, b'0');
        }
        self.pad(start);
    }

    /// `%#g`: a point always, and as many digits as were asked for.
    fn keep_zeros(&mut self, from: usize, verb: char) {
        let text = self.out.get(from..).unwrap_or_default();
        let hex = matches!(verb, 'x' | 'X');
        let tail = text.iter().position(|b| if hex { *b == b'p' } else { *b == b'e' }).unwrap_or(text.len());
        let digits = text.get(..tail).unwrap_or_default();
        let has_point = digits.contains(&b'.');
        let wanted = match verb {
            'v' | 'g' | 'G' | 'x' => self.flags.precision.unwrap_or(6),
            'X' => self.flags.precision.unwrap_or(0),
            _ => 0,
        };
        let zero = digits == b"0";
        let mut there = digits.iter().skip_while(|b| matches!(b, b'0' | b'.')).filter(|b| **b != b'.').count();
        if zero && wanted > 0 {
            there = 1;
        }
        let missing = wanted.saturating_sub(there) + usize::from(!has_point);
        if !self.room() {
            return;
        }
        let at = from + tail;
        self.out.resize(self.out.len() + missing, b'0');
        if let Some(rest) = self.out.get_mut(at..) {
            rest.rotate_right(missing);
            if !has_point {
                if let Some(first) = rest.first_mut() {
                    *first = b'.';
                }
            }
        }
    }

    /// `print` and its like: values with spaces between them, but not next
    /// to a string unless `always`.
    pub fn sprint<'v>(&mut self, values: impl Iterator<Item = Shape<'v>>, always: bool) {
        let mut last_is_text = true;
        for (index, value) in values.enumerate() {
            let is_text = matches!(value, Shape::Str(_));
            if index > 0 && (always || !(is_text || last_is_text)) {
                self.out.push(b' ');
            }
            self.show(value);
            last_is_text = is_text;
        }
    }

    pub fn sprintf<'v>(&mut self, format: &[u8], arguments: impl Fn(usize) -> Option<Shape<'v>>, count: usize) {
        let mut rest = format;
        let mut next = 0;
        let mut reordered = false;
        while !rest.is_empty() {
            let length = rest.iter().position(|b| *b == b'%').unwrap_or(rest.len());
            let (text, directive) = rest.split_at_checked(length).unwrap_or((rest, &[]));
            self.out.extend_from_slice(text);
            let Some((_, directive)) = directive.split_first() else { break };
            if !self.room() {
                return;
            }
            let mut reader = Directive { rest: directive, next, count, good: true, reordered };
            let verb = self.directive(&mut reader, &arguments);
            rest = reader.rest;
            next = reader.next;
            reordered = reader.reordered;
            let Some(verb) = verb else {
                self.text("%!(NOVERB)");
                break;
            };
            if verb == '%' {
                self.out.push(b'%');
                continue;
            }
            if !reader.good {
                let _ = write!(Text(&mut self.out), "%!{verb}(BADINDEX)");
                continue;
            }
            let Some(value) = arguments(next).filter(|_| next < count) else {
                let _ = write!(Text(&mut self.out), "%!{verb}(MISSING)");
                continue;
            };
            next += 1;
            if verb == 'v' {
                self.flags.source = core::mem::take(&mut self.flags.sharp);
                self.flags.plus = false;
            }
            match verb {
                'T' => {
                    self.string(value.type_name().as_bytes(), 's');
                }
                'w' => self.mismatch(value, verb),
                _ => self.value(value, verb),
            }
        }
        if !reordered && next < count {
            self.flags = Flags::default();
            self.text("%!(EXTRA ");
            for index in next..count {
                if index > next {
                    self.text(", ");
                }
                match arguments(index) {
                    None | Some(Shape::Nil) => self.text("<nil>"),
                    Some(value) => {
                        self.text(value.type_name());
                        self.text("=");
                        self.value(value, 'v');
                    }
                }
            }
            self.text(")");
        }
    }

    /// Reads flags, width and precision, and returns the verb after them.
    fn directive<'v>(
        &mut self,
        reader: &mut Directive<'_>,
        arguments: &impl Fn(usize) -> Option<Shape<'v>>,
    ) -> Option<char> {
        self.flags = Flags::default();
        while let Some((first, rest)) = reader.rest.split_first() {
            match first {
                b'#' => self.flags.sharp = true,
                b'0' => self.flags.zero = true,
                b'+' => self.flags.plus = true,
                b'-' => self.flags.minus = true,
                b' ' => self.flags.space = true,
                _ => break,
            }
            reader.rest = rest;
        }
        let from_argument = |reader: &mut Directive<'_>| {
            let value = arguments(reader.next).filter(|_| reader.next < reader.count);
            reader.next += usize::from(value.is_some());
            let int = match value {
                Some(Shape::Int(int)) => Some(int),
                Some(Shape::Byte(byte)) => Some(byte.into()),
                Some(Shape::Month(number) | Shape::Weekday(number)) => Some(number.into()),
                _ => None,
            };
            int.filter(|int| (-MAX_WIDTH..=MAX_WIDTH).contains(int))
        };
        let mut indexed = reader.index();
        if reader.takes(b'*') {
            match from_argument(reader) {
                Some(width) => {
                    self.flags.minus |= width < 0;
                    self.flags.width = Some(width.unsigned_abs() as usize);
                }
                None => self.text("%!(BADWIDTH)"),
            }
            indexed = false;
        } else {
            self.flags.width = reader.number();
            if indexed && self.flags.width.is_some() {
                reader.good = false;
            }
        }
        // As the last character it is the verb.
        if reader.rest.len() > 1 && reader.takes(b'.') {
            if indexed {
                reader.good = false;
            }
            indexed = reader.index();
            if reader.takes(b'*') {
                match from_argument(reader) {
                    Some(precision @ 0..) => self.flags.precision = Some(precision as usize),
                    _ => self.text("%!(BADPREC)"),
                }
                indexed = false;
            } else {
                self.flags.precision = Some(reader.number().unwrap_or(0));
            }
        }
        if !indexed {
            reader.index();
        }
        reader.verb()
    }
}

/// The rest of a format, from just after a `%`.
struct Directive<'f> {
    rest: &'f [u8],
    /// The argument that is used next, and how many there are.
    next: usize,
    count: usize,
    /// Whether all `[n]` so far were right, and whether there were any.
    good: bool,
    reordered: bool,
}

impl Directive<'_> {
    fn takes(&mut self, byte: u8) -> bool {
        match self.rest.split_first() {
            Some((first, rest)) if *first == byte => {
                self.rest = rest;
                true
            }
            _ => false,
        }
    }

    /// Digits, if there are any. After too many of them nothing is left.
    fn number(&mut self) -> Option<usize> {
        let mut number = None;
        while let Some((digit, rest)) = self.rest.split_first().filter(|(digit, _)| digit.is_ascii_digit()) {
            let so_far = number.unwrap_or(0);
            if so_far > MAX_WIDTH as usize {
                self.rest = &[];
                return None;
            }
            number = Some(so_far * 10 + usize::from(digit - b'0'));
            self.rest = rest;
        }
        number
    }

    /// `[n]`: which argument to use next. Returns whether there was one.
    fn index(&mut self) -> bool {
        if self.rest.first() != Some(&b'[') {
            return false;
        }
        self.reordered = true;
        let close = self.rest.iter().position(|b| *b == b']').filter(|_| self.rest.len() >= 3);
        let Some(close) = close else {
            self.good = false;
            self.takes(b'[');
            return false;
        };
        let mut inner = Directive { rest: self.rest.get(1..close).unwrap_or_default(), ..*self };
        let number = inner.number().filter(|_| inner.rest.is_empty());
        self.rest = self.rest.get(close + 1..).unwrap_or_default();
        match number {
            Some(number) if (1..=self.count).contains(&number) => self.next = number - 1,
            _ => self.good = false,
        }
        number.is_some()
    }

    fn verb(&mut self) -> Option<char> {
        let chunk = self.rest.utf8_chunks().next()?;
        let verb = chunk.valid().chars().next();
        self.rest = self.rest.get(verb.map_or(1, char::len_utf8)..).unwrap_or_default();
        Some(verb.unwrap_or(char::REPLACEMENT_CHARACTER))
    }
}

/// What `%p` prints: values here have no address that means anything.
const ADDRESS: &str = "0xc000000000";

fn hex_digit(digit: u8, upper: bool) -> u8 {
    match digit {
        0..=9 => b'0' + digit,
        _ if upper => b'A' + digit - 10,
        _ => b'a' + digit - 10,
    }
}

/// Whether a string can be written between backquotes on one line.
fn fits_backquotes(text: &[u8]) -> bool {
    core::str::from_utf8(text)
        .is_ok_and(|text| !text.chars().any(|c| matches!(c, '`' | '\u{7f}' | '\u{feff}') || (c < ' ' && c != '\t')))
}

/// `d.dde+xx` with so many digits after the point.
fn write_scientific(float: f64, digits: usize, out: &mut Vec<u8>) {
    let start = out.len();
    let _ = write!(Text(out), "{:.*e}", digits.min(MAX_DIGITS), float.abs());
    let exponent = cut_exponent(start, out);
    out.resize(out.len() + digits.saturating_sub(MAX_DIGITS), b'0');
    write_exponent(exponent, 2, out);
}

/// Take the exponent off the number that starts at `start`.
fn cut_exponent(start: usize, out: &mut Vec<u8>) -> i32 {
    let text = out.get(start..).unwrap_or_default();
    let Some(at) = text.iter().position(|b| *b == b'e') else { return 0 };
    let exponent = text.get(at + 1..).and_then(|text| core::str::from_utf8(text).ok()?.parse().ok());
    out.truncate(start + at);
    exponent.unwrap_or(0)
}

/// `%g`: the fewest digits, or at most so many, and an exponent if it is out
/// of proportion to them.
fn write_general(float: f64, precision: Option<usize>, out: &mut Vec<u8>) {
    let Some(digits) = precision else {
        let decimal = Decimal::shortest(float);
        return if (-4..6).contains(&decimal.exponent) {
            decimal.write_plain(out)
        } else {
            decimal.write_scientific(2, out)
        };
    };
    let digits = digits.max(1);
    let start = out.len();
    let _ = write!(Text(out), "{:.*e}", (digits - 1).min(MAX_DIGITS), float.abs());
    let exponent = cut_exponent(start, out);
    let plain = exponent >= -4 && (exponent as i64) < digits as i64;
    if plain {
        // Exact, as it was asked for no fewer digits than it has.
        let after = (digits as i64 - 1 - i64::from(exponent)).clamp(0, MAX_DIGITS as i64) as usize;
        out.truncate(start);
        let _ = write!(Text(out), "{:.*}", after, float.abs());
    }
    if out.get(start..).unwrap_or_default().contains(&b'.') {
        while out.last() == Some(&b'0') {
            out.pop();
        }
        if out.last() == Some(&b'.') {
            out.pop();
        }
    }
    if !plain {
        write_exponent(exponent, 2, out);
    }
}

/// `0x1.8p+01`.
fn write_hex_float(float: f64, precision: Option<usize>, out: &mut Vec<u8>) {
    let bits = float.to_bits();
    let (mut exponent, mut mantissa) = ((bits >> 52 & 0x7ff) as i32 - 1023, bits & ((1 << 52) - 1));
    if exponent == -1023 {
        if mantissa == 0 {
            exponent = 0;
        } else {
            // Shift the first digit in front of the point.
            let shift = mantissa.leading_zeros() - 11;
            mantissa <<= shift;
            exponent = -1022 - shift as i32;
        }
    } else {
        mantissa |= 1 << 52;
    }
    if let Some(digits) = precision.filter(|digits| *digits < 13) {
        let dropped = 52 - 4 * digits as u32;
        let (kept, rest, half) = (mantissa >> dropped, mantissa & ((1 << dropped) - 1), 1u64 << (dropped - 1));
        let up = rest > half || (rest == half && kept & 1 == 1);
        mantissa = (kept + u64::from(up)) << dropped;
        if mantissa >> 53 == 1 {
            mantissa >>= 1;
            exponent += 1;
        }
    }
    let _ = write!(Text(out), "0x{}", mantissa >> 52);
    let mut fraction = mantissa << 12;
    let mut left = precision;
    if fraction != 0 || precision.is_some_and(|digits| digits > 0) {
        out.push(b'.');
    }
    while left.map_or(fraction != 0, |left| left > 0) {
        out.push(hex_digit((fraction >> 60) as u8, false));
        fraction <<= 4;
        left = left.map(|left| left - 1);
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    let _ = write!(Text(out), "p{sign}{:02}", exponent.unsigned_abs());
}
