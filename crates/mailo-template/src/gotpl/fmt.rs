//! The parts of Go's `fmt` and `strconv` a template reaches: `print`,
//! `printf`, `println` and how an action prints its value, over the value
//! types template data has.

use super::value::{Heap, V, str_of};
use crate::Data;
use crate::date::Time;
use core::fmt::Write;
use std::cell::Cell;

/// A value as `fmt` receives it: an `any`.
#[derive(Clone, Copy)]
pub(crate) enum A<'x> {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Complex(f64, f64),
    Str(&'x str),
    /// A concrete data value (never `Null`): a map, slice, string, number
    /// or bool.
    Data(&'x Data),
    Items(&'x [Data]),
    Time(&'x Time),
}

/// The `any` a function argument becomes.
pub(crate) fn arg<'x>(v: &'x V<'_>, arena: &'x Heap) -> A<'x> {
    match v {
        V::Invalid | V::Missing | V::Iface(None) | V::D(Data::Null) | V::Iface(Some(Data::Null)) => A::Nil,
        V::Iface(Some(d)) | V::D(d) => data_arg(d),
        V::Items(a) => A::Items(a),
        V::Str(_) | V::Buf(..) => A::Str(str_of(v, arena).unwrap_or("")),
        V::Int(i) => A::Int(*i),
        V::Float(f) => A::Float(*f),
        V::Complex(r, i) => A::Complex(*r, *i),
        V::Bool(b) => A::Bool(*b),
        V::Time(i) => arena.times.get(*i as usize).map(A::Time).unwrap_or(A::Nil),
    }
}

fn data_arg(d: &Data) -> A<'_> {
    match d {
        Data::Null => A::Nil,
        Data::Bool(b) => A::Bool(*b),
        Data::Int(i) => A::Float(*i as f64),
        Data::Num(f) => A::Float(*f),
        Data::Str(s) => A::Str(s),
        d => A::Data(d),
    }
}

impl A<'_> {
    fn type_name(&self) -> &'static str {
        match self {
            A::Nil => "<nil>",
            A::Bool(_) => "bool",
            A::Int(_) => "int",
            A::Float(_) => "float64",
            A::Complex(..) => "complex128",
            A::Str(_) => "string",
            A::Data(Data::Object(_)) => "map[string]interface {}",
            A::Data(_) | A::Items(_) => "[]interface {}",
            A::Time(_) => "usecases.zonedTime",
        }
    }

    fn is_string(&self) -> bool {
        matches!(self, A::Str(_))
    }
}

#[derive(Default, Clone, Copy)]
struct Flags {
    plus: bool,
    minus: bool,
    sharp: bool,
    space: bool,
    zero: bool,
    plus_v: bool,
    sharp_v: bool,
    wid: Option<usize>,
    prec: Option<usize>,
}

struct P<'o> {
    buf: &'o mut Vec<u8>,
    f: Flags,
    erroring: bool,
}

/// `fmt.Sprint`.
pub(crate) fn sprint(args: &[A<'_>], out: &mut Vec<u8>) {
    let mut p = P { buf: out, f: Flags::default(), erroring: false };
    let mut prev_string = false;
    for (i, a) in args.iter().enumerate() {
        let is_string = a.is_string();
        if i > 0 && !is_string && !prev_string {
            p.buf.push(b' ');
        }
        p.print_arg(*a, 'v');
        prev_string = is_string;
    }
}

/// `fmt.Sprintln`.
pub(crate) fn sprintln(args: &[A<'_>], out: &mut Vec<u8>) {
    let mut p = P { buf: out, f: Flags::default(), erroring: false };
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            p.buf.push(b' ');
        }
        p.print_arg(*a, 'v');
    }
    p.buf.push(b'\n');
}

fn too_large(n: usize) -> bool {
    n > 1_000_000
}

fn parsenum(s: &[u8], start: usize, end: usize) -> (usize, bool, usize) {
    if start >= end {
        return (0, false, end);
    }
    let (mut num, mut isnum, mut i) = (0usize, false, start);
    while i < end && s.get(i).is_some_and(u8::is_ascii_digit) {
        if too_large(num) {
            return (0, false, end);
        }
        num = num * 10 + usize::from(s.get(i).copied().unwrap_or(b'0') - b'0');
        isnum = true;
        i += 1;
    }
    (num, isnum, i)
}

fn int_from_arg(a: &[A<'_>], n: usize) -> (i64, bool, usize) {
    match a.get(n) {
        Some(A::Int(i)) if !too_large(i.unsigned_abs() as usize) => (*i, true, n + 1),
        Some(_) => (0, false, n + 1),
        None => (0, false, n),
    }
}

/// `fmt.Sprintf`.
pub(crate) fn sprintf(format: &str, a: &[A<'_>], out: &mut Vec<u8>) {
    let mut p = P { buf: out, f: Flags::default(), erroring: false };
    let s = format.as_bytes();
    let end = s.len();
    let mut arg_num = 0usize;
    let mut after_index;
    let mut reordered = false;
    let mut i = 0;
    'outer: while i < end {
        let mut good = true;
        let last = i;
        while i < end && s.get(i) != Some(&b'%') {
            i += 1;
        }
        if i > last {
            p.buf.extend_from_slice(s.get(last..i).unwrap_or_default());
        }
        if i >= end {
            break;
        }
        i += 1;
        p.f = Flags::default();
        while i < end {
            let c = s.get(i).copied().unwrap_or(0);
            match c {
                b'#' => p.f.sharp = true,
                b'0' => p.f.zero = true,
                b'+' => p.f.plus = true,
                b'-' => p.f.minus = true,
                b' ' => p.f.space = true,
                _ => {
                    if c.is_ascii_lowercase() && arg_num < a.len() {
                        if c == b'v' || c == b'w' {
                            p.f.sharp_v = p.f.sharp;
                            p.f.sharp = false;
                            p.f.plus_v = p.f.plus;
                            p.f.plus = false;
                        }
                        if let Some(x) = a.get(arg_num) {
                            p.print_arg(*x, c as char);
                        }
                        arg_num += 1;
                        i += 1;
                        continue 'outer;
                    }
                    break;
                }
            }
            i += 1;
        }
        // Argument index.
        let arg_index = |arg_num: usize, i: usize, good: &mut bool, reordered: &mut bool| -> (usize, usize, bool) {
            if s.get(i) != Some(&b'[') {
                return (arg_num, i, false);
            }
            *reordered = true;
            let f = s.get(i..).unwrap_or_default();
            let (index, wid, ok) = parse_arg_number(f);
            if ok && index >= 0 && (index as usize) < a.len() {
                return (index as usize, i + wid, true);
            }
            *good = false;
            (arg_num, i + wid, ok)
        };
        (arg_num, i, after_index) = arg_index(arg_num, i, &mut good, &mut reordered);
        if s.get(i) == Some(&b'*') {
            i += 1;
            let (w, ok, n) = int_from_arg(a, arg_num);
            arg_num = n;
            if !ok {
                p.buf.extend_from_slice(b"%!(BADWIDTH)");
                p.f.wid = None;
            } else if w < 0 {
                p.f.wid = Some(w.unsigned_abs() as usize);
                p.f.minus = true;
                p.f.zero = false;
            } else {
                p.f.wid = Some(w as usize);
            }
            after_index = false;
        } else {
            let (w, ok, ni) = parsenum(s, i, end);
            i = ni;
            p.f.wid = ok.then_some(w);
            if after_index && ok {
                good = false;
            }
        }
        if i + 1 < end && s.get(i) == Some(&b'.') {
            i += 1;
            if after_index {
                good = false;
            }
            (arg_num, i, after_index) = arg_index(arg_num, i, &mut good, &mut reordered);
            if s.get(i) == Some(&b'*') {
                i += 1;
                let (pr, ok, n) = int_from_arg(a, arg_num);
                arg_num = n;
                p.f.prec = if ok && pr >= 0 { Some(pr as usize) } else { None };
                if !ok {
                    p.buf.extend_from_slice(b"%!(BADPREC)");
                }
                after_index = false;
            } else {
                let (pr, ok, ni) = parsenum(s, i, end);
                i = ni;
                p.f.prec = Some(if ok { pr } else { 0 });
            }
        }
        if !after_index {
            (arg_num, i, _) = arg_index(arg_num, i, &mut good, &mut reordered);
        }
        if i >= end {
            p.buf.extend_from_slice(b"%!(NOVERB)");
            break;
        }
        let verb = format.get(i..).and_then(|r| r.chars().next()).unwrap_or('?');
        i += verb.len_utf8();
        match verb {
            '%' => p.buf.push(b'%'),
            _ if !good => {
                p.buf.extend_from_slice(b"%!");
                push_char(p.buf, verb);
                p.buf.extend_from_slice(b"(BADINDEX)");
            }
            _ if arg_num >= a.len() => {
                p.buf.extend_from_slice(b"%!");
                push_char(p.buf, verb);
                p.buf.extend_from_slice(b"(MISSING)");
            }
            _ => {
                if verb == 'v' || verb == 'w' {
                    p.f.sharp_v = p.f.sharp;
                    p.f.sharp = false;
                    p.f.plus_v = p.f.plus;
                    p.f.plus = false;
                }
                if let Some(x) = a.get(arg_num) {
                    p.print_arg(*x, verb);
                }
                arg_num += 1;
            }
        }
    }
    if !reordered && arg_num < a.len() {
        p.f = Flags::default();
        p.buf.extend_from_slice(b"%!(EXTRA ");
        for (k, x) in a.iter().skip(arg_num).enumerate() {
            if k > 0 {
                p.buf.extend_from_slice(b", ");
            }
            if let A::Nil = x {
                p.buf.extend_from_slice(b"<nil>");
            } else {
                p.buf.extend_from_slice(x.type_name().as_bytes());
                p.buf.push(b'=');
                p.print_arg(*x, 'v');
            }
        }
        p.buf.push(b')');
    }
}

fn parse_arg_number(f: &[u8]) -> (i64, usize, bool) {
    if f.len() < 3 {
        return (0, 1, false);
    }
    for i in 1..f.len() {
        if f.get(i) == Some(&b']') {
            let (w, ok, ni) = parsenum(f, 1, i);
            if !ok || ni != i {
                return (0, i + 1, false);
            }
            return (w as i64 - 1, i + 1, true);
        }
    }
    (0, 1, false)
}

fn push_char(b: &mut Vec<u8>, c: char) {
    let mut t = [0u8; 4];
    b.extend_from_slice(c.encode_utf8(&mut t).as_bytes());
}

impl P<'_> {
    fn print_arg(&mut self, a: A<'_>, verb: char) {
        if let A::Nil = a {
            match verb {
                'T' | 'v' => self.pad_str("<nil>"),
                _ => self.bad_verb(a, verb),
            }
            return;
        }
        if verb == 'T' {
            self.fmt_s(a.type_name());
            return;
        }
        if verb == 'p' {
            // Pointers have no meaning here; Go prints %!p for non-pointers.
            self.bad_verb(a, verb);
            return;
        }
        match a {
            A::Nil => {}
            A::Bool(b) => self.fmt_bool(b, a, verb),
            A::Int(i) => self.fmt_integer(i as u64, true, a, verb),
            A::Float(f) => self.fmt_float(f, a, verb),
            A::Complex(r, i) => self.fmt_complex(r, i, a, verb),
            A::Str(s) => self.fmt_string(s, a, verb),
            A::Time(t) => {
                if !self.handle_methods(a, verb) {
                    self.print_struct_time(t, verb);
                }
            }
            A::Data(d) => self.print_data(d, verb, 0),
            A::Items(items) => self.print_items(items, verb, 0),
        }
    }

    /// A `zonedTime` reached by a verb it has no method for: Go prints its
    /// fields, which are not meaningful; print them as Go's struct form.
    fn print_struct_time(&mut self, t: &Time, verb: char) {
        self.buf.push(b'{');
        let mut s = Vec::new();
        t.write_string(&mut s);
        let _ = verb;
        self.buf.extend_from_slice(&s);
        self.buf.push(b'}');
    }

    fn handle_methods(&mut self, a: A<'_>, verb: char) -> bool {
        if self.erroring {
            return false;
        }
        let A::Time(t) = a else { return false };
        if self.f.sharp_v {
            return false;
        }
        if matches!(verb, 'v' | 's' | 'x' | 'X' | 'q') {
            let mut s = Vec::new();
            t.write_string(&mut s);
            let s = String::from_utf8_lossy(&s).into_owned();
            self.fmt_string(&s, A::Str(""), verb);
            return true;
        }
        false
    }

    fn bad_verb(&mut self, a: A<'_>, verb: char) {
        self.erroring = true;
        self.buf.extend_from_slice(b"%!");
        push_char(self.buf, verb);
        self.buf.push(b'(');
        match a {
            A::Nil => self.buf.extend_from_slice(b"<nil>"),
            a => {
                self.buf.extend_from_slice(a.type_name().as_bytes());
                self.buf.push(b'=');
                self.print_arg(a, 'v');
            }
        }
        self.buf.push(b')');
        self.erroring = false;
    }

    fn write_padding(&mut self, n: usize) {
        let b = if self.f.zero && !self.f.minus { b'0' } else { b' ' };
        self.buf.extend(core::iter::repeat_n(b, n));
    }

    fn pad(&mut self, b: &[u8]) {
        let Some(w) = self.f.wid.filter(|&w| w > 0) else {
            self.buf.extend_from_slice(b);
            return;
        };
        let n = String::from_utf8_lossy(b).chars().count();
        let width = w.saturating_sub(n);
        if !self.f.minus {
            self.write_padding(width);
            self.buf.extend_from_slice(b);
        } else {
            self.buf.extend_from_slice(b);
            self.write_padding(width);
        }
    }

    fn pad_str(&mut self, s: &str) {
        self.pad(s.as_bytes());
    }

    fn fmt_bool(&mut self, b: bool, a: A<'_>, verb: char) {
        match verb {
            't' | 'v' => self.pad_str(if b { "true" } else { "false" }),
            _ => self.bad_verb(a, verb),
        }
    }

    fn fmt_integer(&mut self, v: u64, signed: bool, a: A<'_>, verb: char) {
        match verb {
            'v' | 'd' => self.integer(v, 10, signed, verb, LDIGITS),
            'b' => self.integer(v, 2, signed, verb, LDIGITS),
            'o' | 'O' => self.integer(v, 8, signed, verb, LDIGITS),
            'x' => self.integer(v, 16, signed, verb, LDIGITS),
            'X' => self.integer(v, 16, signed, verb, UDIGITS),
            'c' => {
                let r = char::from_u32(v as u32).filter(|_| v <= 0x10FFFF).unwrap_or('\u{FFFD}');
                let mut t = [0u8; 4];
                let s = r.encode_utf8(&mut t).to_owned();
                self.pad_str(&s);
            }
            'q' => {
                let r = char::from_u32(v as u32).filter(|_| v <= 0x10FFFF).unwrap_or('\u{FFFD}');
                let q = quote_rune(r, self.f.plus);
                self.pad_str(&q);
            }
            'U' => self.fmt_unicode(v),
            _ => self.bad_verb(a, verb),
        }
    }

    fn fmt_unicode(&mut self, mut u: u64) {
        let mut prec = 4usize;
        if let Some(p) = self.f.prec.filter(|&p| p > 4) {
            prec = p;
        }
        let mut digits = Vec::new();
        loop {
            digits.push(*UDIGITS.get((u & 0xF) as usize).unwrap_or(&b'0'));
            u >>= 4;
            if u == 0 {
                break;
            }
        }
        while digits.len() < prec {
            digits.push(b'0');
        }
        digits.reverse();
        let mut s = b"U+".to_vec();
        s.extend_from_slice(&digits);
        let orig = u64::from_str_radix(core::str::from_utf8(&digits).unwrap_or("0"), 16).unwrap_or(0);
        if self.f.sharp {
            if let Some(c) = char::from_u32(orig as u32).filter(|&c| is_print(c)) {
                s.extend_from_slice(b" '");
                push_char(&mut s, c);
                s.push(b'\'');
            }
        }
        let old = self.f.zero;
        self.f.zero = false;
        self.pad(&s);
        self.f.zero = old;
    }

    fn integer(&mut self, u: u64, base: u64, signed: bool, verb: char, digits: &[u8]) {
        let negative = signed && (u as i64) < 0;
        let mut u = if negative { (u as i64).unsigned_abs() } else { u };
        let mut prec = 0usize;
        if let Some(p) = self.f.prec {
            prec = p;
            if p == 0 && u == 0 {
                let old = self.f.zero;
                self.f.zero = false;
                let w = self.f.wid.unwrap_or(0);
                self.write_padding(w);
                self.f.zero = old;
                return;
            }
        } else if self.f.zero && !self.f.minus {
            if let Some(w) = self.f.wid {
                prec = w;
                if negative || self.f.plus || self.f.space {
                    prec = prec.saturating_sub(1);
                }
            }
        }
        let mut buf = NUM.with(Cell::take).into_bytes();
        buf.clear();
        loop {
            buf.push(*digits.get((u % base) as usize).unwrap_or(&b'0'));
            u /= base;
            if u == 0 {
                break;
            }
        }
        while buf.len() < prec {
            buf.push(b'0');
        }
        if self.f.sharp {
            match base {
                2 => buf.extend_from_slice(b"b0"),
                8 if buf.last() != Some(&b'0') => buf.push(b'0'),
                16 => {
                    buf.push(*digits.get(16).unwrap_or(&b'x'));
                    buf.push(b'0');
                }
                _ => {}
            }
        }
        if verb == 'O' {
            buf.extend_from_slice(b"o0");
        }
        if negative {
            buf.push(b'-');
        } else if self.f.plus {
            buf.push(b'+');
        } else if self.f.space {
            buf.push(b' ');
        }
        buf.reverse();
        let old = self.f.zero;
        self.f.zero = false;
        self.pad(&buf);
        self.f.zero = old;
        buf.clear();
        NUM.with(|c| c.set(String::from_utf8(buf).unwrap_or_default()));
    }

    fn fmt_float(&mut self, v: f64, a: A<'_>, verb: char) {
        match verb {
            'v' => self.float(v, 'g', -1),
            'b' | 'g' | 'G' | 'x' | 'X' => self.float(v, verb, -1),
            'f' | 'e' | 'E' => self.float(v, verb, 6),
            'F' => self.float(v, 'f', 6),
            _ => self.bad_verb(a, verb),
        }
    }

    fn fmt_complex(&mut self, r: f64, i: f64, a: A<'_>, verb: char) {
        match verb {
            'v' | 'b' | 'g' | 'G' | 'x' | 'X' | 'f' | 'F' | 'e' | 'E' => {
                let old = self.f.plus;
                self.buf.push(b'(');
                self.fmt_float(r, a, verb);
                self.f.plus = true;
                self.fmt_float(i, a, verb);
                self.buf.extend_from_slice(b"i)");
                self.f.plus = old;
            }
            _ => self.bad_verb(a, verb),
        }
    }

    fn float(&mut self, v: f64, verb: char, prec: i32) {
        let prec = self.f.prec.map(|p| p as i32).unwrap_or(prec);
        let mut text = NUM.with(Cell::take);
        text.clear();
        format_float_into(v, verb, prec, &mut text);
        let mut num = text.into_bytes();
        self.float_text(&mut num, verb, prec);
        num.clear();
        NUM.with(|c| c.set(String::from_utf8(num).unwrap_or_default()));
    }

    fn float_text(&mut self, num: &mut Vec<u8>, verb: char, prec: i32) {
        if num.first() != Some(&b'-') && num.first() != Some(&b'+') {
            num.insert(0, b'+');
        }
        if self.f.space && num.first() == Some(&b'+') && !self.f.plus {
            if let Some(c) = num.first_mut() {
                *c = b' ';
            }
        }
        if matches!(num.get(1), Some(b'I' | b'N')) {
            let old = self.f.zero;
            self.f.zero = false;
            if num.get(1) == Some(&b'N') && !self.f.space && !self.f.plus {
                num.remove(0);
            }
            self.pad(num);
            self.f.zero = old;
            return;
        }
        if self.f.sharp && verb != 'b' {
            let mut digits: i32 = match verb {
                'v' | 'g' | 'G' | 'x' => {
                    if prec == -1 {
                        6
                    } else {
                        prec
                    }
                }
                _ => 0,
            };
            let mut tail = Vec::new();
            let mut has_point = false;
            let mut saw_nonzero = false;
            let mut i = 1;
            while i < num.len() {
                let c = num.get(i).copied().unwrap_or(0);
                match c {
                    b'.' => has_point = true,
                    b'p' | b'P' => {
                        tail.extend_from_slice(num.get(i..).unwrap_or_default());
                        num.truncate(i);
                        break;
                    }
                    b'e' | b'E' if verb != 'x' && verb != 'X' => {
                        tail.extend_from_slice(num.get(i..).unwrap_or_default());
                        num.truncate(i);
                        break;
                    }
                    _ => {
                        if c != b'0' {
                            saw_nonzero = true;
                        }
                        if saw_nonzero {
                            digits -= 1;
                        }
                    }
                }
                i += 1;
            }
            if !has_point {
                if num.len() == 2 && num.get(1) == Some(&b'0') {
                    digits -= 1;
                }
                num.push(b'.');
            }
            while digits > 0 {
                num.push(b'0');
                digits -= 1;
            }
            num.extend_from_slice(&tail);
        }
        if self.f.plus || num.first() != Some(&b'+') {
            if self.f.zero && !self.f.minus && self.f.wid.is_some_and(|w| w > num.len()) {
                let w = self.f.wid.unwrap_or(0);
                self.buf.push(num.first().copied().unwrap_or(b'+'));
                self.write_padding(w - num.len());
                self.buf.extend_from_slice(num.get(1..).unwrap_or_default());
                return;
            }
            self.pad(num);
            return;
        }
        self.pad(num.get(1..).unwrap_or_default());
    }

    fn fmt_string(&mut self, s: &str, a: A<'_>, verb: char) {
        match verb {
            'v' => {
                if self.f.sharp_v {
                    self.fmt_q(s);
                } else {
                    self.fmt_s(s);
                }
            }
            's' => self.fmt_s(s),
            'x' => self.fmt_sx(s, LDIGITS),
            'X' => self.fmt_sx(s, UDIGITS),
            'q' => self.fmt_q(s),
            _ => self.bad_verb(a, verb),
        }
    }

    fn truncate<'s>(&self, s: &'s str) -> &'s str {
        if let Some(n) = self.f.prec {
            if let Some((i, _)) = s.char_indices().nth(n) {
                return s.get(..i).unwrap_or(s);
            }
        }
        s
    }

    fn fmt_s(&mut self, s: &str) {
        let s = self.truncate(s);
        self.pad_str(s);
    }

    fn fmt_sx(&mut self, s: &str, digits: &[u8]) {
        let b = s.as_bytes();
        let mut length = b.len();
        if let Some(p) = self.f.prec.filter(|&p| p < length) {
            length = p;
        }
        let mut width = 2 * length;
        if width > 0 {
            if self.f.space {
                if self.f.sharp {
                    width *= 2;
                }
                width += length - 1;
            } else if self.f.sharp {
                width += 2;
            }
        } else {
            if let Some(w) = self.f.wid {
                self.write_padding(w);
            }
            return;
        }
        if let Some(w) = self.f.wid.filter(|&w| w > width && !self.f.minus) {
            self.write_padding(w - width);
        }
        let x = *digits.get(16).unwrap_or(&b'x');
        if self.f.sharp {
            self.buf.push(b'0');
            self.buf.push(x);
        }
        for (i, &c) in b.iter().take(length).enumerate() {
            if self.f.space && i > 0 {
                self.buf.push(b' ');
                if self.f.sharp {
                    self.buf.push(b'0');
                    self.buf.push(x);
                }
            }
            self.buf.push(*digits.get(usize::from(c >> 4)).unwrap_or(&b'0'));
            self.buf.push(*digits.get(usize::from(c & 0xF)).unwrap_or(&b'0'));
        }
        if let Some(w) = self.f.wid.filter(|&w| w > width && self.f.minus) {
            self.write_padding(w - width);
        }
    }

    fn fmt_q(&mut self, s: &str) {
        let s = self.truncate(s);
        if self.f.sharp && can_backquote(s) {
            let q = format!("`{s}`");
            self.pad_str(&q);
            return;
        }
        let q = if self.f.plus { quote_ascii(s) } else { quote(s) };
        self.pad_str(&q);
    }

    /// `printValue` over data (depth > 0 means inside a map or slice).
    fn print_data(&mut self, d: &Data, verb: char, depth: usize) {
        match d {
            Data::Null => {
                // A nil interface element.
                if self.f.sharp_v {
                    self.buf.extend_from_slice(b"interface {}(nil)");
                } else {
                    self.buf.extend_from_slice(b"<nil>");
                }
            }
            Data::Bool(b) => self.fmt_bool(*b, A::Bool(*b), verb),
            Data::Int(i) => self.fmt_float(*i as f64, A::Float(*i as f64), verb),
            Data::Num(f) => self.fmt_float(*f, A::Float(*f), verb),
            Data::Str(s) => self.fmt_string(s, A::Str(s), verb),
            Data::Array(a) => self.print_items(a, verb, depth),
            Data::Object(m) => {
                if self.f.sharp_v {
                    self.buf.extend_from_slice(b"map[string]interface {}{");
                } else {
                    self.buf.extend_from_slice(b"map[");
                }
                let mut keys: Vec<&(String, Data)> = m.iter().collect();
                keys.sort_by(|a, b| a.0.cmp(&b.0));
                for (i, (k, v)) in keys.into_iter().enumerate() {
                    if i > 0 {
                        if self.f.sharp_v {
                            self.buf.extend_from_slice(b", ");
                        } else {
                            self.buf.push(b' ');
                        }
                    }
                    self.fmt_string(k, A::Str(k), verb);
                    self.buf.push(b':');
                    self.print_data(v, verb, depth + 1);
                }
                self.buf.push(if self.f.sharp_v { b'}' } else { b']' });
            }
        }
    }

    fn print_items(&mut self, a: &[Data], verb: char, depth: usize) {
        if self.f.sharp_v {
            self.buf.extend_from_slice(b"[]interface {}{");
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    self.buf.extend_from_slice(b", ");
                }
                self.print_data(x, verb, depth + 1);
            }
            self.buf.push(b'}');
        } else {
            self.buf.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    self.buf.push(b' ');
                }
                self.print_data(x, verb, depth + 1);
            }
            self.buf.push(b']');
        }
    }
}

thread_local! {
    /// The text of the number `float` is formatting, kept between calls.
    static NUM: Cell<String> = const { Cell::new(String::new()) };
}

const LDIGITS: &[u8] = b"0123456789abcdefx";
const UDIGITS: &[u8] = b"0123456789ABCDEFX";

/// `strconv.FormatFloat(v, verb, prec, 64)` for e, E, f, g, G (and b, x
/// taken as g).
pub(crate) fn format_float(v: f64, verb: char, prec: i32) -> String {
    let mut s = String::new();
    format_float_into(v, verb, prec, &mut s);
    s
}

/// [`format_float`], appended to `s`.
pub(crate) fn format_float_into(v: f64, verb: char, prec: i32, s: &mut String) {
    if v.is_nan() {
        s.push_str("NaN");
        return;
    }
    if v.is_infinite() {
        s.push_str(if v > 0.0 { "+Inf" } else { "-Inf" });
        return;
    }
    let neg = v.is_sign_negative();
    let a = v.abs();
    if neg {
        s.push('-');
    }
    let upper = verb == 'E' || verb == 'G' || verb == 'X';
    match verb {
        'x' | 'X' => fmt_x(s, a, prec, upper),
        'f' if prec >= 0 => {
            let _ = write!(s, "{a:.*}", prec as usize);
        }
        'e' | 'E' if prec >= 0 => {
            let (d, dp) = digits_sig(a, prec as usize + 1);
            fmt_e(s, d.as_str(), dp, prec as usize, upper);
        }
        'e' | 'E' => {
            let (d, dp) = digits_shortest(a);
            fmt_e(s, d.as_str(), dp, d.len().saturating_sub(1), upper);
        }
        'f' => {
            let (d, dp) = digits_shortest(a);
            fmt_f(s, d.as_str(), dp, (d.len() as i64 - dp).max(0) as usize);
        }
        _ if prec < 0 && a < 1e6 && a.fract() == 0.0 => {
            // Shortest %g of a small whole number is its integer digits
            // (the exponent form starts at 1e6 for %g, 1e21 for %v).
            let _ = write!(s, "{}", a as u32);
        }
        _ => {
            // g
            let shortest = prec < 0;
            let (d, dp, mut prec) = if shortest {
                let (d, dp) = digits_shortest(a);
                let n = d.len() as i64;
                (d, dp, n)
            } else {
                let p = if prec == 0 { 1 } else { prec as usize };
                let (mut d, dp) = digits_sig(a, p);
                while d.len() > 1 && d.as_str().ends_with('0') {
                    d.pop();
                }
                if d.as_str() == "0" {
                    d.clear();
                }
                (d, dp, p as i64)
            };
            let nd = d.len() as i64;
            let mut eprec = prec;
            if eprec > nd && nd >= dp {
                eprec = nd;
            }
            if shortest {
                eprec = 6;
            }
            let exp = dp - 1;
            if exp < -4 || exp >= eprec {
                if prec > nd {
                    prec = nd;
                }
                fmt_e(s, d.as_str(), dp, (prec - 1).max(0) as usize, upper);
            } else {
                if prec > dp {
                    prec = nd;
                }
                fmt_f(s, d.as_str(), dp, (prec - dp).max(0) as usize);
            }
        }
    }
}

/// `%x` of a float: hexadecimal mantissa and binary exponent.
fn fmt_x(s: &mut String, a: f64, prec: i32, upper: bool) {
    let bits = a.to_bits();
    let mut exp = ((bits >> 52) & 0x7ff) as i64;
    let mut mant = bits & ((1u64 << 52) - 1);
    if exp == 0 && mant == 0 {
        exp = 0;
    } else if exp == 0 {
        // Subnormal: normalise.
        exp = -1022;
        while mant & (1u64 << 52) == 0 {
            mant <<= 1;
            exp -= 1;
        }
        mant &= (1u64 << 52) - 1;
    } else {
        exp -= 1023;
    }
    let lead = if a == 0.0 { 0 } else { 1 };
    // 52 fraction bits = 13 hex digits.
    let mut frac = mant;
    let mut nd = 13i32;
    let mut lead = lead as u64;
    if (0..13).contains(&prec) {
        let shift = 4 * (13 - prec) as u32;
        let half = 1u64 << (shift - 1);
        let rem = frac & ((1u64 << shift) - 1);
        frac >>= shift;
        if rem > half || (rem == half && frac & 1 == 1) {
            frac += 1;
            if frac >> (4 * prec as u32) != 0 {
                frac = 0;
                lead += 1;
                if lead == 2 {
                    lead = 1;
                    exp += 1;
                }
            }
        }
        nd = prec;
    } else {
        while nd > 0 && frac & 0xf == 0 {
            frac >>= 4;
            nd -= 1;
        }
    }
    let digits = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    s.push_str(if upper { "0X" } else { "0x" });
    s.push((b'0' + lead as u8) as char);
    let want = if prec >= 0 { prec } else { nd };
    if want > 0 {
        s.push('.');
        for i in (0..nd).rev() {
            let d = ((frac >> (4 * i as u32)) & 0xf) as usize;
            s.push(*digits.get(d).unwrap_or(&b'0') as char);
        }
        for _ in nd..want {
            s.push('0');
        }
    }
    s.push(if upper { 'P' } else { 'p' });
    s.push(if exp < 0 { '-' } else { '+' });
    let e = exp.unsigned_abs();
    if e < 10 {
        s.push('0');
    }
    let _ = write!(s, "{e}");
}

/// Decimal digits: on the stack when there are few (always, for the
/// shortest form), else on the heap.
struct Dig {
    buf: [u8; 64],
    len: usize,
    heap: Option<String>,
}

impl Dig {
    fn new() -> Dig {
        Dig { buf: [0; 64], len: 0, heap: None }
    }

    fn as_str(&self) -> &str {
        match &self.heap {
            Some(h) => h,
            None => core::str::from_utf8(self.buf.get(..self.len).unwrap_or_default()).unwrap_or(""),
        }
    }

    fn len(&self) -> usize {
        self.as_str().len()
    }

    fn pop(&mut self) {
        match &mut self.heap {
            Some(h) => {
                h.pop();
            }
            None => self.len = self.len.saturating_sub(1),
        }
    }

    fn clear(&mut self) {
        match &mut self.heap {
            Some(h) => h.clear(),
            None => self.len = 0,
        }
    }
}

impl Write for Dig {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if let Some(h) = &mut self.heap {
            h.push_str(s);
            return Ok(());
        }
        let end = self.len + s.len();
        match self.buf.get_mut(self.len..end) {
            Some(dst) => {
                dst.copy_from_slice(s.as_bytes());
                self.len = end;
            }
            None => {
                let mut h = String::with_capacity(end);
                h.push_str(core::str::from_utf8(self.buf.get(..self.len).unwrap_or_default()).unwrap_or(""));
                h.push_str(s);
                self.heap = Some(h);
            }
        }
        Ok(())
    }
}

/// Shortest decimal digits of `a` (>= 0) and the decimal point position.
fn digits_shortest(a: f64) -> (Dig, i64) {
    let mut d = Dig::new();
    if a == 0.0 {
        return (d, 0);
    }
    let _ = write!(d, "{a:e}");
    split_e(d)
}

/// `n` significant digits, correctly rounded.
fn digits_sig(a: f64, n: usize) -> (Dig, i64) {
    let mut d = Dig::new();
    if a == 0.0 {
        for _ in 0..n.max(1) {
            let _ = d.write_str("0");
        }
        return (d, 1);
    }
    let _ = write!(d, "{a:.*e}", n.saturating_sub(1));
    split_e(d)
}

/// `1.2345e-7` → the digits `12345` and the point position -6.
fn split_e(mut d: Dig) -> (Dig, i64) {
    let e = d.as_str();
    let (m, x) = e.split_once('e').unwrap_or((e, "0"));
    let x: i64 = x.parse().unwrap_or(0);
    let mlen = m.len();
    match &mut d.heap {
        Some(h) => {
            h.truncate(mlen);
            h.retain(|c| c.is_ascii_digit());
        }
        None => {
            let mut w = 0;
            for r in 0..mlen {
                let c = d.buf.get(r).copied().unwrap_or(0);
                if c.is_ascii_digit() {
                    if let Some(slot) = d.buf.get_mut(w) {
                        *slot = c;
                    }
                    w += 1;
                }
            }
            d.len = w;
        }
    }
    (d, x + 1)
}

fn fmt_e(s: &mut String, d: &str, dp: i64, prec: usize, upper: bool) {
    let b = d.as_bytes();
    s.push(b.first().map(|&c| c as char).unwrap_or('0'));
    if prec > 0 {
        s.push('.');
        let mut i = 1;
        let m = b.len().min(prec + 1);
        while i < m {
            s.push(b.get(i).map(|&c| c as char).unwrap_or('0'));
            i += 1;
        }
        while i <= prec {
            s.push('0');
            i += 1;
        }
    }
    s.push(if upper { 'E' } else { 'e' });
    let exp = if b.is_empty() { 0 } else { dp - 1 };
    s.push(if exp < 0 { '-' } else { '+' });
    let a = exp.unsigned_abs();
    if a < 10 {
        s.push('0');
    }
    let _ = write!(s, "{a}");
}

fn fmt_f(s: &mut String, d: &str, dp: i64, prec: usize) {
    let b = d.as_bytes();
    if dp > 0 {
        let m = (dp as usize).min(b.len());
        s.push_str(d.get(..m).unwrap_or(""));
        for _ in m..dp as usize {
            s.push('0');
        }
    } else {
        s.push('0');
    }
    if prec > 0 {
        s.push('.');
        for i in 1..=prec as i64 {
            let j = dp + i - 1;
            let c = if j >= 0 { b.get(j as usize).map(|&c| c as char).unwrap_or('0') } else { '0' };
            s.push(c);
        }
    }
}

/// `strconv.IsPrint`, closely: letters, marks, numbers, punctuation,
/// symbols and the ASCII space.
pub(crate) fn is_print(c: char) -> bool {
    if c.is_ascii() {
        return (' '..='~').contains(&c);
    }
    let u = c as u32;
    !(c.is_control()
        || c.is_whitespace()
        || u == 0xAD
        || (0x600..=0x605).contains(&u)
        || u == 0x61C
        || u == 0x6DD
        || u == 0x70F
        || u == 0x180E
        || (0x200B..=0x200F).contains(&u)
        || (0x2028..=0x202E).contains(&u)
        || (0x2060..=0x206F).contains(&u)
        || u == 0xFEFF
        || (0xFFF9..=0xFFFB).contains(&u)
        || (0xE000..=0xF8FF).contains(&u)
        || u >= 0xF0000
        || (u & 0xFFFE) == 0xFFFE
        || (0xFDD0..=0xFDEF).contains(&u))
}

fn quote_with(s: &str, q: char, ascii: bool) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push(q);
    for c in s.chars() {
        escape_rune(&mut out, c, q, ascii);
    }
    out.push(q);
    out
}

fn escape_rune(out: &mut String, c: char, q: char, ascii: bool) {
    if c == q || c == '\\' {
        out.push('\\');
        out.push(c);
        return;
    }
    if ascii {
        if c.is_ascii() && is_print(c) {
            out.push(c);
            return;
        }
    } else if is_print(c) {
        out.push(c);
        return;
    }
    match c {
        '\x07' => out.push_str("\\a"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x0b' => out.push_str("\\v"),
        c if (c as u32) < 0x20 || c as u32 == 0x7f => {
            let _ = write!(out, "\\x{:02x}", c as u32);
        }
        c if (c as u32) < 0x10000 => {
            let _ = write!(out, "\\u{:04x}", c as u32);
        }
        c => {
            let _ = write!(out, "\\U{:08x}", c as u32);
        }
    }
}

/// `strconv.Quote`.
pub(crate) fn quote(s: &str) -> String {
    quote_with(s, '"', false)
}

fn quote_ascii(s: &str) -> String {
    quote_with(s, '"', true)
}

fn quote_rune(c: char, ascii: bool) -> String {
    let mut out = String::from("'");
    escape_rune(&mut out, c, '\'', ascii);
    out.push('\'');
    out
}

fn can_backquote(s: &str) -> bool {
    s.chars()
        .all(|c| c != '`' && c != '\u{FFFD}' && (c == '\t' || !c.is_control() || c as u32 >= 0x80 && !c.is_control()))
        && !s.contains('\u{FEFF}')
}

/// `%#U`: "U+0041 'A'".
pub(crate) fn sharp_u(r: char) -> String {
    let mut s = format!("U+{:04X}", r as u32);
    if is_print(r) {
        let _ = write!(s, " '{r}'");
    }
    s
}
