//! Template data and how raymond prints it.

use core::fmt::Write as _;

/// Template data: the shapes JSON (and protobuf `Struct`) values take.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Data {
    /// `null`, or absent.
    #[default]
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// An integer (from Rust callers; JSON numbers are [`Data::Num`]).
    Int(i64),
    /// A number.
    Num(f64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Data>),
    /// An object, in insertion order. Lookups take the first matching key.
    Object(Vec<(String, Data)>),
}

impl Data {
    /// The member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Data> {
        match self {
            Data::Object(m) => m.iter().find(|(k, _)| key_eq(k, key)).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Parse JSON text (numbers become [`Data::Num`], as protobuf's
    /// `Struct` and Go's `encoding/json` read them).
    pub fn from_json(text: &str) -> Result<Data, crate::Error> {
        crate::json::parse(text)
    }
}

impl From<&str> for Data {
    fn from(s: &str) -> Data {
        Data::Str(s.to_owned())
    }
}

impl From<String> for Data {
    fn from(s: String) -> Data {
        Data::Str(s)
    }
}

impl From<f64> for Data {
    fn from(n: f64) -> Data {
        Data::Num(n)
    }
}

impl From<i64> for Data {
    fn from(n: i64) -> Data {
        Data::Int(n)
    }
}

impl From<bool> for Data {
    fn from(b: bool) -> Data {
        Data::Bool(b)
    }
}

/// String equality that rules most keys out on length and first byte
/// before comparing the rest.
#[inline]
pub(crate) fn key_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.as_bytes().first() == b.as_bytes().first() && a == b
}

/// A `fmt::Write` over a byte buffer.
pub(crate) struct Out<'a>(pub &'a mut Vec<u8>);

impl core::fmt::Write for Out<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Go's `strconv.FormatFloat(f, 'f', -1, 64)`.
pub(crate) fn write_float_f(f: f64, out: &mut Vec<u8>) {
    let _ = write_float_f_fmt(f, &mut Out(out));
}

/// [`write_float_f`] into any writer.
pub(crate) fn write_float_f_fmt(f: f64, w: &mut impl core::fmt::Write) -> core::fmt::Result {
    if f.is_nan() {
        w.write_str("NaN")
    } else if f.is_infinite() {
        w.write_str(if f > 0.0 { "+Inf" } else { "-Inf" })
    } else if f.fract() == 0.0 && f.abs() < 9.0e15 && !(f == 0.0 && f.is_sign_negative()) {
        // An integral value prints as an integer; this skips the
        // shortest-digits search for the common case.
        write_int(f as i64, w)
    } else if short_decimal(f, w) == Some(true) {
        Ok(())
    } else {
        write!(w, "{f}")
    }
}

/// The shortest decimal for a value with at most six decimals, such as a
/// price, without the general shortest-digits search: the fewest decimals
/// whose value rounds back to `f`. `None` (or `Some(false)` on a write
/// error) when the value is not one of those, or the answer is not
/// unambiguous; the caller then takes the general route, which gives the
/// same digits.
fn short_decimal(f: f64, w: &mut impl core::fmt::Write) -> Option<bool> {
    let mut scale = 1.0f64;
    for k in 1..=6u32 {
        scale *= 10.0;
        let x = f * scale;
        if x.is_nan() || x.abs() >= 4.0e15 {
            return None;
        }
        let m = x.round();
        let mut hit = None;
        for c in [m - 1.0, m, m + 1.0] {
            if c / scale == f {
                if hit.is_some() {
                    return None;
                }
                hit = Some(c);
            }
        }
        let Some(m) = hit else { continue };
        let digits = m.abs() as u64;
        let pow = 10u64.pow(k);
        let (int, frac) = (digits / pow, digits % pow);
        if frac % 10 == 0 {
            return None;
        }
        let mut buf = [b'0'; 6];
        let mut rest = frac;
        for i in (0..k as usize).rev() {
            if let Some(b) = buf.get_mut(i) {
                *b = b'0' + (rest % 10) as u8;
            }
            rest /= 10;
        }
        let frac = core::str::from_utf8(buf.get(..k as usize)?).ok()?;
        let ok = (if f < 0.0 { w.write_char('-') } else { Ok(()) })
            .and_then(|()| write_int(int as i64, w))
            .and_then(|()| w.write_char('.'))
            .and_then(|()| w.write_str(frac));
        return Some(ok.is_ok());
    }
    None
}

pub(crate) fn go_float_f(f: f64) -> String {
    let mut v = Vec::new();
    write_float_f(f, &mut v);
    String::from_utf8(v).unwrap_or_default()
}

/// An integer in decimal, without `fmt`'s machinery.
pub(crate) fn write_int(i: i64, w: &mut impl core::fmt::Write) -> core::fmt::Result {
    let mut buf = [0u8; 20];
    let mut at = buf.len();
    let mut n = i.unsigned_abs();
    loop {
        at -= 1;
        if let Some(b) = buf.get_mut(at) {
            *b = b'0' + (n % 10) as u8;
        }
        n /= 10;
        if n == 0 || at == 0 {
            break;
        }
    }
    if i < 0 {
        w.write_char('-')?;
    }
    w.write_str(core::str::from_utf8(buf.get(at..).unwrap_or_default()).unwrap_or_default())
}

/// Go's `%v` for a float64: `strconv.FormatFloat(f, 'g', -1, 64)`.
pub(crate) fn write_float_g(f: f64, out: &mut Vec<u8>) {
    if !f.is_finite() || f == 0.0 {
        write_float_f(f, out);
        return;
    }
    // Shortest digits and decimal exponent, from Rust's `{:e}`.
    let mut buf = [0u8; 40];
    let mut w = Slice { buf: &mut buf, len: 0 };
    let _ = write!(w, "{f:e}");
    let len = w.len;
    let s = buf.get(..len).unwrap_or_default();
    let epos = s.iter().position(|&c| c == b'e').unwrap_or(s.len());
    let exp: i32 =
        core::str::from_utf8(s.get(epos + 1..).unwrap_or_default()).ok().and_then(|e| e.parse().ok()).unwrap_or(0);
    if !(-4..6).contains(&exp) {
        out.extend_from_slice(s.get(..epos).unwrap_or_default());
        out.push(b'e');
        out.push(if exp < 0 { b'-' } else { b'+' });
        let a = exp.unsigned_abs();
        if a < 10 {
            out.push(b'0');
        }
        let _ = write!(Out(out), "{a}");
    } else {
        write_float_f(f, out);
    }
}

/// A `fmt::Write` into a fixed buffer; fails when it is full.
pub(crate) struct Slice<'a> {
    pub buf: &'a mut [u8],
    pub len: usize,
}

impl core::fmt::Write for Slice<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// raymond's `Str` for data: arrays concatenate their items, maps print as
/// Go's `%s` does.
pub(crate) fn write_data(d: &Data, out: &mut Vec<u8>) {
    match d {
        Data::Null => {}
        Data::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Data::Int(i) => {
            let _ = write_int(*i, &mut Out(out));
        }
        Data::Num(f) => write_float_f(*f, out),
        Data::Str(s) => out.extend_from_slice(s.as_bytes()),
        Data::Array(a) => {
            for x in a {
                write_data(x, out);
            }
        }
        Data::Object(_) => write_go_s(d, out),
    }
}

/// Go's `fmt` `%s` verb applied to a decoded JSON value.
pub(crate) fn write_go_s(d: &Data, out: &mut Vec<u8>) {
    match d {
        Data::Null => out.extend_from_slice(b"<nil>"),
        Data::Bool(b) => out.extend_from_slice(if *b { b"%!s(bool=true)" } else { b"%!s(bool=false)" }),
        Data::Int(i) => {
            let _ = write!(Out(out), "%!s(int={i})");
        }
        Data::Num(f) => {
            out.extend_from_slice(b"%!s(float64=");
            write_float_g(*f, out);
            out.push(b')');
        }
        Data::Str(s) => out.extend_from_slice(s.as_bytes()),
        Data::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_go_s(x, out);
            }
            out.push(b']');
        }
        Data::Object(m) => {
            out.extend_from_slice(b"map[");
            // Go prints map keys sorted. Sort indices without allocating
            // for small maps: selection by repeated minimum.
            let mut last: Option<&str> = None;
            for i in 0..m.len() {
                let next = m.iter().filter(|(k, _)| last.is_none_or(|l| k.as_str() > l)).min_by(|a, b| a.0.cmp(&b.0));
                let Some((k, v)) = next else { break };
                if i > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(k.as_bytes());
                out.push(b':');
                write_go_s(v, out);
                last = Some(k.as_str());
            }
            out.push(b']');
        }
    }
}

/// raymond's escape: `& ' < > "` as `&amp; &apos; &lt; &gt; &quot;`.
pub(crate) fn escape_into(s: &[u8], out: &mut Vec<u8>) {
    let mut run = 0usize;
    for (i, &c) in s.iter().enumerate() {
        // '"' & '\'' < > all sit below 0x40: one range test skips most bytes.
        if c >= 0x40 || !matches!(c, b'&' | b'\'' | b'<' | b'>' | b'"') {
            continue;
        }
        let rep: &[u8] = match c {
            b'&' => b"&amp;",
            b'\'' => b"&apos;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            _ => b"&quot;",
        };
        out.extend_from_slice(s.get(run..i).unwrap_or_default());
        out.extend_from_slice(rep);
        run = i + 1;
    }
    out.extend_from_slice(s.get(run..).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(f: f64) -> String {
        let mut v = Vec::new();
        write_float_g(f, &mut v);
        String::from_utf8(v).unwrap_or_default()
    }

    #[test]
    fn ints() {
        for i in [0i64, 7, -7, 10, 1234567890, i64::MAX, i64::MIN] {
            let mut v = Vec::new();
            let _ = write_int(i, &mut Out(&mut v));
            assert_eq!(String::from_utf8(v).unwrap_or_default(), i.to_string());
        }
        assert_eq!(go_float_f(-3.0), "-3");
        assert_eq!(go_float_f(8999999999999999.0), "8999999999999999");
        assert_eq!(go_float_f(9.5e15), "9500000000000000");
    }

    #[test]
    fn short_decimals_match_the_general_route() {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        for i in 0..200_000u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let k = i % 7;
            let int = (x % 100_000_000) as f64;
            let f = if i % 3 == 0 { int / 10f64.powi(k as i32) } else { f64::from_bits(x) };
            let f = if i % 2 == 0 { -f } else { f };
            if !f.is_finite() {
                continue;
            }
            let mut v = Vec::new();
            write_float_f(f, &mut v);
            let want = if f == 0.0 && f.is_sign_negative() { "-0".to_string() } else { format!("{f}") };
            assert_eq!(String::from_utf8(v).unwrap_or_default(), want, "{f:e}");
        }
        for f in [9.99, 0.1, 0.3, 1234.5, -0.5, 100.01, 0.000001, 0.0000001, 2.675, 1e-7, 4.35, 0.1 + 0.2] {
            assert_eq!(go_float_f(f), format!("{f}"));
        }
    }

    #[test]
    fn floats() {
        assert_eq!(go_float_f(1.0), "1");
        assert_eq!(go_float_f(0.1), "0.1");
        assert_eq!(go_float_f(1e21), "1000000000000000000000");
        assert_eq!(go_float_f(-0.0), "-0");
        assert_eq!(g(1.0), "1");
        assert_eq!(g(123456.0), "123456");
        assert_eq!(g(1234567.0), "1.234567e+06");
        assert_eq!(g(1e6), "1e+06");
        assert_eq!(g(0.0001), "0.0001");
        assert_eq!(g(0.00001), "1e-05");
        assert_eq!(g(1e100), "1e+100");
        assert_eq!(g(-2.5), "-2.5");
    }

    #[test]
    fn maps() {
        let d = Data::Object(vec![
            ("b".into(), Data::Num(1.0)),
            ("a".into(), Data::Str("x".into())),
            ("c".into(), Data::Array(vec![Data::Bool(true), Data::Null])),
        ]);
        let mut v = Vec::new();
        write_data(&d, &mut v);
        assert_eq!(String::from_utf8(v).unwrap_or_default(), "map[a:x b:%!s(float64=1) c:[%!s(bool=true) <nil>]]");
    }
}
