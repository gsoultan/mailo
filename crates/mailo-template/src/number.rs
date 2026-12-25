//! Numbers as text.

use core::fmt::Write as _;

/// A buffer on the stack that `write!` can fill. What does not fit is lost,
/// so callers size it for the longest text they ask for.
pub(crate) struct Stack<const N: usize> {
    text: [u8; N],
    len: usize,
}

impl<const N: usize> Stack<N> {
    pub fn new() -> Stack<N> {
        Stack { text: [0; N], len: 0 }
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.text.get(..self.len).unwrap_or_default()
    }
}

impl<const N: usize> core::fmt::Write for Stack<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        self.text.get_mut(self.len..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// `write!` into a byte buffer.
pub(crate) struct Text<'a>(pub &'a mut Vec<u8>);

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// A finite number's significant digits: `d.ddd` times ten to the `exponent`.
pub(crate) struct Decimal {
    digits: Stack<32>,
    pub exponent: i32,
}

impl Decimal {
    /// The fewest digits that read back as `f`, whose sign is ignored.
    pub fn shortest(f: f64) -> Decimal {
        let mut text = Stack::<32>::new();
        let _ = write!(text, "{:e}", f.abs());
        let mut digits = Stack::new();
        let mut parts = core::str::from_utf8(text.as_bytes()).unwrap_or("").split('e');
        for part in parts.next().unwrap_or("0").split('.') {
            let _ = digits.write_str(part);
        }
        Decimal { digits, exponent: parts.next().and_then(|e| e.parse().ok()).unwrap_or(0) }
    }

    pub fn digits(&self) -> &[u8] {
        self.digits.as_bytes()
    }

    /// `ddd.ddd`.
    pub fn write_plain(&self, out: &mut Vec<u8>) {
        let digits = self.digits();
        let point = self.exponent + 1;
        if point <= 0 {
            out.extend_from_slice(b"0.");
            out.resize(out.len() + point.unsigned_abs() as usize, b'0');
            out.extend_from_slice(digits);
            return;
        }
        let point = point as usize;
        match digits.split_at_checked(point) {
            Some((whole, rest)) => {
                out.extend_from_slice(whole);
                if !rest.is_empty() {
                    out.push(b'.');
                    out.extend_from_slice(rest);
                }
            }
            None => {
                out.extend_from_slice(digits);
                out.resize(out.len() + point - digits.len(), b'0');
            }
        }
    }

    /// `d.dde+xx`, the exponent at least `width` digits wide.
    pub fn write_scientific(&self, width: usize, out: &mut Vec<u8>) {
        if let Some((first, rest)) = self.digits().split_first() {
            out.push(*first);
            if !rest.is_empty() {
                out.push(b'.');
                out.extend_from_slice(rest);
            }
        }
        write_exponent(self.exponent, width, out);
    }
}

pub(crate) fn write_exponent(exponent: i32, width: usize, out: &mut Vec<u8>) {
    let sign = if exponent < 0 { '-' } else { '+' };
    let _ = write!(Text(out), "e{sign}{:0width$}", exponent.unsigned_abs());
}

/// `NaN`, `+Inf` or `-Inf`.
pub(crate) fn not_finite(f: f64) -> Option<&'static str> {
    if f.is_nan() {
        Some("NaN")
    } else if f.is_infinite() {
        Some(if f > 0.0 { "+Inf" } else { "-Inf" })
    } else {
        None
    }
}

/// The shortest text that reads back as `f`, never with an exponent.
pub(crate) fn write_plain(f: f64, out: &mut Vec<u8>) {
    write_with(f, out, Decimal::write_plain);
}

/// The shortest text that reads back as `f`, with an exponent when it is
/// below -4 or above 5: what Go prints for `%v`.
pub(crate) fn write_g(f: f64, out: &mut Vec<u8>) {
    write_with(
        f,
        out,
        |d, out| {
            if (-4..6).contains(&d.exponent) { d.write_plain(out) } else { d.write_scientific(2, out) }
        },
    );
}

fn write_with(f: f64, out: &mut Vec<u8>, finite: impl FnOnce(&Decimal, &mut Vec<u8>)) {
    if let Some(name) = not_finite(f) {
        return out.extend_from_slice(name.as_bytes());
    }
    if f.is_sign_negative() {
        out.push(b'-');
    }
    // Most numbers in mail are small and whole.
    let magnitude = f.abs();
    if magnitude < 100_000.0 && magnitude.fract() == 0.0 {
        return write_unsigned(magnitude as u64, out);
    }
    finite(&Decimal::shortest(f), out);
}

/// Write a finite number, without its sign, with so many digits after the
/// point.
pub(crate) fn write_fixed(f: f64, digits: usize, out: &mut Vec<u8>) {
    let bits = f.abs().to_bits();
    let (exponent, fraction) = ((bits >> 52) as u32, bits & ((1 << 52) - 1));
    // Most are a whole number of 2^-shift, few enough that the digits that
    // are wanted can be had with one multiplication.
    let shift = 1075u32.wrapping_sub(exponent);
    let ten = 10u64.checked_pow(digits as u32).filter(|_| digits < 20);
    let (Some(ten), 1..=120, true) = (ten, shift, exponent > 0) else {
        let _ = write!(Text(out), "{:.*}", digits, f.abs());
        return;
    };
    // At most 2^53 * 10^19, which fits.
    let scaled = u128::from(fraction | 1 << 52) * u128::from(ten);
    let (whole, rest, half) = (scaled >> shift, scaled & ((1 << shift) - 1), 1 << (shift - 1));
    // To the nearest, and to the even one of two that are as near.
    let rounded = whole + u128::from(rest > half || (rest == half && whole & 1 == 1));
    let ten = u128::from(ten);
    // Both fit, the first as numbers of this size are below 2^53.
    write_unsigned((rounded / ten) as u64, out);
    if digits > 0 {
        out.push(b'.');
        let start = out.len();
        out.resize(start + digits, b'0');
        let mut left = (rounded % ten) as u64;
        for place in out.iter_mut().skip(start).rev() {
            *place = b'0' + (left % 10) as u8;
            left /= 10;
        }
    }
}

pub(crate) fn write_int(n: i64, out: &mut Vec<u8>) {
    if n < 0 {
        out.push(b'-');
    }
    write_unsigned(n.unsigned_abs(), out);
}

fn write_unsigned(mut n: u64, out: &mut Vec<u8>) {
    let mut text = [0u8; 20];
    let mut from = text.len();
    for slot in text.iter_mut().rev() {
        *slot = b'0' + (n % 10) as u8;
        from -= 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(text.get(from..).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_digits_are_those_of_the_standard_library() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut out = Vec::new();
        for index in 0..400_000u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let f = match index % 4 {
                0 => (seed % 100_000_000) as f64 / 100.0,
                1 => (seed % 1_000_000) as f64 / 64.0,
                2 => f64::from_bits(seed & !(0x7ff << 52) | (900 + seed % 200) << 52),
                _ => f64::from_bits(seed),
            };
            if !f.is_finite() {
                continue;
            }
            let digits = (seed >> 40) as usize % 23;
            out.clear();
            write_fixed(f, digits, &mut out);
            assert_eq!(String::from_utf8_lossy(&out), format!("{:.*}", digits, f.abs()), "{f:?} {digits}");
        }
    }

    #[test]
    fn floats() {
        let show = |f: f64| {
            let (mut plain, mut g) = (Vec::new(), Vec::new());
            write_plain(f, &mut plain);
            write_g(f, &mut g);
            (String::from_utf8(plain).unwrap(), String::from_utf8(g).unwrap())
        };
        for (f, plain, g) in [
            (0.0, "0", "0"),
            (-0.0, "-0", "-0"),
            (9.5, "9.5", "9.5"),
            (1e6, "1000000", "1e+06"),
            (99_999.0, "99999", "99999"),
            (999_999.0, "999999", "999999"),
            (1.2e-5, "0.000012", "1.2e-05"),
            (0.0001, "0.0001", "0.0001"),
            (1.234_567_89e8, "123456789", "1.23456789e+08"),
            (1e-100, &format!("0.{}1", "0".repeat(99)), "1e-100"),
            (f64::MAX, &format!("17976931348623157{}", "0".repeat(292)), "1.7976931348623157e+308"),
            (f64::NAN, "NaN", "NaN"),
            (f64::NEG_INFINITY, "-Inf", "-Inf"),
        ] {
            assert_eq!(show(f), (plain.to_owned(), g.to_owned()));
        }
        let mut out = Vec::new();
        write_int(i64::MIN, &mut out);
        assert_eq!(out, b"-9223372036854775808");
    }
}
