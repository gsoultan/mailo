//! Scanning and copying short header text in one step.
//!
//! [`classify`] turns up to 64 bytes into one bit mask per character
//! class, so an address parser can work on whole words of bits instead of
//! looping over bytes. [`append_plain_header`] checks and copies a header
//! field in the same pass.
//!
//! # Safety argument
//!
//! The same rules as `simd.rs`: a `#[target_feature]` function is called
//! only after the CPU check, and every load and store stays inside a slice
//! whose length was checked. Loads of short input are masked, so bytes
//! past the end of the slice are never read. `set_len` follows stores that
//! cover every byte it exposes.
#![allow(unsafe_code)]
#![allow(unused_unsafe)]

use alloc::vec::Vec;

/// One bit per input byte (bit 0 is the first byte) for each class of
/// character that matters in an address. A byte in no class (quotes,
/// controls, non-ASCII, ...) has no bit set anywhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Classes {
    /// RFC 5322 `atext`.
    pub atext: u64,
    /// ASCII letters, digits and `-`: what a domain label is made of.
    pub label: u64,
    /// `.`
    pub dot: u64,
    /// `@`
    pub at: u64,
    /// `<`
    pub open: u64,
    /// `>`
    pub close: u64,
    /// Space (not tab).
    pub space: u64,
    /// `,`
    pub comma: u64,
}

impl Classes {
    /// The masks as seen from byte `n` on.
    #[inline]
    #[must_use]
    pub fn skip(self, n: u32) -> Classes {
        let f = |m: u64| m.checked_shr(n).unwrap_or(0);
        Classes {
            atext: f(self.atext),
            label: f(self.label),
            dot: f(self.dot),
            at: f(self.at),
            open: f(self.open),
            close: f(self.close),
            space: f(self.space),
            comma: f(self.comma),
        }
    }
}

const ATEXT: u8 = 1;
const LABEL: u8 = 1 << 1;
const DOT: u8 = 1 << 2;
const AT: u8 = 1 << 3;
const OPEN: u8 = 1 << 4;
const CLOSE: u8 = 1 << 5;
const SPACE: u8 = 1 << 6;
const COMMA: u8 = 1 << 7;

// Built at compile time: an out-of-range index fails the build.
#[allow(clippy::indexing_slicing)]
static CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 128 {
        let c = i as u8;
        t[i] = match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' => ATEXT | LABEL,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'/' | b'=' | b'?' | b'^' | b'_' | b'`' | b'{'
            | b'|' | b'}' | b'~' => ATEXT,
            b'.' => DOT,
            b'@' => AT,
            b'<' => OPEN,
            b'>' => CLOSE,
            b' ' => SPACE,
            b',' => COMMA,
            _ => 0,
        };
        i += 1;
    }
    t
};

/// The classes of the first 64 bytes of `s` (all of it, if shorter).
#[inline]
pub fn classify(s: &[u8]) -> Classes {
    let s = s.get(..64).unwrap_or(s);
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::classify(s) };
    }
    classify_portable(s)
}

fn classify_portable(s: &[u8]) -> Classes {
    let mut c = Classes::default();
    for (i, chunk) in s.chunks(8).enumerate() {
        let mut w = [0u8; 8];
        for (d, &b) in w.iter_mut().zip(chunk) {
            *d = CLASS.get(usize::from(b)).copied().unwrap_or(0);
        }
        let x = u64::from_le_bytes(w);
        // Bit `k` of every byte, gathered into the low eight bits.
        let bits = |k: u32| (((x >> k) & crate::LO).wrapping_mul(0x0102_0408_1020_4080) >> 56) << (i * 8);
        c.atext |= bits(0);
        c.label |= bits(1);
        c.dot |= bits(2);
        c.at |= bits(3);
        c.open |= bits(4);
        c.close |= bits(5);
        c.space |= bits(6);
        c.comma |= bits(7);
    }
    c
}

/// Append `name: value` and a CRLF if that needs no encoding, escaping or
/// folding: a name of visible ASCII without `:`, a value for which
/// [`plain_ascii`](crate::plain_ascii) holds, and a line of at most 78
/// columns. Otherwise append nothing and return false; the caller then
/// takes the slow path, which also tells an unusual field from a bad one.
#[inline]
pub fn append_plain_header(name: &[u8], value: &[u8], out: &mut Vec<u8>) -> bool {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::header(name, value, out) };
    }
    if name.is_empty() || name.len() > 64 || value.len() > 64 || name.len() + value.len() > 76 {
        return false;
    }
    if !crate::visible_ascii(name) || crate::find_byte(b':', name).is_some() || !crate::plain_ascii(value) {
        return false;
    }
    out.reserve(name.len() + value.len() + 4);
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
    true
}

/// [`append_plain_header`] for each of `fields` in turn, stopping at the
/// first one that needs the slow path. Returns how many were written.
#[inline]
pub fn append_plain_headers(fields: &[(&str, &str)], out: &mut Vec<u8>) -> usize {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::headers(fields, out) };
    }
    fields.iter().take_while(|(n, v)| append_plain_header(n.as_bytes(), v.as_bytes(), out)).count()
}

/// Append `text` if [`plain_ascii`](crate::plain_ascii) holds for it;
/// otherwise append nothing and return false.
#[inline]
pub fn append_plain(text: &[u8], out: &mut Vec<u8>) -> bool {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if text.len() <= 64 && crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::plain(text, out) };
    }
    let ok = crate::plain_ascii(text);
    if ok {
        out.extend_from_slice(text);
    }
    ok
}

/// Look at the first line of `s`: the index of its LF (`s.len()` if there
/// is none), and of the first `:` before that (the LF's index again if
/// there is none).
#[inline]
pub fn scan_line(s: &[u8]) -> (usize, usize) {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::line(s) };
    }
    let end = crate::find_byte(b'\n', s).unwrap_or(s.len());
    (end, crate::find_byte(b':', s.get(..end).unwrap_or(s)).unwrap_or(end))
}

/// Where the LFs and the colons are in the first 64 bytes of `s`, as bit
/// masks (bit 0 is the first byte).
#[inline]
pub fn lf_and_colon_masks(s: &[u8]) -> (u64, u64) {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::lf_colon(s) };
    }
    let (mut lf, mut colon) = (0u64, 0u64);
    for (i, chunk) in s.get(..64).unwrap_or(s).chunks(8).enumerate() {
        let mut w = [0u8; 8];
        if let Some(d) = w.get_mut(..chunk.len()) {
            d.copy_from_slice(chunk);
        }
        let x = u64::from_le_bytes(w);
        lf |= crate::byte_mask(x, b'\n') << (i * 8);
        colon |= crate::byte_mask(x, b':') << (i * 8);
    }
    (lf, colon)
}

/// `s` as text if it is all printable ASCII (0x20..=0x7E).
#[inline]
pub fn printable_str(s: &[u8]) -> Option<&str> {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`), and
        // `printable` has just shown every byte to be ASCII.
        return unsafe { if avx512::printable(s) { Some(core::str::from_utf8_unchecked(s)) } else { None } };
    }
    let ok = s.iter().fold(true, |ok, &c| ok & (c.wrapping_sub(0x20) < 0x5f));
    if ok { core::str::from_utf8(s).ok() } else { None }
}

/// Index of the first LF followed by `--`: where a MIME delimiter line
/// may start.
#[inline]
pub fn find_lf_dashes(s: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if crate::simd::level() >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::lf_dashes(s) };
    }
    crate::find(b"\n--", s)
}

#[cfg(all(target_arch = "x86_64", mailo_avx512))]
// `build.rs` compiles this only where the intrinsics exist.
#[allow(clippy::incompatible_msrv)]
mod avx512 {
    use super::{AT, ATEXT, CLASS, CLOSE, COMMA, Classes, DOT, LABEL, OPEN, SPACE, Vec};
    use core::arch::x86_64::*;

    /// The low `n` bits set; `n` is at most 64.
    #[inline(always)]
    fn low(n: usize) -> u64 {
        u64::MAX.checked_shr(64 - n as u32).unwrap_or(0)
    }

    /// Up to 64 bytes of `s`, zeros after its end.
    #[inline]
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    unsafe fn load(s: &[u8]) -> (__m512i, u64) {
        let k = low(s.len().min(64));
        // SAFETY: only bytes with a mask bit are read, all inside `s`.
        (unsafe { _mm512_maskz_loadu_epi8(k, s.as_ptr().cast()) }, k)
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn classify(s: &[u8]) -> Classes {
        // SAFETY: `CLASS` is 256 bytes; the loads cover its first 128.
        unsafe {
            let t0 = _mm512_loadu_si512(CLASS.as_ptr().cast());
            let t1 = _mm512_loadu_si512(CLASS.as_ptr().add(64).cast());
            let (v, _) = load(s);
            // The lookup ignores bit 7, so non-ASCII bytes are masked out.
            let ascii = !_mm512_movepi8_mask(v);
            let c = _mm512_maskz_permutex2var_epi8(ascii, t0, v, t1);
            let m = |bit: u8| _mm512_test_epi8_mask(c, _mm512_set1_epi8(bit as i8));
            Classes {
                atext: m(ATEXT),
                label: m(LABEL),
                dot: m(DOT),
                at: m(AT),
                open: m(OPEN),
                close: m(CLOSE),
                space: m(SPACE),
                comma: m(COMMA),
            }
        }
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn plain(text: &[u8], out: &mut Vec<u8>) -> bool {
        if text.len() > 64 {
            return false;
        }
        // SAFETY: the load is masked to `text`; the store fits in the 64
        // spare bytes reserved, and covers the `text.len()` bytes added.
        unsafe {
            let (v, k) = load(text);
            let ok = _mm512_cmplt_epu8_mask(_mm512_sub_epi8(v, _mm512_set1_epi8(0x20)), _mm512_set1_epi8(0x5f))
                & _mm512_cmpneq_epi8_mask(v, _mm512_set1_epi8(b'=' as i8));
            if k & !ok != 0 {
                return false;
            }
            out.reserve(64);
            let start = out.len();
            _mm512_storeu_si512(out.as_mut_ptr().add(start).cast(), v);
            out.set_len(start + text.len());
        }
        true
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn lf_colon(s: &[u8]) -> (u64, u64) {
        // SAFETY: a masked load inside `s`.
        let (v, _) = unsafe { load(s) };
        (
            _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\n' as i8)),
            _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b':' as i8)),
        )
    }

    /// Whether every byte is in 0x20..=0x7E.
    ///
    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn printable(s: &[u8]) -> bool {
        s.chunks(64).all(|chunk| {
            // SAFETY: a masked load inside `chunk`.
            let (ok, k) = unsafe {
                let (v, k) = load(chunk);
                (_mm512_cmplt_epu8_mask(_mm512_sub_epi8(v, _mm512_set1_epi8(0x20)), _mm512_set1_epi8(0x5f)), k)
            };
            k & !ok == 0
        })
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn line(s: &[u8]) -> (usize, usize) {
        let mut colon = usize::MAX;
        for (i, chunk) in s.chunks(64).enumerate() {
            // SAFETY: a masked load inside `chunk`.
            let (lf, co) = unsafe {
                let (v, _) = load(chunk);
                (
                    _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\n' as i8)),
                    _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b':' as i8)),
                )
            };
            // Only colons before the first LF count.
            let co = co & lf.wrapping_sub(1) & !lf;
            if colon == usize::MAX && co != 0 {
                colon = i * 64 + co.trailing_zeros() as usize;
            }
            if lf != 0 {
                let end = i * 64 + lf.trailing_zeros() as usize;
                return (end, colon.min(end));
            }
        }
        (s.len(), colon.min(s.len()))
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn lf_dashes(s: &[u8]) -> Option<usize> {
        let mut at = 0;
        // 64 candidate positions per turn, plus the two bytes after them.
        while let Some(w) = s.get(at..at + 66) {
            // SAFETY: `w` has 66 bytes: the loads cover 0..64 and 2..66.
            let mut m = unsafe {
                let a = _mm512_loadu_si512(w.as_ptr().cast());
                let c = _mm512_loadu_si512(w.as_ptr().add(2).cast());
                _mm512_cmpeq_epi8_mask(a, _mm512_set1_epi8(b'\n' as i8))
                    & _mm512_cmpeq_epi8_mask(c, _mm512_set1_epi8(b'-' as i8))
            };
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                if w.get(i + 1) == Some(&b'-') {
                    return Some(at + i);
                }
                m &= m - 1;
            }
            at += 64;
        }
        crate::find(b"\n--", s.get(at..)?).map(|i| at + i)
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn headers(fields: &[(&str, &str)], out: &mut Vec<u8>) -> usize {
        let mut done = 0;
        for (n, v) in fields {
            // SAFETY: the features are enabled here too.
            if !unsafe { header(n.as_bytes(), v.as_bytes(), out) } {
                break;
            }
            done += 1;
        }
        done
    }

    /// # Safety
    /// The CPU must support AVX-512 F, BW and VBMI, and BMI1, BMI2 and LZCNT.
    #[inline]
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,bmi1,bmi2,lzcnt")]
    pub(super) unsafe fn header(name: &[u8], value: &[u8], out: &mut Vec<u8>) -> bool {
        // Every store below starts at most 130 bytes in and is at most 64
        // bytes long.
        const ROOM: usize = 64 + 2 + 64 + 64;
        if name.is_empty() || name.len() > 64 || value.len() > 64 || name.len() + value.len() > 76 {
            return false;
        }
        // SAFETY: masked loads read only inside the slices; the stores fit
        // in the spare room reserved first; `set_len` covers bytes written
        // by them (name, ": ", value, CRLF, back to back).
        unsafe {
            let (n, nk) = load(name);
            let (v, vk) = load(value);
            // 0x21..=0x7e except ':'.
            let n_ok = _mm512_cmplt_epu8_mask(_mm512_sub_epi8(n, _mm512_set1_epi8(0x21)), _mm512_set1_epi8(0x5e))
                & _mm512_cmpneq_epi8_mask(n, _mm512_set1_epi8(b':' as i8));
            // 0x20..=0x7e except '='.
            let v_ok = _mm512_cmplt_epu8_mask(_mm512_sub_epi8(v, _mm512_set1_epi8(0x20)), _mm512_set1_epi8(0x5f))
                & _mm512_cmpneq_epi8_mask(v, _mm512_set1_epi8(b'=' as i8));
            if (nk & !n_ok) | (vk & !v_ok) != 0 {
                return false;
            }
            out.reserve(ROOM);
            let start = out.len();
            let d = out.as_mut_ptr().add(start);
            _mm512_storeu_si512(d.cast(), n);
            let d = d.add(name.len());
            d.cast::<[u8; 2]>().write_unaligned(*b": ");
            let d = d.add(2);
            _mm512_storeu_si512(d.cast(), v);
            d.add(value.len()).cast::<[u8; 2]>().write_unaligned(*b"\r\n");
            out.set_len(start + name.len() + value.len() + 4);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(x: &mut u64) -> u8 {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x >> 32) as u8
    }

    #[test]
    fn classes_match_bytewise() {
        let mut x = 0x1234_5678_9abc_def1u64;
        for len in 0..80usize {
            for round in 0..300 {
                let s: Vec<u8> = (0..len)
                    .map(|_| if round % 2 == 0 { random(&mut x) } else { 0x20 + random(&mut x) % 0x60 })
                    .collect();
                let c = classify(&s);
                assert_eq!(c, classify_portable(s.get(..64).unwrap_or(&s)));
                for i in 0..64 {
                    let b = s.get(i).copied().unwrap_or(0);
                    let on = |m: u64| m >> i & 1 == 1;
                    let label = b.is_ascii_alphanumeric() || b == b'-';
                    assert_eq!(on(c.label), label);
                    assert_eq!(on(c.atext), label || (b != 0 && b"!#$%&'*+/=?^_`{|}~".contains(&b)));
                    for (m, want) in
                        [(c.dot, b'.'), (c.at, b'@'), (c.open, b'<'), (c.close, b'>'), (c.space, b' '), (c.comma, b',')]
                    {
                        assert_eq!(on(m), b == want);
                    }
                }
            }
        }
    }

    #[test]
    fn line_scans_match_bytewise() {
        let mut x = 0xabcd_ef01_2345_6789u64;
        for len in 0..200usize {
            for round in 0..60usize {
                // From dense to sparse special bytes.
                let every = [3, 20, 90][round % 3];
                let s: Vec<u8> = (0..len)
                    .map(|_| {
                        if usize::from(random(&mut x)) % every == 0 {
                            b"\n:-=\xc3\xa9\x7f \t\r"[usize::from(random(&mut x) % 10)]
                        } else if round % 2 == 0 {
                            b'-'
                        } else {
                            b'a'
                        }
                    })
                    .collect();
                let end = s.iter().position(|&c| c == b'\n').unwrap_or(len);
                assert_eq!(scan_line(&s), (end, s[..end].iter().position(|&c| c == b':').unwrap_or(end)));
                let mask = |b: u8| s.iter().take(64).rev().fold(0u64, |m, &c| m << 1 | u64::from(c == b));
                assert_eq!(lf_and_colon_masks(&s), (mask(b'\n'), mask(b':')));
                let text = s.iter().all(|&c| (0x20..0x7f).contains(&c)).then(|| core::str::from_utf8(&s).unwrap());
                assert_eq!(printable_str(&s), text);
                assert_eq!(find_lf_dashes(&s), s.windows(3).position(|w| w == b"\n--"));
                let mut out = b"keep".to_vec();
                let plain = crate::plain_ascii(&s);
                assert_eq!(append_plain(&s, &mut out), plain);
                assert_eq!(out, if plain { [b"keep", &s[..]].concat() } else { b"keep".to_vec() });
            }
        }
    }

    #[test]
    fn plain_header_matches_rules() {
        let mut x = 0xfeed_f00d_dead_beefu64;
        for n in 0..70usize {
            for v in 0..70usize {
                for bad in 0..4 {
                    let mut name = alloc::vec![b'n'; n];
                    let mut value = alloc::vec![b'v'; v];
                    if bad & 1 == 1 && n > 0 {
                        let at = usize::from(random(&mut x)) % n;
                        name[at] = random(&mut x);
                    }
                    if bad & 2 == 2 && v > 0 {
                        let at = usize::from(random(&mut x)) % v;
                        value[at] = random(&mut x);
                    }
                    let ok = n > 0
                        && n <= 64
                        && v <= 64
                        && n + v <= 76
                        && name.iter().all(|&c| (0x21..0x7f).contains(&c) && c != b':')
                        && value.iter().all(|&c| (0x20..0x7f).contains(&c) && c != b'=');
                    let mut out = b"keep".to_vec();
                    assert_eq!(append_plain_header(&name, &value, &mut out), ok, "{name:?} {value:?}");
                    let mut want = b"keep".to_vec();
                    if ok {
                        want.extend_from_slice(&[&name[..], b": ", &value, b"\r\n"].concat());
                    }
                    assert_eq!(out, want);
                }
            }
        }
    }
}
