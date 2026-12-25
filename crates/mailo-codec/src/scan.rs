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
//! past the end of the slice are never read; without masks (AVX2), short
//! input is put together from overlapping loads inside the slice. `set_len` follows stores that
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
    classify_at(crate::simd::level(), s)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn classify_at(level: u8, s: &[u8]) -> Classes {
    let s = s.get(..64).unwrap_or(s);
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::classify(s) };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::classify(s) };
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
    append_plain_header_at(crate::simd::level(), name, value, out)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn append_plain_header_at(level: u8, name: &[u8], value: &[u8], out: &mut Vec<u8>) -> bool {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::header(name, value, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::header(name, value, out) };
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
    append_plain_headers_at(crate::simd::level(), fields, out)
}

#[inline(always)]
fn append_plain_headers_at(level: u8, fields: &[(&str, &str)], out: &mut Vec<u8>) -> usize {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::headers(fields, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::headers(fields, out) };
    }
    fields.iter().take_while(|(n, v)| append_plain_header_at(level, n.as_bytes(), v.as_bytes(), out)).count()
}

/// Append `text` if [`plain_ascii`](crate::plain_ascii) holds for it;
/// otherwise append nothing and return false.
#[inline]
pub fn append_plain(text: &[u8], out: &mut Vec<u8>) -> bool {
    append_plain_at(crate::simd::level(), text, out)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn append_plain_at(level: u8, text: &[u8], out: &mut Vec<u8>) -> bool {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if text.len() <= 64 && level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::plain(text, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if text.len() <= 64 && level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::plain(text, out) };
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
    scan_line_at(crate::simd::level(), s)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn scan_line_at(level: u8, s: &[u8]) -> (usize, usize) {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::line(s) };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::line(s) };
    }
    let end = crate::find_byte(b'\n', s).unwrap_or(s.len());
    (end, crate::find_byte(b':', s.get(..end).unwrap_or(s)).unwrap_or(end))
}

/// Where the LFs and the colons are in the first 64 bytes of `s`, as bit
/// masks (bit 0 is the first byte).
#[inline]
pub fn lf_and_colon_masks(s: &[u8]) -> (u64, u64) {
    lf_and_colon_masks_at(crate::simd::level(), s)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn lf_and_colon_masks_at(level: u8, s: &[u8]) -> (u64, u64) {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::lf_colon(s) };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::lf_colon(s) };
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
    printable_str_at(crate::simd::level(), s)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn printable_str_at(level: u8, s: &[u8]) -> Option<&str> {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`), and
        // `printable` has just shown every byte to be ASCII.
        return unsafe { if avx512::printable(s) { Some(core::str::from_utf8_unchecked(s)) } else { None } };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`), and
        // `printable` has just shown every byte to be ASCII.
        return unsafe { if avx2::printable(s) { Some(core::str::from_utf8_unchecked(s)) } else { None } };
    }
    let ok = s.iter().fold(true, |ok, &c| ok & (c.wrapping_sub(0x20) < 0x5f));
    if ok { core::str::from_utf8(s).ok() } else { None }
}

/// Index of the first LF followed by `--`: where a MIME delimiter line
/// may start.
#[inline]
pub fn find_lf_dashes(s: &[u8]) -> Option<usize> {
    find_lf_dashes_at(crate::simd::level(), s)
}

#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn find_lf_dashes_at(level: u8, s: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", mailo_avx512))]
    if level >= crate::simd::AVX512 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx512::lf_dashes(s) };
    }
    #[cfg(target_arch = "x86_64")]
    if level >= crate::simd::AVX2 {
        // SAFETY: the CPU has the features (checked by `level`).
        return unsafe { avx2::lf_dashes(s) };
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

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::{Classes, Vec};
    use core::arch::x86_64::*;

    /// Shuffle controls that move the last `m` bytes of a vector to its
    /// front and clear the rest: the 16 bytes from offset `16 - m`.
    static SLIDE: [u8; 32] = {
        let mut t = [0x80u8; 32];
        let mut i = 0;
        while i < 16 {
            // In range by the loop bound; checked at compile time.
            #[allow(clippy::indexing_slicing)]
            {
                t[i] = i as u8;
            }
            i += 1;
        }
        t
    };

    /// The last `m` bytes of `s`, then zeros. `None` unless `m <= 16` and
    /// `s` has at least 16 bytes.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn tail(s: &[u8], m: usize) -> Option<__m128i> {
        let last = s.last_chunk::<16>()?;
        let slide = SLIDE.get(16usize.checked_sub(m)?..)?.first_chunk::<16>()?;
        // SAFETY: both arrays are 16 bytes.
        Some(unsafe { _mm_shuffle_epi8(_mm_loadu_si128(last.as_ptr().cast()), _mm_loadu_si128(slide.as_ptr().cast())) })
    }

    /// Fewer than 16 bytes, then zeros, put together from overlapping
    /// words so there is no byte loop.
    #[inline(always)]
    fn short(s: &[u8]) -> (u64, u64) {
        let n = s.len();
        if let (Some(a), Some(b)) = (s.first_chunk::<8>(), s.last_chunk::<8>()) {
            let hi = u64::from_le_bytes(*b).checked_shr((16 - n as u32) * 8).unwrap_or(0);
            return (u64::from_le_bytes(*a), hi);
        }
        if let (Some(a), Some(b)) = (s.first_chunk::<4>(), s.last_chunk::<4>()) {
            let (a, b) = (u64::from(u32::from_le_bytes(*a)), u64::from(u32::from_le_bytes(*b)));
            return (a | b << ((n as u32 - 4) * 8), 0);
        }
        (s.iter().rev().fold(0, |w, &c| w << 8 | u64::from(c)), 0)
    }

    /// Up to 64 bytes of `s`, zeros after its end. The second vector is
    /// `None` if the first 32 bytes hold everything.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load(s: &[u8]) -> (__m256i, Option<__m256i>) {
        // SAFETY: each load is from an array of the vector's size.
        unsafe {
            let zero = _mm_setzero_si128();
            if let Some(a) = s.first_chunk::<32>() {
                let a = _mm256_loadu_si256(a.as_ptr().cast());
                if s.len() == 32 {
                    return (a, None);
                }
                let b = if let Some(b) = s.get(32..64).and_then(|b| b.first_chunk::<32>()) {
                    _mm256_loadu_si256(b.as_ptr().cast())
                } else if let Some(b) = s.get(32..48).and_then(|b| b.first_chunk::<16>()) {
                    let lo = _mm_loadu_si128(b.as_ptr().cast());
                    _mm256_set_m128i(tail(s, s.len() - 48).unwrap_or(zero), lo)
                } else {
                    _mm256_set_m128i(zero, tail(s, s.len() - 32).unwrap_or(zero))
                };
                return (a, Some(b));
            }
            let v = if let Some(a) = s.first_chunk::<16>() {
                let lo = _mm_loadu_si128(a.as_ptr().cast());
                _mm256_set_m128i(tail(s, s.len() - 16).unwrap_or(zero), lo)
            } else {
                let (lo, hi) = short(s);
                _mm256_set_m128i(zero, _mm_set_epi64x(hi as i64, lo as i64))
            };
            (v, None)
        }
    }

    /// One bit per byte of a comparison result.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn bits(v: __m256i) -> u64 {
        u64::from(unsafe { _mm256_movemask_epi8(v) } as u32)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn eq(v: __m256i, c: u8) -> u64 {
        unsafe { bits(_mm256_cmpeq_epi8(v, _mm256_set1_epi8(c as i8))) }
    }

    /// Bytes in `lo..=0x7e`. `lo` is above 0, so as signed numbers the
    /// bytes from 0x80 on fall below it.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn printable_from(v: __m256i, lo: i8) -> u64 {
        unsafe {
            let low = _mm256_cmpgt_epi8(v, _mm256_set1_epi8(lo - 1));
            bits(_mm256_and_si256(low, _mm256_cmpgt_epi8(_mm256_set1_epi8(0x7f), v)))
        }
    }

    /// The low `n` bits set; `n` is at most 64.
    #[inline(always)]
    fn low(n: usize) -> u64 {
        u64::MAX.checked_shr(64 - n as u32).unwrap_or(0)
    }

    /// For a class of ASCII bytes: entry `l` has bit `h` set if the byte
    /// with high nibble `h` and low nibble `l` is in it.
    // Built at compile time: an out-of-range index fails the build.
    #[allow(clippy::indexing_slicing)]
    const fn nibbles(class: u8) -> [u8; 16] {
        let mut t = [0u8; 16];
        let mut c = 0;
        while c < 128 {
            if super::CLASS[c] & class != 0 {
                t[c & 15] |= 1 << (c >> 4);
            }
            c += 1;
        }
        t
    }
    static ATEXT_ROWS: [u8; 16] = nibbles(super::ATEXT);
    static LABEL_ROWS: [u8; 16] = nibbles(super::LABEL);
    /// `1 << h` for the high nibbles of ASCII, 0 for the others.
    static HIGH: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0];

    // No closures around intrinsics below: before Rust 1.86 a closure does
    // not inherit `target_feature`, and every intrinsic in it becomes a call.

    /// A table repeated in both halves of a vector.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn table(t: &[u8; 16]) -> __m256i {
        // SAFETY: the load is from a 16-byte array.
        unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(t.as_ptr().cast())) }
    }

    /// The bytes of a class, from their low nibbles and high-nibble bits.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn members(rows: &[u8; 16], lo: __m256i, hi: __m256i) -> u64 {
        unsafe {
            let hit = _mm256_and_si256(_mm256_shuffle_epi8(table(rows), lo), hi);
            !bits(_mm256_cmpeq_epi8(hit, _mm256_setzero_si256())) & 0xffff_ffff
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn classify32(v: __m256i) -> Classes {
        unsafe {
            let nib = _mm256_set1_epi8(15);
            let lo = _mm256_and_si256(v, nib);
            // 0 for bytes from 0x80 on, so they are in no class.
            let hi = _mm256_shuffle_epi8(table(&HIGH), _mm256_and_si256(_mm256_srli_epi16::<4>(v), nib));
            Classes {
                atext: members(&ATEXT_ROWS, lo, hi),
                label: members(&LABEL_ROWS, lo, hi),
                dot: eq(v, b'.'),
                at: eq(v, b'@'),
                open: eq(v, b'<'),
                close: eq(v, b'>'),
                space: eq(v, b' '),
                comma: eq(v, b','),
            }
        }
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn classify(s: &[u8]) -> Classes {
        // SAFETY: the feature is enabled here too.
        unsafe {
            let (a, b) = load(s);
            let mut c = classify32(a);
            if let Some(b) = b {
                let d = classify32(b);
                c.atext |= d.atext << 32;
                c.label |= d.label << 32;
                c.dot |= d.dot << 32;
                c.at |= d.at << 32;
                c.open |= d.open << 32;
                c.close |= d.close << 32;
                c.space |= d.space << 32;
                c.comma |= d.comma << 32;
            }
            c
        }
    }

    /// Whether the loaded text of `len` bytes is all in `lo..=0x7e` with no
    /// `not` in it.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn clean((a, b): (__m256i, Option<__m256i>), len: usize, lo: i8, not: u8) -> bool {
        unsafe {
            let mut ok = printable_from(a, lo) & !eq(a, not);
            if let Some(b) = b {
                ok |= (printable_from(b, lo) & !eq(b, not)) << 32;
            }
            low(len) & !ok == 0
        }
    }

    /// Store what `load` returned: 32 or 64 bytes at `d`.
    ///
    /// # Safety
    /// 64 bytes at `d` must be writable, and the CPU must support AVX2.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn store(d: *mut u8, (a, b): (__m256i, Option<__m256i>)) {
        unsafe {
            _mm256_storeu_si256(d.cast(), a);
            if let Some(b) = b {
                _mm256_storeu_si256(d.add(32).cast(), b);
            }
        }
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn plain(text: &[u8], out: &mut Vec<u8>) -> bool {
        if text.len() > 64 {
            return false;
        }
        // SAFETY: the store fits in the 64 spare bytes reserved, and covers
        // the `text.len()` bytes added.
        unsafe {
            let v = load(text);
            if !clean(v, text.len(), 0x20, b'=') {
                return false;
            }
            out.reserve(64);
            let start = out.len();
            store(out.as_mut_ptr().add(start), v);
            out.set_len(start + text.len());
        }
        true
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn header(name: &[u8], value: &[u8], out: &mut Vec<u8>) -> bool {
        // Every store below starts at most 130 bytes in and is at most 64
        // bytes long.
        const ROOM: usize = 64 + 2 + 64 + 64;
        if name.is_empty() || name.len() > 64 || value.len() > 64 || name.len() + value.len() > 76 {
            return false;
        }
        // SAFETY: the stores fit in the spare room reserved first;
        // `set_len` covers bytes written by them (name, ": ", value, CRLF,
        // back to back).
        unsafe {
            let (n, v) = (load(name), load(value));
            if !clean(n, name.len(), 0x21, b':') || !clean(v, value.len(), 0x20, b'=') {
                return false;
            }
            out.reserve(ROOM);
            let start = out.len();
            let d = out.as_mut_ptr().add(start);
            store(d, n);
            let d = d.add(name.len());
            d.cast::<[u8; 2]>().write_unaligned(*b": ");
            let d = d.add(2);
            store(d, v);
            d.add(value.len()).cast::<[u8; 2]>().write_unaligned(*b"\r\n");
            out.set_len(start + name.len() + value.len() + 4);
        }
        true
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn headers(fields: &[(&str, &str)], out: &mut Vec<u8>) -> usize {
        let mut done = 0;
        for (name, value) in fields {
            // SAFETY: the feature is enabled here too.
            if !unsafe { header(name.as_bytes(), value.as_bytes(), out) } {
                break;
            }
            done += 1;
        }
        done
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn lf_colon(s: &[u8]) -> (u64, u64) {
        // SAFETY: the feature is enabled here too.
        unsafe {
            let (a, b) = load(s);
            let (mut lf, mut colon) = (eq(a, b'\n'), eq(a, b':'));
            if let Some(b) = b {
                lf |= eq(b, b'\n') << 32;
                colon |= eq(b, b':') << 32;
            }
            (lf, colon)
        }
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn line(s: &[u8]) -> (usize, usize) {
        let mut colon = usize::MAX;
        for (i, chunk) in s.chunks(64).enumerate() {
            // SAFETY: the feature is enabled here too.
            let (lf, co) = unsafe { lf_colon(chunk) };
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
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn lf_dashes(s: &[u8]) -> Option<usize> {
        let mut at = 0;
        // 32 candidate positions per turn, plus the two bytes after them.
        while let Some(w) = s.get(at..at + 34) {
            // SAFETY: `w` has 34 bytes: the loads cover 0..32 and 2..34.
            let mut m = unsafe {
                eq(_mm256_loadu_si256(w.as_ptr().cast()), b'\n')
                    & eq(_mm256_loadu_si256(w.as_ptr().add(2).cast()), b'-')
            };
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                if w.get(i + 1) == Some(&b'-') {
                    return Some(at + i);
                }
                m &= m - 1;
            }
            at += 32;
        }
        crate::find(b"\n--", s.get(at..)?).map(|i| at + i)
    }

    /// Whether every byte is in 0x20..=0x7E.
    ///
    /// # Safety
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn printable(s: &[u8]) -> bool {
        for chunk in s.chunks(64) {
            // 0x7f is outside the range anyway, so it excludes nothing more.
            // SAFETY: the feature is enabled here too.
            if !unsafe { clean(load(chunk), chunk.len(), 0x20, 0x7f) } {
                return false;
            }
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
                for level in 0..=crate::simd::level() {
                    assert_eq!(c, classify_at(level, &s), "level {level}");
                }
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
                for level in 0..=crate::simd::level() {
                    assert_eq!(scan_line_at(level, &s), (end, s[..end].iter().position(|&c| c == b':').unwrap_or(end)));
                    let mask = |b: u8| s.iter().take(64).rev().fold(0u64, |m, &c| m << 1 | u64::from(c == b));
                    assert_eq!(lf_and_colon_masks_at(level, &s), (mask(b'\n'), mask(b':')));
                    let text = s.iter().all(|&c| (0x20..0x7f).contains(&c)).then(|| core::str::from_utf8(&s).unwrap());
                    assert_eq!(printable_str_at(level, &s), text);
                    assert_eq!(find_lf_dashes_at(level, &s), s.windows(3).position(|w| w == b"\n--"));
                    let mut out = b"keep".to_vec();
                    let plain = crate::plain_ascii(&s);
                    assert_eq!(append_plain_at(level, &s, &mut out), plain);
                    assert_eq!(out, if plain { [b"keep", &s[..]].concat() } else { b"keep".to_vec() });
                }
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
                    for level in 0..=crate::simd::level() {
                        let mut out = b"keep".to_vec();
                        assert_eq!(append_plain_header_at(level, &name, &value, &mut out), ok, "{name:?} {value:?}");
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
}
