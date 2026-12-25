//! Vector base64 encoding: AVX2 and SSSE3 on x86-64, NEON on AArch64.
//!
//! This module and `mime_lines` are the only ones in mailo with `unsafe`
//! code. They are kept small so they can be audited, and every path is checked against the scalar
//! encoder in the tests below (all lengths, all byte values, random data).
//!
//! # Safety argument
//!
//! Every block of `unsafe` does one of two things:
//!
//! 1. Calls a function compiled with `#[target_feature]`. The caller has
//!    checked at run time (x86-64) that the CPU has the feature, or the
//!    feature is part of the target's baseline (NEON on AArch64).
//! 2. Loads or stores a vector through a pointer taken from a slice whose
//!    length was checked just before, with `get`/`get_mut`, to cover every
//!    byte the vector touches. The loads and stores are the unaligned
//!    forms (`loadu`/`storeu`/`vld`/`vst`), which have no alignment
//!    requirement.
//!
//! No pointer arithmetic happens outside those checked slices, and nothing
//! is ever read past the end of `src` or written past the end of `dst`.
#![allow(unsafe_code)]
// Newer compilers make many intrinsics safe inside `#[target_feature]`
// functions; the `unsafe` blocks are still needed on the MSRV.
#![allow(unused_unsafe)]

/// Encode as many whole input groups of `src` as the vector unit handles
/// and as fit in `dst`, writing 4 characters per 3 bytes from the start of
/// `dst`. Returns the number of input bytes consumed: a multiple of 3, at
/// most `dst.len() / 4 * 3`. The caller encodes the rest with the scalar
/// code. Returns 0 when no vector unit is available.
#[inline]
pub(crate) fn encode(src: &[u8], dst: &mut [u8]) -> usize {
    imp::encode(src, dst)
}

#[cfg(all(target_arch = "x86_64", mailo_avx512))]
pub(crate) use imp::AVX512;
#[cfg(target_arch = "x86_64")]
pub(crate) use imp::{AVX2, SHIFT, avx2_kernel, level, xmm_kernel};

/// No run-time choice to make off x86-64.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub(crate) fn level() -> u8 {
    0
}

#[cfg(target_arch = "x86_64")]
mod imp {
    use core::arch::x86_64::*;
    use core::sync::atomic::{AtomicU8, Ordering};

    const UNKNOWN: u8 = 0;
    const NONE: u8 = 1;
    const SSSE3: u8 = 2;
    pub(crate) const AVX2: u8 = 3;
    /// AVX-512 F, BW and VBMI, with BMI1, BMI2 and LZCNT. Used by
    /// `mime_lines` and `scan`; in this module it means AVX2.
    #[cfg(mailo_avx512)]
    pub(crate) const AVX512: u8 = 4;

    static LEVEL: AtomicU8 = AtomicU8::new(UNKNOWN);

    #[cfg(feature = "std")]
    fn detect() -> u8 {
        #[cfg(mailo_avx512)]
        if std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512bw")
            && std::is_x86_feature_detected!("avx512vbmi")
            && std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi1")
            && std::is_x86_feature_detected!("bmi2")
            && std::is_x86_feature_detected!("lzcnt")
        {
            return AVX512;
        }
        if std::is_x86_feature_detected!("avx2") {
            AVX2
        } else if std::is_x86_feature_detected!("ssse3") {
            SSSE3
        } else {
            NONE
        }
    }

    #[cfg(not(feature = "std"))]
    fn detect() -> u8 {
        #[cfg(mailo_avx512)]
        if cfg!(all(
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx512vbmi",
            target_feature = "bmi1",
            target_feature = "bmi2",
            target_feature = "lzcnt"
        )) {
            return AVX512;
        }
        if cfg!(target_feature = "avx2") {
            AVX2
        } else if cfg!(target_feature = "ssse3") {
            SSSE3
        } else {
            NONE
        }
    }

    #[inline]
    pub(crate) fn level() -> u8 {
        match LEVEL.load(Ordering::Relaxed) {
            UNKNOWN => {
                let l = detect();
                LEVEL.store(l, Ordering::Relaxed);
                l
            }
            l => l,
        }
    }

    #[inline]
    pub(super) fn encode(src: &[u8], dst: &mut [u8]) -> usize {
        encode_at(level(), src, dst)
    }

    /// `encode` with the level chosen by the caller (tests force each one).
    pub(super) fn encode_at(level: u8, src: &[u8], dst: &mut [u8]) -> usize {
        let mut done = 0;
        if level >= AVX2 {
            // SAFETY: the CPU has AVX2 (checked by `detect`, or the target
            // guarantees it); `avx2` checks every slice bound itself.
            done = unsafe { avx2(src, dst) };
        }
        if level >= SSSE3 {
            let (s, d) = (src.get(done..).unwrap_or(&[]), dst.get_mut(done / 3 * 4..).unwrap_or(&mut []));
            // SAFETY: as above, for SSSE3.
            done += unsafe { ssse3(s, d) };
        }
        done
    }

    /// The 6-bit indices for 12 input bytes placed in bytes 0..12 of a
    /// 128-bit lane: Muła's multiply-shift method.
    macro_rules! indices {
        ($in:expr, $shuffle:ident, $and:ident, $mulhi:ident, $mullo:ident, $or:ident, $set1_32:ident, $setr8:ident) => {{
            let v = $shuffle($in, $setr8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10));
            let t0 = $and(v, $set1_32(0x0fc0_fc00));
            let t1 = $mulhi(t0, $set1_32(0x0400_0040));
            let t2 = $and(v, $set1_32(0x003f_03f0));
            let t3 = $mullo(t2, $set1_32(0x0100_0010));
            $or(t1, t3)
        }};
    }

    /// 6-bit indices to ASCII.
    macro_rules! ascii {
        ($idx:expr, $subs:ident, $cmpgt:ident, $and:ident, $or:ident, $shuffle:ident, $add:ident, $set1_8:ident, $lut:expr) => {{
            let idx = $idx;
            let mut r = $subs(idx, $set1_8(51));
            let less = $cmpgt($set1_8(26), idx);
            r = $or(r, $and(less, $set1_8(13)));
            $add($shuffle($lut, r), idx)
        }};
    }

    /// Offsets added to an index, by range: 0 for 'a'.., 1..=10 for '0'..,
    /// 11 for '+', 12 for '/', 13 for 'A'...
    pub(crate) const SHIFT: [i8; 16] = [71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0];

    /// The AVX2 kernel: 6-bit indices of `v` to ASCII, where `v` holds each
    /// lane's 12 input bytes at the positions `shuf` names.
    #[inline(always)]
    pub(crate) unsafe fn avx2_kernel(v: __m256i, shuf: __m256i, lut: __m256i) -> __m256i {
        unsafe {
            let v = _mm256_shuffle_epi8(v, shuf);
            let t1 =
                _mm256_mulhi_epu16(_mm256_and_si256(v, _mm256_set1_epi32(0x0fc0_fc00)), _mm256_set1_epi32(0x0400_0040));
            let t3 =
                _mm256_mullo_epi16(_mm256_and_si256(v, _mm256_set1_epi32(0x003f_03f0)), _mm256_set1_epi32(0x0100_0010));
            let idx = _mm256_or_si256(t1, t3);
            ascii!(
                idx,
                _mm256_subs_epu8,
                _mm256_cmpgt_epi8,
                _mm256_and_si256,
                _mm256_or_si256,
                _mm256_shuffle_epi8,
                _mm256_add_epi8,
                _mm256_set1_epi8,
                lut
            )
        }
    }

    /// [`avx2_kernel`] for one lane. Needs SSSE3.
    #[inline(always)]
    pub(crate) unsafe fn xmm_kernel(v: __m128i, shuf: __m128i, lut: __m128i) -> __m128i {
        unsafe {
            let v = _mm_shuffle_epi8(v, shuf);
            let t1 = _mm_mulhi_epu16(_mm_and_si128(v, _mm_set1_epi32(0x0fc0_fc00)), _mm_set1_epi32(0x0400_0040));
            let t3 = _mm_mullo_epi16(_mm_and_si128(v, _mm_set1_epi32(0x003f_03f0)), _mm_set1_epi32(0x0100_0010));
            ascii!(
                _mm_or_si128(t1, t3),
                _mm_subs_epu8,
                _mm_cmpgt_epi8,
                _mm_and_si128,
                _mm_or_si128,
                _mm_shuffle_epi8,
                _mm_add_epi8,
                _mm_set1_epi8,
                lut
            )
        }
    }

    /// # Safety
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    unsafe fn avx2(src: &[u8], dst: &mut [u8]) -> usize {
        let lut128 = unsafe {
            _mm_setr_epi8(
                SHIFT[0], SHIFT[1], SHIFT[2], SHIFT[3], SHIFT[4], SHIFT[5], SHIFT[6], SHIFT[7], SHIFT[8], SHIFT[9],
                SHIFT[10], SHIFT[11], SHIFT[12], SHIFT[13], SHIFT[14], SHIFT[15],
            )
        };
        let lut = unsafe { _mm256_broadcastsi128_si256(lut128) };
        // Both lanes' 12 bytes at 0..12.
        let shuf0 = unsafe { setr8x2(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10) };
        // Lane 0's at 4..16 (loaded from 4 bytes before), lane 1's at 0..12.
        let shuf4 = unsafe {
            _mm256_setr_epi8(
                5, 4, 6, 5, 8, 7, 9, 8, 11, 10, 12, 11, 14, 13, 15, 14, 1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11,
                10,
            )
        };
        // First block: no byte before `src[0]`, so two 16-byte loads.
        let (Some(s), Some(d)) = (src.get(..28), dst.get_mut(..32)) else { return 0 };
        // SAFETY: `s` has 28 bytes: the loads cover s[0..16] and s[12..28].
        // `d` has 32 bytes: the store covers d[0..32].
        unsafe {
            let lo = _mm_loadu_si128(s.as_ptr().cast());
            let hi = _mm_loadu_si128(s.as_ptr().add(12).cast());
            let v = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi);
            _mm256_storeu_si256(d.as_mut_ptr().cast(), avx2_kernel(v, shuf0, lut));
        }
        let mut i = 24;
        let mut o = 32;
        // Then one 32-byte load per block, from 4 bytes before it; two
        // blocks per turn.
        while let (Some(s), Some(d)) = (src.get(i - 4..i + 52), dst.get_mut(o..o + 64)) {
            // SAFETY: `s` has 56 bytes: the loads cover s[0..32] and
            // s[24..56]. `d` has 64: the stores cover d[0..32] and d[32..64].
            unsafe {
                let a = _mm256_loadu_si256(s.as_ptr().cast());
                let b = _mm256_loadu_si256(s.as_ptr().add(24).cast());
                _mm256_storeu_si256(d.as_mut_ptr().cast(), avx2_kernel(a, shuf4, lut));
                _mm256_storeu_si256(d.as_mut_ptr().add(32).cast(), avx2_kernel(b, shuf4, lut));
            }
            i += 48;
            o += 64;
        }
        if let (Some(s), Some(d)) = (src.get(i - 4..i + 28), dst.get_mut(o..o + 32)) {
            // SAFETY: `s` has 32 bytes and `d` 32, which the load and the
            // store cover exactly.
            unsafe {
                let a = _mm256_loadu_si256(s.as_ptr().cast());
                _mm256_storeu_si256(d.as_mut_ptr().cast(), avx2_kernel(a, shuf4, lut));
            }
            i += 24;
        }
        i
    }

    /// The same 16-byte pattern in both 128-bit lanes.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn setr8x2(
        a: i8,
        b: i8,
        c: i8,
        d: i8,
        e: i8,
        f: i8,
        g: i8,
        h: i8,
        i: i8,
        j: i8,
        k: i8,
        l: i8,
        m: i8,
        n: i8,
        o: i8,
        p: i8,
    ) -> __m256i {
        unsafe {
            _mm256_setr_epi8(
                a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p,
            )
        }
    }

    /// # Safety
    /// The CPU must support SSSE3.
    #[target_feature(enable = "ssse3")]
    unsafe fn ssse3(src: &[u8], dst: &mut [u8]) -> usize {
        let lut = unsafe {
            _mm_setr_epi8(
                SHIFT[0], SHIFT[1], SHIFT[2], SHIFT[3], SHIFT[4], SHIFT[5], SHIFT[6], SHIFT[7], SHIFT[8], SHIFT[9],
                SHIFT[10], SHIFT[11], SHIFT[12], SHIFT[13], SHIFT[14], SHIFT[15],
            )
        };
        let mut i = 0;
        let mut o = 0;
        // 12 bytes in, 16 out; the load reads 4 bytes ahead.
        while let (Some(s), Some(d)) = (src.get(i..i + 16), dst.get_mut(o..o + 16)) {
            // SAFETY: `s` and `d` have 16 bytes each, which the load and
            // the store cover exactly.
            unsafe {
                let v = _mm_loadu_si128(s.as_ptr().cast());
                let idx = indices!(
                    v,
                    _mm_shuffle_epi8,
                    _mm_and_si128,
                    _mm_mulhi_epu16,
                    _mm_mullo_epi16,
                    _mm_or_si128,
                    _mm_set1_epi32,
                    _mm_setr_epi8
                );
                let out = ascii!(
                    idx,
                    _mm_subs_epu8,
                    _mm_cmpgt_epi8,
                    _mm_and_si128,
                    _mm_or_si128,
                    _mm_shuffle_epi8,
                    _mm_add_epi8,
                    _mm_set1_epi8,
                    lut
                );
                _mm_storeu_si128(d.as_mut_ptr().cast(), out);
            }
            i += 12;
            o += 16;
        }
        i
    }

    #[cfg(test)]
    pub(super) const LEVELS: &[u8] = &[NONE, SSSE3, AVX2];

    #[cfg(test)]
    pub(super) fn supported(l: u8) -> bool {
        l <= detect()
    }
}

#[cfg(target_arch = "aarch64")]
mod imp {
    use core::arch::aarch64::*;

    #[inline]
    pub(super) fn encode(src: &[u8], dst: &mut [u8]) -> usize {
        // SAFETY: NEON is part of the AArch64 baseline; `neon` checks
        // every slice bound itself.
        unsafe { neon(src, dst) }
    }

    #[cfg(test)]
    pub(super) fn encode_at(level: u8, src: &[u8], dst: &mut [u8]) -> usize {
        if level == 0 { 0 } else { encode(src, dst) }
    }

    #[cfg(test)]
    pub(super) const LEVELS: &[u8] = &[0, 1];

    #[cfg(test)]
    pub(super) fn supported(_: u8) -> bool {
        true
    }

    /// # Safety
    /// The CPU must support NEON.
    #[target_feature(enable = "neon")]
    unsafe fn neon(src: &[u8], dst: &mut [u8]) -> usize {
        // SAFETY: `B64` is 64 bytes, which the four 16-byte loads cover.
        let table = unsafe { vld1q_u8_x4(super::super::B64.as_ptr()) };
        let mask = unsafe { vdupq_n_u8(0x3f) };
        let mut i = 0;
        let mut o = 0;
        // 48 bytes in, 64 out.
        while let (Some(s), Some(d)) = (src.get(i..i + 48), dst.get_mut(o..o + 64)) {
            // SAFETY: `s` has 48 bytes, which `vld3q_u8` reads; `d` has 64,
            // which `vst4q_u8` writes.
            unsafe {
                let v = vld3q_u8(s.as_ptr());
                let i0 = vshrq_n_u8::<2>(v.0);
                let i1 = vandq_u8(vorrq_u8(vshlq_n_u8::<4>(v.0), vshrq_n_u8::<4>(v.1)), mask);
                let i2 = vandq_u8(vorrq_u8(vshlq_n_u8::<2>(v.1), vshrq_n_u8::<6>(v.2)), mask);
                let i3 = vandq_u8(v.2, mask);
                let out = uint8x16x4_t(
                    vqtbl4q_u8(table, i0),
                    vqtbl4q_u8(table, i1),
                    vqtbl4q_u8(table, i2),
                    vqtbl4q_u8(table, i3),
                );
                vst4q_u8(d.as_mut_ptr(), out);
            }
            i += 48;
            o += 64;
        }
        i
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
mod imp {
    #[inline]
    pub(super) fn encode(_: &[u8], _: &mut [u8]) -> usize {
        0
    }

    #[cfg(test)]
    pub(super) fn encode_at(_: u8, _: &[u8], _: &mut [u8]) -> usize {
        0
    }

    #[cfg(test)]
    pub(super) const LEVELS: &[u8] = &[0];

    #[cfg(test)]
    pub(super) fn supported(_: u8) -> bool {
        true
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::imp;

    /// Scalar reference, written independently of the main encoder.
    fn reference(src: &[u8]) -> Vec<u8> {
        let t = super::super::B64;
        let mut out = Vec::new();
        for c in src.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for k in 0..4 {
                if k <= c.len() {
                    out.push(t[(n >> (18 - 6 * k) & 63) as usize]);
                } else {
                    out.push(b'=');
                }
            }
        }
        out
    }

    fn check(level: u8, src: &[u8]) {
        let want = reference(src);
        // Every destination size, so the read-ahead and write bounds are
        // exercised at every edge.
        for cap in [0, 1, 15, 16, 31, 32, 33, 63, 64, 65, want.len(), want.len() + 7] {
            let mut dst = vec![0xAAu8; cap];
            let n = imp::encode_at(level, src, &mut dst);
            assert_eq!(n % 3, 0);
            assert!(n <= src.len() && n / 3 * 4 <= cap, "level {level} len {} cap {cap}: consumed {n}", src.len());
            assert_eq!(&dst[..n / 3 * 4], &want[..n / 3 * 4], "level {level} len {} cap {cap}", src.len());
            assert!(dst[n / 3 * 4..].iter().all(|&b| b == 0xAA), "wrote past what it reported");
        }
    }

    #[test]
    fn matches_scalar_at_every_level_and_length() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut data = Vec::new();
        for _ in 0..1024 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            data.push(seed as u8);
        }
        for &level in imp::LEVELS {
            if !imp::supported(level) {
                continue;
            }
            for len in 0..300 {
                check(level, &data[..len]);
            }
            check(level, &data);
            // Every 6-bit index in every position.
            let all: Vec<u8> = (0..=255u8).cycle().take(768).collect();
            check(level, &all);
            check(level, &[0xff; 200]);
            check(level, &[0; 200]);
        }
    }

    #[test]
    fn public_encoder_matches_reference() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for len in (0..600).chain([4999, 5000]) {
            let mut out = Vec::new();
            crate::base64_encode(&data[..len], &mut out);
            assert_eq!(out, reference(&data[..len]), "len {len}");
            let mut mime = Vec::new();
            crate::base64_encode_mime(&data[..len], &mut mime);
            let joined: Vec<u8> =
                mime.split(|&b| b == b'\n').flat_map(|l| l.strip_suffix(b"\r").unwrap_or(l)).copied().collect();
            assert_eq!(joined, reference(&data[..len]), "mime len {len}");
            assert!(mime.split(|&b| b == b'\n').all(|l| l.len() <= 78));
        }
    }
}
