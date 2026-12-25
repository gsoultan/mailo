//! Base64 straight into finished MIME lines: four lines (228 input bytes,
//! 312 output bytes with their CRLFs) per step, written once into the
//! output vector's spare capacity with no zero-fill and no second copy.
//!
//! The AVX-512 step computes whole 64-byte output vectors, line breaks
//! included. For every output vector, tables built at compile time say
//! which source byte feeds each 64-bit lane, how far to shift each
//! character's 6 bits, and which slots are CR or LF instead.
//!
//! # Safety argument
//!
//! The same two rules as `simd.rs`. A step takes `&[u8; 228]` and
//! `&mut [MaybeUninit<u8>; 312]`, so the bounds are part of the types, and
//! each load and store names an offset that stays inside them (asserted at
//! compile time for the table-driven ones). The only addition is `set_len`,
//! called after a step has written all 312 bytes it adds.
#![allow(unsafe_code)]
#![allow(unused_unsafe)]

use alloc::vec::Vec;

/// Input bytes per step: four full lines.
pub(crate) const BLOCK_IN: usize = 4 * super::MIME_LINE_IN;
/// Output bytes per step, CRLFs included.
pub(crate) const BLOCK_OUT: usize = 4 * (super::MIME_LINE + 2);

/// Append as many whole four-line blocks of `src` as the vector unit can
/// encode. Returns the number of input bytes consumed, a multiple of
/// [`BLOCK_IN`]; 0 when there is no vector unit for it.
#[inline]
pub(crate) fn append_blocks(src: &[u8], out: &mut Vec<u8>) -> usize {
    imp::append_blocks(crate::simd::level(), src, out)
}

#[cfg(not(target_arch = "x86_64"))]
mod imp {
    use super::Vec;

    #[inline]
    pub(super) fn append_blocks(_: u8, _: &[u8], _: &mut Vec<u8>) -> usize {
        0
    }
}

#[cfg(target_arch = "x86_64")]
mod imp {
    use super::{BLOCK_IN, BLOCK_OUT, Vec};
    use crate::simd::AVX2;
    #[cfg(mailo_avx512)]
    use crate::simd::AVX512;
    use core::mem::MaybeUninit;

    type In = [u8; BLOCK_IN];
    type Out = [MaybeUninit<u8>; BLOCK_OUT];

    #[inline]
    pub(super) fn append_blocks(level: u8, src: &[u8], out: &mut Vec<u8>) -> usize {
        #[cfg(mailo_avx512)]
        if level >= AVX512 {
            // SAFETY: the CPU has AVX-512 F, BW and VBMI (checked by
            // `simd::level`).
            return unsafe { avx512::run(src, out) };
        }
        if level >= AVX2 {
            // SAFETY: the CPU has AVX2 (checked by `simd::level`).
            return unsafe { avx2::run(src, out) };
        }
        0
    }

    /// The driver, inlined into each `#[target_feature]` function.
    macro_rules! run {
        ($src:ident, $out:ident, $step:expr) => {{
            let blocks = $src.len() / BLOCK_IN;
            $out.reserve(blocks * BLOCK_OUT);
            let start = $out.len();
            let mut done = 0usize;
            for (s, d) in $src.chunks_exact(BLOCK_IN).zip($out.spare_capacity_mut().chunks_exact_mut(BLOCK_OUT)) {
                let (Ok(s), Ok(d)) = (<&In>::try_from(s), <&mut Out>::try_from(d)) else { break };
                // SAFETY: the features are enabled on this function.
                unsafe { $step(s, d) };
                done += 1;
            }
            // SAFETY: each step wrote all `BLOCK_OUT` bytes of its chunk,
            // and the chunks are consecutive from the old length, inside
            // the spare capacity.
            unsafe { $out.set_len(start + done * BLOCK_OUT) };
            done * BLOCK_IN
        }};
    }

    #[cfg(mailo_avx512)]
    // `build.rs` compiles this only where the intrinsics exist.
    #[allow(clippy::incompatible_msrv)]
    mod avx512 {
        use super::super::super::{B64, MIME_LINE};
        use super::{BLOCK_IN, BLOCK_OUT, In, Out, Vec};
        use core::arch::x86_64::*;

        /// Output vectors per block. The last one overlaps the fourth so it
        /// ends exactly at the end of the block.
        const VECS: usize = BLOCK_OUT.div_ceil(64);

        struct Plan {
            /// Where the 64 output bytes go.
            to: usize,
            /// Where the 64 source bytes come from.
            from: usize,
            /// Source byte (relative to `from`) for each byte of the lanes.
            bytes: [u8; 64],
            /// Bit offset in its lane of each character's 6 bits.
            shifts: [u8; 64],
            /// Slots that hold a character; the others are line breaks.
            chars: u64,
            /// CR and LF in their slots.
            breaks: [u8; 64],
        }

        // Evaluated at compile time: an out-of-range index or a failed
        // assertion is a build error, not a run-time panic.
        #[allow(clippy::indexing_slicing)]
        const fn plan(v: usize) -> Plan {
            let to = if (v + 1) * 64 <= BLOCK_OUT { v * 64 } else { BLOCK_OUT - 64 };
            assert!(to <= v * 64 && to + 64 <= BLOCK_OUT);
            let width = MIME_LINE + 2;
            let mut p = Plan { to, from: 0, bytes: [0; 64], shifts: [0; 64], chars: 0, breaks: [0; 64] };
            let first = char_at(to, width);
            let start = first * 6 / 8;
            p.from = if start + 64 <= BLOCK_IN { start } else { BLOCK_IN - 64 };
            let mut lane = 0;
            while lane < 8 {
                // First source byte the lane needs; its bytes go in
                // big-endian, so 6-bit groups are contiguous.
                let base = char_at(to + lane * 8, width) * 6 / 8;
                let mut k = 0;
                while k < 8 {
                    let at = base + k;
                    // Bytes past the block are never selected by a shift
                    // below; point them at a valid one.
                    let at = if at < p.from + 64 { at - p.from } else { 63 };
                    p.bytes[lane * 8 + 7 - k] = at as u8;
                    k += 1;
                }
                let mut j = 0;
                while j < 8 {
                    let slot = lane * 8 + j;
                    let pos = to + slot;
                    let col = pos % width;
                    if col < MIME_LINE {
                        let bit = char_at(pos, width) * 6 - base * 8;
                        assert!(bit + 6 <= 64);
                        assert!(base + (bit + 5) / 8 < p.from + 64);
                        p.shifts[slot] = (64 - 6 - bit) as u8;
                        p.chars |= 1 << slot;
                    } else {
                        p.breaks[slot] = if col == MIME_LINE { b'\r' } else { b'\n' };
                    }
                    j += 1;
                }
                lane += 1;
            }
            p
        }

        /// Index of the first character at or after output position `pos`.
        const fn char_at(pos: usize, width: usize) -> usize {
            let col = pos % width;
            pos / width * MIME_LINE + if col < MIME_LINE { col } else { MIME_LINE }
        }

        static PLANS: [Plan; VECS] = [plan(0), plan(1), plan(2), plan(3), plan(4)];

        /// # Safety
        /// The CPU must support AVX-512 F, BW and VBMI.
        #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
        pub(super) unsafe fn run(src: &[u8], out: &mut Vec<u8>) -> usize {
            // SAFETY: `B64` is 64 bytes.
            let alphabet = unsafe { _mm512_loadu_si512(B64.as_ptr().cast()) };
            run!(src, out, |s: &In, d: &mut Out| {
                for p in &PLANS {
                    // SAFETY: `p.from + 64 <= BLOCK_IN` and
                    // `p.to + 64 <= BLOCK_OUT` by construction in `plan`;
                    // the table loads read 64-byte arrays.
                    unsafe {
                        let v = _mm512_loadu_si512(s.as_ptr().add(p.from).cast());
                        let v = _mm512_permutexvar_epi8(_mm512_loadu_si512(p.bytes.as_ptr().cast()), v);
                        let idx = _mm512_multishift_epi64_epi8(_mm512_loadu_si512(p.shifts.as_ptr().cast()), v);
                        let breaks = _mm512_loadu_si512(p.breaks.as_ptr().cast());
                        let text = _mm512_mask_permutexvar_epi8(breaks, p.chars, idx, alphabet);
                        _mm512_storeu_si512(d.as_mut_ptr().add(p.to).cast(), text);
                    }
                }
            })
        }
    }

    mod avx2 {
        use super::super::super::{MIME_LINE, MIME_LINE_IN};
        use super::{BLOCK_IN, BLOCK_OUT, In, Out, Vec};
        use crate::simd::{SHIFT, avx2_kernel, xmm_kernel};
        use core::arch::x86_64::*;

        /// # Safety
        /// The CPU must support AVX2.
        #[target_feature(enable = "avx2")]
        pub(super) unsafe fn run(src: &[u8], out: &mut Vec<u8>) -> usize {
            // SAFETY: `SHIFT` is 16 bytes.
            let lut128 = unsafe { _mm_loadu_si128(SHIFT.as_ptr().cast()) };
            let lut = unsafe { _mm256_broadcastsi128_si256(lut128) };
            let at0 = unsafe { _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10) };
            let at4 = unsafe { _mm_setr_epi8(5, 4, 6, 5, 8, 7, 9, 8, 11, 10, 12, 11, 14, 13, 15, 14) };
            let both0 = unsafe { _mm256_broadcastsi128_si256(at0) };
            // Low lane's 12 bytes at 4..16, high lane's at 0..12.
            let mid = unsafe { _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(at4), at0) };
            run!(src, out, |s: &In, d: &mut Out| {
                for line in 0..4usize {
                    // SAFETY: `line < 4`, so `s` has 57 bytes from `i` and
                    // `d` 78 from `o`. Loads: 0..16, 12..28, 20..52 and
                    // 41..57. Stores: 0..32, 32..64, 60..76 and 76..78.
                    unsafe {
                        let i = s.as_ptr().add(line * MIME_LINE_IN);
                        let o = d.as_mut_ptr().add(line * (MIME_LINE + 2)).cast::<u8>();
                        let lo = _mm256_castsi128_si256(_mm_loadu_si128(i.cast()));
                        let a = _mm256_inserti128_si256::<1>(lo, _mm_loadu_si128(i.add(12).cast()));
                        let b = _mm256_loadu_si256(i.add(20).cast());
                        let c = _mm_loadu_si128(i.add(41).cast());
                        _mm256_storeu_si256(o.cast(), avx2_kernel(a, both0, lut));
                        _mm256_storeu_si256(o.add(32).cast(), avx2_kernel(b, mid, lut));
                        _mm_storeu_si128(o.add(60).cast(), xmm_kernel(c, at4, lut128));
                        o.add(76).cast::<[u8; 2]>().write_unaligned(*b"\r\n");
                    }
                }
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Every level against a plain, independent encoder.
        #[test]
        fn blocks_match_scalar() {
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            for level in 0..=crate::simd::level() {
                for blocks in 0..6 {
                    for extra in [0, 1, 56, 227] {
                        let src: Vec<u8> = (0..blocks * BLOCK_IN + extra)
                            .map(|_| {
                                x ^= x << 13;
                                x ^= x >> 7;
                                x ^= x << 17;
                                x as u8
                            })
                            .collect();
                        let mut out = b"keep".to_vec();
                        let used = append_blocks(level, &src, &mut out);
                        if used == 0 {
                            assert!(level < AVX2 || blocks == 0);
                            continue;
                        }
                        assert_eq!(used, blocks * BLOCK_IN);
                        let mut want = b"keep".to_vec();
                        for line in src[..used].chunks(57) {
                            for g in line.chunks(3) {
                                let n = u32::from(g[0]) << 16 | u32::from(g[1]) << 8 | u32::from(g[2]);
                                for s in [18, 12, 6, 0] {
                                    want.push(crate::B64[(n >> s & 63) as usize]);
                                }
                            }
                            want.extend_from_slice(b"\r\n");
                        }
                        assert_eq!(out, want, "level {level}, {blocks} blocks");
                    }
                }
            }
        }
    }
}
