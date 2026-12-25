//! Encodings used by email: base64 (RFC 4648, MIME line-wrapped per RFC
//! 2045), quoted-printable (RFC 2045) and hex.
//!
//! Every encoder appends to a caller-owned `Vec<u8>`. Reuse the vector and
//! nothing allocates once it has grown to the largest message.
//!
//! Base64 encoding uses AVX2 or SSSE3 (x86-64, picked at run time with
//! the default `std` feature) or NEON (AArch64). MIME-wrapped output
//! also has an AVX-512 VBMI path on Rust 1.89 and later. That code lives in
//! three audited modules, the only `unsafe` in mailo; everything else forbids it.
#![deny(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

mod mime_lines;
mod scan;
mod simd;

pub use scan::{
    Classes, append_plain, append_plain_header, append_plain_headers, classify, find_lf_dashes, lf_and_colon_masks,
    printable_str, scan_line,
};

use alloc::vec::Vec;

/// The standard base64 alphabet.
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Maximum characters per encoded MIME line (RFC 2045 §6.8).
pub const MIME_LINE: usize = 76;
/// Input bytes that fill one MIME line exactly.
const MIME_LINE_IN: usize = MIME_LINE / 4 * 3;

#[inline(always)]
fn b64(i: u32) -> u8 {
    // `i & 63` is always in range; `get` lets the optimiser drop the check
    // without an indexing panic path.
    match B64.get((i & 63) as usize) {
        Some(c) => *c,
        None => b'=',
    }
}

#[inline(always)]
fn enc3(src: &[u8], dst: &mut [u8]) {
    if let ([a, b, c, ..], [w, x, y, z, ..]) = (src, dst) {
        let n = (u32::from(*a) << 16) | (u32::from(*b) << 8) | u32::from(*c);
        *w = b64(n >> 18);
        *x = b64(n >> 12);
        *y = b64(n >> 6);
        *z = b64(n);
    }
}

/// Two base64 characters for every 12-bit value: low byte first.
/// 8 KiB, so it stays in L1 while encoding.
static PAIRS: [u16; 4096] = pair_table();

// Runs at compile time: an out-of-range index would fail the build, not
// panic at run time.
#[allow(clippy::indexing_slicing)]
const fn pair_table() -> [u16; 4096] {
    let mut t = [0u16; 4096];
    let mut i = 0;
    while i < 4096 {
        t[i] = (B64[i >> 6] as u16) | ((B64[i & 63] as u16) << 8);
        i += 1;
    }
    t
}

#[inline(always)]
fn pair(i: u64) -> u64 {
    // `i & 0xfff` is always in range.
    match PAIRS.get((i & 0xfff) as usize) {
        Some(p) => u64::from(*p),
        None => 0,
    }
}

/// Eight output characters for the low 48 bits of `n`.
#[inline(always)]
fn enc48(n: u64) -> [u8; 8] {
    (pair(n >> 36) | (pair(n >> 24) << 16) | (pair(n >> 12) << 32) | (pair(n) << 48)).to_le_bytes()
}

/// Encode a whole multiple of 3 bytes, 12 at a time where possible.
#[inline(always)]
fn enc_full(src: &[u8], dst: &mut [u8]) {
    let mut s = src.chunks_exact(12);
    let mut d = dst.chunks_exact_mut(16);
    for (si, di) in (&mut s).zip(&mut d) {
        if let (Some(a), Some(b), Some((d0, d1))) = (si.get(..8), si.get(4..12), Some(di.split_at_mut(8))) {
            let mut x = [0u8; 8];
            x.copy_from_slice(a);
            let mut y = [0u8; 8];
            y.copy_from_slice(b);
            // Bytes 0..6 of x and 6..12 of the input (bytes 2..8 of y).
            let n0 = u64::from_be_bytes(x) >> 16;
            let n1 = u64::from_be_bytes(y) & 0xffff_ffff_ffff;
            d0.copy_from_slice(&enc48(n0));
            d1.copy_from_slice(&enc48(n1));
        }
    }
    let rs = s.remainder();
    let rd = d.into_remainder();
    for (si, di) in rs.chunks_exact(3).zip(rd.chunks_exact_mut(4)) {
        enc3(si, di);
    }
}

/// Encode a final group of 1 or 2 bytes with padding.
#[inline(always)]
fn enc_tail(src: &[u8], dst: &mut [u8]) {
    match (src, dst) {
        ([a], [w, x, y, z, ..]) => {
            let n = u32::from(*a) << 16;
            *w = b64(n >> 18);
            *x = b64(n >> 12);
            *y = b'=';
            *z = b'=';
        }
        ([a, b], [w, x, y, z, ..]) => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            *w = b64(n >> 18);
            *x = b64(n >> 12);
            *y = b64(n >> 6);
            *z = b'=';
        }
        _ => {}
    }
}

/// Length of the base64 encoding of `n` bytes, without line breaks.
#[inline]
pub const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// Length of the MIME (76-column, CRLF) base64 encoding of `n` bytes,
/// including a CRLF after the last line.
#[inline]
pub const fn base64_mime_len(n: usize) -> usize {
    let chars = base64_len(n);
    let lines = chars.div_ceil(MIME_LINE);
    chars + lines * 2
}

/// Encode the first `n` bytes of `src` (`n` a multiple of 3, at most
/// `src.len()`) into `dst[..n / 3 * 4]`. Bytes of `src` past `n` may be
/// read by the vector unit but are not encoded.
#[inline(always)]
fn enc_groups(src: &[u8], n: usize, dst: &mut [u8]) {
    let Some(dst) = dst.get_mut(..n / 3 * 4) else { return };
    let k = simd::encode(src, dst);
    if let (Some(s), Some(d)) = (src.get(k..n), dst.get_mut(k / 3 * 4..)) {
        enc_full(s, d);
    }
}

/// Append the unwrapped base64 encoding of `src` to `out`.
pub fn base64_encode(src: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + base64_len(src.len()), 0);
    let Some(dst) = out.get_mut(start..) else { return };
    let full = src.len() / 3 * 3;
    enc_groups(src, full, dst);
    if let (Some(t), Some(d)) = (src.get(full..), dst.get_mut(full / 3 * 4..)) {
        enc_tail(t, d);
    }
}

/// MIME lines encoded per stack block by [`base64_encode_mime`].
const MIME_BLOCK_LINES: usize = 16;

/// Append the MIME base64 encoding of `src` to `out`: lines of at most 76
/// characters, each ended by CRLF (the last one too). Empty input appends
/// nothing.
pub fn base64_encode_mime(src: &[u8], out: &mut Vec<u8>) {
    out.reserve(base64_mime_len(src.len()));
    let used = mime_lines::append_blocks(src, out);
    let src = src.get(used..).unwrap_or(&[]);
    if src.is_empty() || mime_last_block(src, out) {
        return;
    }
    let start = out.len();
    out.resize(start + base64_mime_len(src.len()), 0);
    let Some(mut dst) = out.get_mut(start..) else { return };
    // Encode many lines at once into a stack block (so the vector unit
    // runs long), then lay the block out as lines.
    let mut buf = [0u8; MIME_BLOCK_LINES * MIME_LINE];
    let mut rest = src;
    while !rest.is_empty() {
        let n_in = rest.len().min(MIME_BLOCK_LINES * MIME_LINE_IN);
        let full = n_in / 3 * 3;
        enc_groups(rest, full, &mut buf);
        let mut chars = full / 3 * 4;
        if let (Some(t), Some(d)) = (rest.get(full..n_in), buf.get_mut(chars..)) {
            enc_tail(t, d);
            chars = base64_len(n_in);
        }
        let Some(text) = buf.get(..chars) else { return };
        // Whole lines: fixed sizes, so the copies are inlined.
        let mut lines = text.chunks_exact(MIME_LINE);
        let mut slots = dst.chunks_exact_mut(MIME_LINE + 2);
        for (line, slot) in (&mut lines).zip(&mut slots) {
            if let (Ok(l), Ok::<&mut [u8; MIME_LINE + 2], _>(d)) = (<&[u8; MIME_LINE]>::try_from(line), slot.try_into())
            {
                let (body, crlf) = d.split_at_mut(MIME_LINE);
                body.copy_from_slice(l);
                crlf.copy_from_slice(b"\r\n");
            }
        }
        let used = (text.len() / MIME_LINE) * (MIME_LINE + 2);
        dst = match dst.split_at_mut_checked(used) {
            Some((_, t)) => t,
            None => return,
        };
        // A final short line.
        let line = lines.remainder();
        if !line.is_empty() {
            let Some((d, tail)) = dst.split_at_mut_checked(line.len() + 2) else { return };
            if let Some((body, crlf)) = d.split_last_chunk_mut::<2>() {
                body.copy_from_slice(line);
                *crlf = *b"\r\n";
            }
            dst = tail;
        }
        rest = rest.get(n_in..).unwrap_or(&[]);
    }
}

/// Append the last, partial block: encode it padded with zeros, then cut
/// it to length and put in the padding and the final CRLF. Returns false,
/// with `out` unchanged, if `src` is a block or longer (there is no vector
/// unit), no block encoder is available, or the whole block would not fit:
/// a buffer sized with [`base64_mime_len`] must not grow.
#[inline]
fn mime_last_block(src: &[u8], out: &mut Vec<u8>) -> bool {
    if out.capacity() - out.len() < mime_lines::BLOCK_OUT {
        return false;
    }
    let start = out.len();
    let mut block = [0u8; mime_lines::BLOCK_IN];
    let Some(head) = block.get_mut(..src.len()) else { return false };
    head.copy_from_slice(src);
    if mime_lines::append_blocks(&block, out) == 0 {
        return false;
    }
    out.truncate(start + base64_mime_len(src.len()));
    if let Some([p1, p0, cr, lf]) = out.last_chunk_mut::<4>() {
        match src.len() % 3 {
            1 => (*p1, *p0) = (b'=', b'='),
            2 => *p0 = b'=',
            _ => {}
        }
        (*cr, *lf) = (b'\r', b'\n');
    }
    true
}

const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

/// Whether any byte of `x` is zero (classic SWAR test, exact).
#[inline(always)]
const fn has_zero(x: u64) -> bool {
    (x.wrapping_sub(LO) & !x & HI) != 0
}

/// One bit per byte of `x` that equals `b`, in the low eight bits. Exact,
/// unlike the borrow-based test, which only finds the first match.
#[inline(always)]
const fn byte_mask(x: u64, b: u8) -> u64 {
    let y = x ^ (LO * b as u64);
    // The high bit of each byte of `t` is set unless the byte is zero.
    let t = ((y & !HI) + !HI) | y;
    ((!t & HI) >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56
}

/// Whether some byte of `x` is below `n` (`n` <= 128) or above 0x7f.
#[inline(always)]
const fn has_less_or_high(x: u64, n: u8) -> bool {
    // Bytes with the high bit set are caught by `x & HI`; for the rest the
    // subtraction cannot borrow across bytes, so the test is exact.
    (x & HI) != 0 || (x.wrapping_sub(LO * n as u64) & HI) != 0
}

/// Whether every byte of `b` is printable ASCII (0x20..=0x7E) and none is
/// `=`. Checks eight bytes at a time.
///
/// Such text needs no escaping in a header and holds no control
/// characters, so callers use it as a fast path before exact checks.
#[inline]
pub fn plain_ascii(b: &[u8]) -> bool {
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        let mut w = [0u8; 8];
        w.copy_from_slice(c);
        let x = u64::from_le_bytes(w);
        if has_less_or_high(x, 0x20) || has_zero(x ^ (LO * 0x7f)) || has_zero(x ^ (LO * u64::from(b'='))) {
            return false;
        }
    }
    chunks.remainder().iter().all(|&c| (0x20..0x7f).contains(&c) && c != b'=')
}

/// Whether every byte of `b` is visible ASCII (0x21..=0x7E).
#[inline]
pub fn visible_ascii(b: &[u8]) -> bool {
    b.iter().fold(true, |ok, &c| ok & (c.wrapping_sub(0x21) < 0x5e))
}

/// Errors from the decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// A byte outside the alphabet that is not whitespace.
    InvalidByte(u8),
    /// The input ended inside a group, or padding was misplaced.
    InvalidLength,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecodeError::InvalidByte(b) => write!(f, "invalid byte 0x{b:02x} in encoded data"),
            DecodeError::InvalidLength => f.write_str("truncated or misplaced padding in encoded data"),
        }
    }
}

impl core::error::Error for DecodeError {}

const INV: u8 = 0xff;
const WS: u8 = 0xfe;
const PAD: u8 = 0xfd;

// Evaluated at compile time: an out-of-range index is a build error, not
// a runtime panic.
#[allow(clippy::indexing_slicing)]
const fn b64_decode_table() -> [u8; 256] {
    let mut t = [INV; 256];
    let mut i = 0;
    while i < 64 {
        t[B64[i] as usize] = i as u8;
        i += 1;
    }
    t[b'\r' as usize] = WS;
    t[b'\n' as usize] = WS;
    t[b' ' as usize] = WS;
    t[b'\t' as usize] = WS;
    t[b'=' as usize] = PAD;
    t
}
static B64_DEC: [u8; 256] = b64_decode_table();

#[inline(always)]
fn dec(b: u8) -> u8 {
    match B64_DEC.get(b as usize) {
        Some(v) => *v,
        None => INV,
    }
}

/// Append the decoding of base64 `src` to `out`. Whitespace and line breaks
/// are skipped, as MIME bodies need. Missing final padding is accepted.
pub fn base64_decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
    out.reserve(src.len() / 4 * 3 + 3);
    let mut rest = src;
    let mut acc: u32 = 0;
    let mut n = 0u32;
    let mut pad = 0u32;
    while let Some((&b, tail)) = rest.split_first() {
        // Whole groups of four characters, when at a group boundary.
        if n == 0 && pad == 0 {
            if let Some((quad, after)) = rest.split_first_chunk::<4>() {
                let [a, b, c, d] = quad.map(dec);
                if a | b | c | d < 64 {
                    let v = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
                    out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
                    rest = after;
                    continue;
                }
            }
        }
        rest = tail;
        let v = dec(b);
        if v < 64 {
            if pad > 0 {
                return Err(DecodeError::InvalidLength);
            }
            acc = (acc << 6) | u32::from(v);
            n += 1;
            if n == 4 {
                out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]);
                acc = 0;
                n = 0;
            }
        } else if v == WS {
            continue;
        } else if v == PAD {
            pad += 1;
        } else {
            return Err(DecodeError::InvalidByte(b));
        }
    }
    match n {
        0 => Ok(()),
        2 => {
            out.push((acc >> 4) as u8);
            Ok(())
        }
        3 => {
            out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]);
            Ok(())
        }
        _ => Err(DecodeError::InvalidLength),
    }
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[inline(always)]
fn nib(table: &[u8; 16], v: u8) -> u8 {
    match table.get((v & 15) as usize) {
        Some(c) => *c,
        None => b'0',
    }
}

/// Lowercase hex digit of a value below 16, without a table so loops over
/// it vectorise.
#[inline(always)]
fn hex_digit(v: u8) -> u8 {
    v + b'0' + if v > 9 { b'a' - b'0' - 10 } else { 0 }
}

/// Append lowercase hex of `src` to `out`.
#[inline]
pub fn hex_encode(src: &[u8], out: &mut Vec<u8>) {
    out.reserve(src.len() * 2);
    let mut chunks = src.chunks_exact(8);
    for c in &mut chunks {
        let mut hex = [0u8; 16];
        for (d, &b) in hex.chunks_exact_mut(2).zip(c) {
            if let [hi, lo] = d {
                *hi = hex_digit(b >> 4);
                *lo = hex_digit(b & 15);
            }
        }
        out.extend_from_slice(&hex);
    }
    for &b in chunks.remainder() {
        out.extend_from_slice(&[hex_digit(b >> 4), hex_digit(b & 15)]);
    }
}

#[inline]
fn unhex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Whether `b` can appear literally in a quoted-printable body line.
#[inline]
fn qp_literal(b: u8) -> bool {
    matches!(b, b'!'..=b'<' | b'>'..=b'~' | b' ' | b'\t')
}

/// Append the quoted-printable encoding of `src` to `out` (RFC 2045 §6.7).
/// CRLF and bare LF in the input are written as CRLF line breaks; lines are
/// soft-wrapped at 76 columns; trailing whitespace is encoded.
pub fn qp_encode(src: &[u8], out: &mut Vec<u8>) {
    out.reserve(src.len() + src.len() / 16);
    let mut col = 0usize;
    let mut i = 0usize;
    while let Some(&b) = src.get(i) {
        if b == b'\r' && src.get(i + 1) == Some(&b'\n') {
            out.extend_from_slice(b"\r\n");
            col = 0;
            i += 2;
            continue;
        }
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            col = 0;
            i += 1;
            continue;
        }
        let next = src.get(i + 1).copied();
        let at_eol = matches!(next, None | Some(b'\r') | Some(b'\n'));
        let literal = qp_literal(b) && !((b == b' ' || b == b'\t') && at_eol) && !(col == 0 && b == b'.');
        let width = if literal { 1 } else { 3 };
        if col + width > MIME_LINE - 1 {
            out.extend_from_slice(b"=\r\n");
            col = 0;
        }
        if literal {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'=', nib(HEX_UPPER, b >> 4), nib(HEX_UPPER, b)]);
        }
        col += width;
        i += 1;
    }
}

/// Append the decoding of quoted-printable `src` to `out`. Soft line breaks
/// are removed; a malformed `=` escape is kept literally, as RFC 2045 §6.7
/// recommends.
pub fn qp_decode(src: &[u8], out: &mut Vec<u8>) {
    out.reserve(src.len());
    let mut i = 0usize;
    while let Some(&b) = src.get(i) {
        if b != b'=' {
            out.push(b);
            i += 1;
            continue;
        }
        match (src.get(i + 1), src.get(i + 2)) {
            (Some(b'\r'), Some(b'\n')) => i += 3,
            (Some(b'\n'), _) => i += 2,
            (Some(&h), Some(&l)) => match (unhex(h), unhex(l)) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                }
                _ => {
                    out.push(b'=');
                    i += 1;
                }
            },
            _ => {
                out.push(b'=');
                i += 1;
            }
        }
    }
}

pub mod words;

/// Index of the first `needle` byte in `hay`, eight bytes at a time.
#[inline]
pub fn find_byte(needle: u8, hay: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let pat = LO.wrapping_mul(u64::from(needle));
    let mut chunks = hay.chunks_exact(8);
    let mut base = 0usize;
    for c in &mut chunks {
        let mut w = [0u8; 8];
        w.copy_from_slice(c);
        let x = u64::from_le_bytes(w) ^ pat;
        let found = x.wrapping_sub(LO) & !x & HI;
        if found != 0 {
            return Some(base + (found.trailing_zeros() / 8) as usize);
        }
        base += 8;
    }
    chunks.remainder().iter().position(|&b| b == needle).map(|i| base + i)
}

/// Index of the first occurrence of `needle` in `hay`.
#[inline]
pub fn find(needle: &[u8], hay: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut from = 0usize;
    loop {
        let tail = hay.get(from..)?;
        let i = find_byte(first, tail)?;
        let at = from + i;
        if hay.get(at + 1..at + 1 + rest.len()) == Some(rest) {
            return Some(at);
        }
        from = at + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(s: &[u8]) -> String {
        let mut v = Vec::new();
        base64_encode(s, &mut v);
        String::from_utf8(v).unwrap_or_default()
    }

    #[test]
    fn rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(enc(i.as_bytes()), o);
            let mut d = Vec::new();
            assert_eq!(base64_decode(o.as_bytes(), &mut d), Ok(()));
            assert_eq!(d, i.as_bytes());
        }
    }

    #[test]
    fn mime_wrapping_round_trips() {
        for n in 0..1000usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let mut m = Vec::new();
            base64_encode_mime(&data, &mut m);
            assert_eq!(m.len(), base64_mime_len(n));
            // The same with room to spare, after other text, and without
            // outgrowing an exact buffer.
            let mut roomy = Vec::with_capacity(4096);
            roomy.extend_from_slice(b"head");
            base64_encode_mime(&data, &mut roomy);
            assert_eq!(roomy.strip_prefix(b"head"), Some(&m[..]));
            let mut exact = Vec::with_capacity(base64_mime_len(n));
            let cap = exact.capacity();
            base64_encode_mime(&data, &mut exact);
            assert_eq!((exact.capacity(), &exact), (cap, &m));
            for line in m.split(|&b| b == b'\n') {
                assert!(line.len() <= MIME_LINE + 1);
            }
            let mut d = Vec::new();
            assert_eq!(base64_decode(&m, &mut d), Ok(()));
            assert_eq!(d, data, "n={n}");
            let mut plain = Vec::new();
            base64_encode(&data, &mut plain);
            let stripped: Vec<u8> = m.iter().copied().filter(|b| *b != b'\r' && *b != b'\n').collect();
            assert_eq!(stripped, plain);
        }
    }

    #[test]
    fn decode_rejects_garbage() {
        let mut d = Vec::new();
        assert_eq!(base64_decode(b"Zm9v*", &mut d), Err(DecodeError::InvalidByte(b'*')));
        assert_eq!(base64_decode(b"Z", &mut Vec::new()), Err(DecodeError::InvalidLength));
        assert_eq!(base64_decode(b"Zg==Zg", &mut Vec::new()), Err(DecodeError::InvalidLength));
    }

    #[test]
    fn qp_round_trip() {
        let cases: [&[u8]; 5] = [
            b"plain text",
            "caf\u{e9} = 1 \r\nnext line \t\r\n".as_bytes(),
            &[b'a'; 200],
            b".leading dot\r\n.x",
            &[0u8, 255, 61, 10, 13],
        ];
        for c in cases {
            let mut e = Vec::new();
            qp_encode(c, &mut e);
            for line in e.split(|&b| b == b'\n') {
                assert!(line.len() <= MIME_LINE + 1, "{:?}", String::from_utf8_lossy(line));
            }
            let mut d = Vec::new();
            qp_decode(&e, &mut d);
            let norm: Vec<u8> = {
                let mut v = Vec::new();
                let mut i = 0;
                while i < c.len() {
                    if c[i] == b'\r' && c.get(i + 1) == Some(&b'\n') {
                        v.extend_from_slice(b"\r\n");
                        i += 2;
                    } else if c[i] == b'\n' {
                        v.extend_from_slice(b"\r\n");
                        i += 1;
                    } else {
                        v.push(c[i]);
                        i += 1;
                    }
                }
                v
            };
            assert_eq!(d, norm);
        }
    }

    #[test]
    fn find_bytes() {
        let h = b"abcdefghijklmnopqrstuvwxyz--boundary\n";
        for (i, &c) in h.iter().enumerate() {
            assert_eq!(find_byte(c, h), h.iter().position(|&x| x == c), "{i}");
        }
        assert_eq!(find_byte(b'!', h), None);
        assert_eq!(find(b"--bound", h), Some(26));
        assert_eq!(find(b"zz", h), None);
        assert_eq!(find(b"", h), None);
    }

    #[test]
    fn plain_ascii_matches_bytewise() {
        let slow = |b: &[u8]| b.iter().all(|&c| (0x20..0x7f).contains(&c) && c != b'=');
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for len in 0..40 {
            for _ in 0..2000 {
                let mut v = vec![b'a'; len];
                for c in v.iter_mut() {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    if x % 5 == 0 {
                        *c = (x >> 24) as u8;
                    }
                }
                assert_eq!(plain_ascii(&v), slow(&v), "{v:?}");
            }
        }
    }

    #[test]
    fn hex() {
        let mut v = Vec::new();
        hex_encode(&[0, 0xab, 0xff], &mut v);
        assert_eq!(v, b"00abff");
        let all: Vec<u8> = (0..=255).collect();
        v.clear();
        hex_encode(&all, &mut v);
        let want: String = all.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(v, want.as_bytes());
    }
}
