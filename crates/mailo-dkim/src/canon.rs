//! Canonicalization (RFC 6376 §3.4).

/// A canonicalization algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Canon {
    /// Byte-exact (except trailing empty lines of the body).
    Simple,
    /// Whitespace-insensitive; survives most re-wrapping in transit.
    #[default]
    Relaxed,
}

impl Canon {
    pub(crate) fn name(self) -> &'static [u8] {
        match self {
            Canon::Simple => b"simple",
            Canon::Relaxed => b"relaxed",
        }
    }

    pub(crate) fn parse(s: &[u8]) -> Option<Canon> {
        if s.eq_ignore_ascii_case(b"simple") {
            Some(Canon::Simple)
        } else if s.eq_ignore_ascii_case(b"relaxed") {
            Some(Canon::Relaxed)
        } else {
            None
        }
    }
}

/// Receives canonical bytes.
pub(crate) trait Sink {
    fn put(&mut self, b: &[u8]);
}

impl Sink for aws_lc_rs::digest::Context {
    #[inline]
    fn put(&mut self, b: &[u8]) {
        self.update(b);
    }
}

/// A sink that passes on at most `left` bytes (the `l=` tag).
pub(crate) struct Limit<'a, S: Sink> {
    pub(crate) inner: &'a mut S,
    pub(crate) left: u64,
}

impl<S: Sink> Sink for Limit<'_, S> {
    fn put(&mut self, b: &[u8]) {
        let n = usize::try_from(self.left).unwrap_or(usize::MAX).min(b.len());
        if n > 0 {
            self.inner.put(b.get(..n).unwrap_or_default());
            self.left -= n as u64;
        }
    }
}

const CRLFS: &[u8; 64] = b"\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n";

fn put_crlfs<S: Sink>(sink: &mut S, mut n: usize) {
    while n > 0 {
        let k = n.min(32);
        sink.put(CRLFS.get(..k * 2).unwrap_or_default());
        n -= k;
    }
}

#[inline]
fn is_wsp(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// Whether every line of `body` is already canonical: CRLF line ends
/// throughout, and for relaxed no tab, no run of spaces and no space at a
/// line end. Looks at pairs of neighbouring bytes with no branches, a block
/// at a time, so the compiler vectorises it.
fn is_canonical(canon: Canon, body: &[u8]) -> bool {
    const BLOCK: usize = 1024;
    let relaxed = u8::from(canon == Canon::Relaxed);
    // The first byte has no left neighbour; the last two must be CRLF.
    if !body.ends_with(b"\r\n") || body.starts_with(b"\n") || (relaxed == 1 && body.starts_with(b"\t")) {
        return false;
    }
    let mut at = 0;
    while let Some(rest) = body.get(at..).filter(|r| r.len() > 1) {
        let block = rest.get(..=BLOCK).unwrap_or(rest);
        let right = block.get(1..).unwrap_or_default();
        let mut bad = 0u8;
        for (&a, &b) in block.iter().zip(right) {
            let space = u8::from(a == b' ') & (u8::from(b == b' ') | u8::from(b == b'\r'));
            bad |= (u8::from(b == b'\n') & u8::from(a != b'\r')) | (relaxed & (space | u8::from(b == b'\t')));
        }
        if bad != 0 {
            return false;
        }
        at += BLOCK;
    }
    true
}

/// Canonicalize a body into `sink`. Runs of lines that are already
/// canonical are passed straight from `body`, so a typical (base64) body is
/// hashed with no copying.
pub(crate) fn body<S: Sink>(canon: Canon, body: &[u8], sink: &mut S) {
    // The usual case: only trailing empty lines to drop, then one hash
    // update over the message itself.
    if is_canonical(canon, body) {
        let mut text = body;
        while let Some(t) = text.strip_suffix(b"\r\n").filter(|t| t.ends_with(b"\r\n")) {
            text = t;
        }
        if text != b"\r\n" || canon == Canon::Simple {
            sink.put(text);
        }
        return;
    }
    by_line(canon, body, sink);
}

/// [`body`] one line at a time, for any input.
fn by_line<S: Sink>(canon: Canon, body: &[u8], sink: &mut S) {
    let mut pos = 0usize;
    let mut run_start = 0usize;
    let mut run_end = 0usize;
    let mut empties = 0usize;
    let mut any = false;
    let mut tmp = [0u8; 1024];
    while pos < body.len() {
        let rest = body.get(pos..).unwrap_or_default();
        let (line, next, crlf) = match mailo_codec::find_byte(b'\n', rest) {
            Some(i) => {
                let has_cr = i > 0 && rest.get(i - 1) == Some(&b'\r');
                (rest.get(..if has_cr { i - 1 } else { i }).unwrap_or_default(), pos + i + 1, has_cr)
            }
            None => (rest, body.len(), false),
        };
        let content = match canon {
            Canon::Simple => line,
            Canon::Relaxed => {
                let end = line.iter().rposition(|&c| !is_wsp(c)).map_or(0, |i| i + 1);
                line.get(..end).unwrap_or_default()
            }
        };
        if content.is_empty() {
            // Possibly trailing; hold it back.
            if run_end > run_start {
                sink.put(body.get(run_start..run_end).unwrap_or_default());
            }
            empties += 1;
            pos = next;
            run_start = pos;
            run_end = pos;
            continue;
        }
        if empties > 0 {
            put_crlfs(sink, empties);
            empties = 0;
        }
        any = true;
        let clean = crlf
            && content.len() == line.len()
            && match canon {
                Canon::Simple => true,
                Canon::Relaxed => {
                    // No tab and no double space anywhere in the line.
                    let mut bad = 0u8;
                    let mut prev_sp = 0u8;
                    for &c in content {
                        let sp = u8::from(c == b' ');
                        bad |= u8::from(c == b'\t') | (sp & prev_sp);
                        prev_sp = sp;
                    }
                    bad == 0
                }
            };
        if clean {
            if run_end != pos {
                if run_end > run_start {
                    sink.put(body.get(run_start..run_end).unwrap_or_default());
                }
                run_start = pos;
            }
            run_end = next;
        } else {
            if run_end > run_start {
                sink.put(body.get(run_start..run_end).unwrap_or_default());
            }
            match canon {
                Canon::Simple => sink.put(content),
                Canon::Relaxed => {
                    let mut n = 0usize;
                    let mut in_ws = false;
                    for &c in content {
                        if is_wsp(c) {
                            in_ws = true;
                            continue;
                        }
                        if in_ws {
                            if n == tmp.len() {
                                sink.put(&tmp);
                                n = 0;
                            }
                            if let Some(t) = tmp.get_mut(n) {
                                *t = b' ';
                            }
                            n += 1;
                            in_ws = false;
                        }
                        if n == tmp.len() {
                            sink.put(&tmp);
                            n = 0;
                        }
                        if let Some(t) = tmp.get_mut(n) {
                            *t = c;
                        }
                        n += 1;
                    }
                    sink.put(tmp.get(..n).unwrap_or_default());
                }
            }
            sink.put(b"\r\n");
            run_start = next;
            run_end = next;
        }
        pos = next;
    }
    if run_end > run_start {
        sink.put(body.get(run_start..run_end).unwrap_or_default());
    }
    if !any && canon == Canon::Simple {
        sink.put(b"\r\n");
    }
}

/// Canonicalize one header field (without its final CRLF) into `out`.
pub(crate) fn header(canon: Canon, field: &[u8], out: &mut Vec<u8>) {
    out.clear();
    match canon {
        Canon::Simple => out.extend_from_slice(field),
        Canon::Relaxed => {
            let colon = mailo_codec::find_byte(b':', field).unwrap_or(field.len());
            for &c in crate::field_name(field.get(..colon).unwrap_or_default()) {
                out.push(c.to_ascii_lowercase());
            }
            out.push(b':');
            let value = field.get(colon + 1..).unwrap_or_default();
            let mut in_ws = false;
            let mut started = false;
            for &c in value {
                if c == b'\r' || c == b'\n' {
                    continue;
                }
                if is_wsp(c) {
                    in_ws = true;
                    continue;
                }
                if in_ws && started {
                    out.push(b' ');
                }
                in_ws = false;
                started = true;
                out.push(c);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct V(Vec<u8>);
    impl Sink for V {
        fn put(&mut self, b: &[u8]) {
            self.0.extend_from_slice(b);
        }
    }

    fn b(c: Canon, s: &[u8]) -> Vec<u8> {
        let mut v = V(Vec::new());
        body(c, s, &mut v);
        v.0
    }

    #[test]
    fn rfc6376_examples() {
        // §3.4.5
        let msg = b" C \r\nD \t E\r\n\r\n\r\n";
        assert_eq!(b(Canon::Relaxed, msg), b" C\r\nD E\r\n");
        assert_eq!(b(Canon::Simple, msg), b" C \r\nD \t E\r\n");
        let mut h = Vec::new();
        header(Canon::Relaxed, b"A: X", &mut h);
        assert_eq!(h, b"a:X");
        header(Canon::Relaxed, b"B : Y\t\r\n\tZ  ", &mut h);
        assert_eq!(h, b"b:Y Z");
    }

    /// The whole-body path and the line-by-line one give the same bytes.
    #[test]
    fn both_paths_agree() {
        let mut x = 0x5151_dead_beef_0001u64;
        let pieces: [&[u8]; 12] =
            [b"\r\n", b"\r\n", b"word", b"word", b" ", b"\t", b"\n", b"\r", b"line of text\r\n", b".", b"  ", b"a b"];
        let mut whole = 0;
        for i in 0..60_000usize {
            let mut m = Vec::new();
            // Every other input sticks to pieces that are mostly canonical.
            let kinds = if i % 2 == 0 { pieces.len() } else { 4 };
            for _ in 0..i % 9 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                m.extend_from_slice(pieces[(x >> 32) as usize % kinds]);
            }
            if i % 7 == 0 {
                m = [vec![b'z'; 1020], m].concat();
            }
            for c in [Canon::Relaxed, Canon::Simple] {
                whole += usize::from(is_canonical(c, &m));
                let mut slow = V(Vec::new());
                by_line(c, &m, &mut slow);
                assert_eq!(b(c, &m), slow.0, "{c:?} {:?}", String::from_utf8_lossy(&m));
            }
        }
        assert!(whole > 5_000, "{whole}");
    }

    #[test]
    fn edge_cases() {
        assert_eq!(b(Canon::Relaxed, b""), b"");
        assert_eq!(b(Canon::Simple, b""), b"\r\n");
        assert_eq!(b(Canon::Simple, b"\r\n\r\n"), b"\r\n");
        assert_eq!(b(Canon::Relaxed, b"a\nb"), b"a\r\nb\r\n");
        assert_eq!(b(Canon::Relaxed, b"a\r\n\r\nb\r\n \r\n"), b"a\r\n\r\nb\r\n");
        assert_eq!(b(Canon::Relaxed, b"x  y\r\nclean line\r\nz\t\r\n"), b"x y\r\nclean line\r\nz\r\n");
        let long: Vec<u8> = (0..5000).map(|i| if i % 3 == 0 { b' ' } else { b'a' }).collect();
        let mut want: Vec<u8> = long.clone();
        want.extend_from_slice(b"\r\n");
        let mut input = long.clone();
        input.extend_from_slice(b"\t\r\n");
        // Leading single spaces are kept; trailing tab removed.
        assert_eq!(b(Canon::Relaxed, &input), want);
    }
}
