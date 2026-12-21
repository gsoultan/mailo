//! Just enough JSON writing for request bodies: strings, escaped.

/// Append `s` as a JSON string. Bytes that are not UTF-8 become U+FFFD,
/// as Go's encoding/json does.
pub(crate) fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for chunk in s.utf8_chunks() {
        escape(out, chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            out.extend_from_slice("\u{fffd}".as_bytes());
        }
    }
    out.push(b'"');
}

fn escape(out: &mut Vec<u8>, s: &[u8]) {
    let mut start = 0usize;
    for (i, &c) in s.iter().enumerate() {
        let rep: &[u8] = match c {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0..=0x1f | 0x7f => b"",
            _ => continue,
        };
        out.extend_from_slice(s.get(start..i).unwrap_or_default());
        if rep.is_empty() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(b"\\u00");
            out.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
            out.push(HEX.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
        } else {
            out.extend_from_slice(rep);
        }
        start = i + 1;
    }
    out.extend_from_slice(s.get(start..).unwrap_or_default());
}

/// Append `"key":` (the key is a literal, already safe).
pub(crate) fn key(out: &mut Vec<u8>, k: &str) {
    out.push(b'"');
    out.extend_from_slice(k.as_bytes());
    out.extend_from_slice(b"\":");
}

/// Append `"key":"value"`.
pub(crate) fn field(out: &mut Vec<u8>, k: &str, v: &[u8]) {
    key(out, k);
    string(out, v);
}

/// Append `"key":"base64 of data"`.
pub(crate) fn base64_field(out: &mut Vec<u8>, k: &str, data: &[u8]) {
    key(out, k);
    out.push(b'"');
    mailo_codec::base64_encode(data, out);
    out.push(b'"');
}

/// Remove a trailing comma, if any.
pub(crate) fn uncomma(out: &mut Vec<u8>) {
    if out.last() == Some(&b',') {
        out.pop();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn strings() {
        let mut o = Vec::new();
        string(&mut o, b"a\"b\\c\nd\x01\x7f\xffe\xc3\xa9");
        assert_eq!(String::from_utf8(o).unwrap(), "\"a\\\"b\\\\c\\nd\\u0001\\u007f\u{fffd}e\u{e9}\"");
    }
}
