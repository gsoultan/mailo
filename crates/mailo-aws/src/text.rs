//! The few formats credential sources answer in: flat JSON objects,
//! STS's XML, INI profile files and ISO 8601 times. Each reader takes what
//! it needs and ignores the rest; none of them panics on bad input.

/// The string value of `"key"` in a flat JSON object, with escapes
/// undone. `None` if it is missing or not a string.
pub fn json_str(body: &str, key: &str) -> Option<String> {
    let b = body.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = body.get(i..).and_then(|r| r.find('"')) {
        let start = i + rel + 1;
        let (s, end) = read_json_string(b, start)?;
        i = end;
        // A key is a string followed by `:`.
        let mut j = end;
        while b.get(j).is_some_and(|c| c.is_ascii_whitespace()) {
            j += 1;
        }
        if b.get(j) != Some(&b':') {
            continue;
        }
        j += 1;
        while b.get(j).is_some_and(|c| c.is_ascii_whitespace()) {
            j += 1;
        }
        if s == key {
            if b.get(j) != Some(&b'"') {
                return None;
            }
            return read_json_string(b, j + 1).map(|(v, _)| v);
        }
        i = j;
    }
    None
}

/// Read a JSON string whose opening quote is just before `at`. Returns
/// the text and the index after the closing quote.
fn read_json_string(b: &[u8], at: usize) -> Option<(String, usize)> {
    let mut out = Vec::new();
    let mut i = at;
    loop {
        let c = *b.get(i)?;
        i += 1;
        match c {
            b'"' => return String::from_utf8(out).ok().map(|s| (s, i)),
            b'\\' => {
                let e = *b.get(i)?;
                i += 1;
                match e {
                    b'"' | b'\\' | b'/' => out.push(e),
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'u' => {
                        let h = core::str::from_utf8(b.get(i..i + 4)?).ok()?;
                        let mut cp = u32::from_str_radix(h, 16).ok()?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&cp) && b.get(i..i + 2) == Some(b"\\u") {
                            let lo = u32::from_str_radix(core::str::from_utf8(b.get(i + 2..i + 6)?).ok()?, 16).ok()?;
                            if (0xDC00..0xE000).contains(&lo) {
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                i += 6;
                            }
                        }
                        let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return None,
                }
            }
            _ => out.push(c),
        }
    }
}

/// The text of the first `<tag>...</tag>` in `xml`, with the five XML
/// entities undone.
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let close = xml.get(open..)?.find(&format!("</{tag}>"))? + open;
    let raw = xml.get(open..close)?;
    Some(
        raw.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// An INI file as AWS writes it: `[section]` headers and `key = value`
/// lines, `#` and `;` comments. Calls `f(section, key, value)`.
pub fn ini(text: &str, mut f: impl FnMut(&str, &str, &str)) {
    let mut section = "";
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            section = s.trim();
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            // Nested sub-sections (`s3 =` then indented lines) are skipped:
            // their lines start with spaces in the raw text.
            if line.starts_with([' ', '\t']) {
                continue;
            }
            f(section, k.trim(), v.trim());
        }
    }
}

/// `2026-12-20T10:00:00Z`, `2026-12-20T10:00:00.123Z` or with a
/// `+hh:mm` offset, as Unix seconds.
pub fn iso8601(s: &str) -> Option<i64> {
    let b = s.trim().as_bytes();
    let num = |r: core::ops::Range<usize>| -> Option<i64> {
        let d = b.get(r)?;
        if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        d.iter().try_fold(0i64, |a, &c| Some(a * 10 + i64::from(c - b'0')))
    };
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || !matches!(b.get(10), Some(b'T' | b't' | b' ')) {
        return None;
    }
    if b.get(13) != Some(&b':') || b.get(16) != Some(&b':') {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let offset = match b.get(i) {
        Some(b'Z' | b'z') if i + 1 == b.len() => 0,
        Some(&sign @ (b'+' | b'-')) if b.get(i + 3) == Some(&b':') && i + 6 == b.len() => {
            let o = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
            if sign == b'+' { o } else { -o }
        }
        _ => return None,
    };
    let days = mailo_time::days_from_civil(y, u8::try_from(mo).ok()?, u8::try_from(d).ok()?);
    Some(days * 86_400 + h * 3600 + mi * 60 + sec - offset)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn json() {
        let b = r#"{"Code":"Success","AccessKeyId" : "AKID","SecretAccessKey":"s\/e\"c\u00e9\ud83d\ude00","Token":"t","N":1}"#;
        assert_eq!(json_str(b, "AccessKeyId").as_deref(), Some("AKID"));
        assert_eq!(json_str(b, "SecretAccessKey").as_deref(), Some("s/e\"cé😀"));
        assert_eq!(json_str(b, "N"), None);
        assert_eq!(json_str(b, "Missing"), None);
        assert_eq!(json_str(r#"{"a":"Token","Token":"x"}"#, "Token").as_deref(), Some("x"));
        assert_eq!(json_str(r#"{"a":"\"#, "a"), None);
    }

    #[test]
    fn xml() {
        let x =
            "<R><Credentials><AccessKeyId>A</AccessKeyId><SessionToken>a&amp;b&lt;</SessionToken></Credentials></R>";
        assert_eq!(xml_tag(x, "AccessKeyId").as_deref(), Some("A"));
        assert_eq!(xml_tag(x, "SessionToken").as_deref(), Some("a&b<"));
        assert_eq!(xml_tag(x, "Nope"), None);
    }

    #[test]
    fn ini_files() {
        let mut got = Vec::new();
        ini("# c\n[default]\naws_access_key_id = A\n[profile x]\nregion=eu-west-1\ns3 =\n  max = 1\n", |s, k, v| {
            got.push(format!("{s}.{k}={v}"))
        });
        assert_eq!(got, ["default.aws_access_key_id=A", "profile x.region=eu-west-1", "profile x.s3="]);
    }

    #[test]
    fn times() {
        assert_eq!(iso8601("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso8601("2026-12-20T10:00:00.123Z"), Some(1_797_760_800));
        assert_eq!(iso8601("2026-12-20T12:00:00+02:00"), Some(1_797_760_800));
        assert_eq!(iso8601("2026-13-20T10:00:00Z"), None);
        assert_eq!(iso8601("2026-12-20T10:00:00"), None);
        assert_eq!(iso8601(""), None);
    }
}
