//! Strings as Go writes them in source code.

/// Whether Go shows `c` as it is: letters, marks, digits, punctuation,
/// symbols and the plain space.
pub(crate) fn printable(c: char) -> bool {
    if c.is_ascii() {
        return c == ' ' || c.is_ascii_graphic();
    }
    // The standard library knows, but only tells by escaping. A mark is
    // escaped where it has no letter to sit on, so give it one.
    let mut pair = [b'a', 0, 0, 0, 0];
    let [_, rest @ ..] = &mut pair;
    let length = c.encode_utf8(rest).len();
    let pair = pair.get(..=length).and_then(|pair| core::str::from_utf8(pair).ok()).unwrap_or_default();
    pair.escape_debug().nth(1) == Some(c)
}

/// The letter of a one-letter escape.
pub(crate) fn escape_letter(c: char) -> Option<char> {
    Some(match c {
        '\x07' => 'a',
        '\x08' => 'b',
        '\x0c' => 'f',
        '\n' => 'n',
        '\r' => 'r',
        '\t' => 't',
        '\x0b' => 'v',
        '\\' => '\\',
        _ => return None,
    })
}

/// `\u00a0` or `\U0001f600`.
pub(crate) fn write_code(c: char, out: &mut impl core::fmt::Write) {
    let code = u32::from(c);
    let _ = if code > 0xffff { write!(out, "\\U{code:08x}") } else { write!(out, "\\u{code:04x}") };
}
