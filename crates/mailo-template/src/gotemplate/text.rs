//! Strings as they are written in templates and shown in messages.

use crate::quote::{escape_letter, printable, write_code};
use core::fmt::Write as _;

/// `U+007D '}'`.
pub(super) fn escape_char(c: char) -> String {
    let code = u32::from(c);
    if printable(c) { format!("U+{code:04X} '{c}'") } else { format!("U+{code:04X}") }
}

pub(crate) fn quote(text: &str) -> String {
    quote_bytes(text.as_bytes())
}

pub(super) fn quote_bytes(text: &[u8]) -> String {
    let mut quoted = Vec::with_capacity(text.len() + 2);
    write_quoted(text, '"', false, &mut quoted);
    // Whatever is not text is written as an escape.
    String::from_utf8(quoted).unwrap_or_default()
}

/// `text` between quotes, with escapes for what cannot be seen and, when
/// `ascii` is asked for, for all that is not ASCII.
pub(super) fn write_quoted(text: &[u8], quote: char, ascii: bool, out: &mut Vec<u8>) {
    let mut end = [0; 4];
    let end = quote.encode_utf8(&mut end).as_bytes();
    out.extend_from_slice(end);
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            write_escaped(c, quote, ascii, out);
        }
        for byte in chunk.invalid() {
            let _ = write!(crate::number::Text(out), "\\x{byte:02x}");
        }
    }
    out.extend_from_slice(end);
}

pub(super) fn write_escaped(c: char, quote: char, ascii: bool, out: &mut Vec<u8>) {
    let mut out = crate::number::Text(out);
    let _ = if c == quote {
        write!(out, "\\{c}")
    } else if let Some(letter) = escape_letter(c) {
        write!(out, "\\{letter}")
    } else if printable(c) && (c.is_ascii() || !ascii) {
        out.write_char(c)
    } else if c.is_ascii() {
        write!(out, "\\x{:02x}", u32::from(c))
    } else {
        write_code(c, &mut out);
        Ok(())
    };
}

/// The value of a string or character constant, given what is between its
/// quotes.
pub(super) fn unquote(text: &str, quote: char, out: &mut Vec<u8>) -> Option<()> {
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        rest = rest.get(c.len_utf8()..)?;
        if c != '\\' {
            if c == quote || c == '\n' {
                return None;
            }
            push(c, out);
            continue;
        }
        let kind = rest.chars().next()?;
        rest = rest.get(kind.len_utf8()..)?;
        let (digits, radix) = match kind {
            'a' => (0, 7),
            'b' => (0, 8),
            'f' => (0, 12),
            'n' => (0, 10),
            'r' => (0, 13),
            't' => (0, 9),
            'v' => (0, 11),
            '\\' => (0, 92),
            c if c == quote => (0, u32::from(c)),
            '0'..='7' => (2, 8),
            'x' => (2, 16),
            'u' => (4, 16),
            'U' => (8, 16),
            _ => return None,
        };
        if digits == 0 {
            push(char::from_u32(radix)?, out);
            continue;
        }
        let digits_at = rest.get(..digits)?;
        rest = rest.get(digits..)?;
        if !digits_at.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut code = u32::from_str_radix(digits_at, radix).ok()?;
        match kind {
            'u' | 'U' => push(char::from_u32(code)?, out),
            _ => {
                if radix == 8 {
                    code += 64 * kind.to_digit(8)?;
                }
                let byte = u8::try_from(code).ok()?;
                // In a character constant it is a character's number.
                if quote == '\'' { push(char::from(byte), out) } else { out.push(byte) }
            }
        }
    }
    Some(())
}

pub(super) fn push(c: char, out: &mut Vec<u8>) {
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}
