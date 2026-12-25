//! Text helpers.

use crate::bytes::{utf16, utf16be};

/// Replaces the character references of an HTML or XML text.
pub fn unescape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let reference = rest.find(';').filter(|end| *end < 12).map(|end| &rest[1..end]);
        let character = reference.and_then(|name| match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some('\u{a0}'),
            _ => {
                let number = name.strip_prefix('#')?;
                let code = match number.strip_prefix(['x', 'X']) {
                    Some(digits) => u32::from_str_radix(digits, 16),
                    None => number.parse(),
                };
                char::from_u32(code.ok()?)
            }
        });
        match (character, reference) {
            (Some(character), Some(name)) => {
                out.push(character);
                rest = &rest[name.len() + 2..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Decodes UTF-16 text with a byte order mark or, for little-endian, that starts with an ASCII character.
pub fn decode_utf16(data: &[u8]) -> Option<String> {
    match data {
        [0xff, 0xfe, data @ ..] => Some(utf16(data)),
        [0xfe, 0xff, data @ ..] => Some(utf16be(data)),
        [1..=0x7f, 0, ..] => Some(utf16(data)),
        _ => None,
    }
}

/// Reads comma separated values the way the Python csv module does.
pub struct CsvReader<'a> {
    data: &'a [u8],
    delimiter: u8,
    offset: usize,
}

impl<'a> CsvReader<'a> {
    /// Data with longer values is not considered to be separated values.
    const MAXIMUM_VALUE_SIZE: usize = 131_072;

    pub fn new(data: &'a [u8], delimiter: u8) -> Self {
        CsvReader { data, delimiter, offset: 0 }
    }
}

impl Iterator for CsvReader<'_> {
    /// Offset and values of a row.
    type Item = (usize, Vec<Vec<u8>>);

    fn next(&mut self) -> Option<Self::Item> {
        // Empty lines are ignored.
        while matches!(self.data.get(self.offset)?, b'\r' | b'\n') {
            self.offset += 1;
        }
        let start = self.offset;
        let mut values = vec![Vec::new()];
        let mut is_quoted = false;
        // A quote only has a meaning at the start of a value.
        let mut is_start = true;
        while let Some(&byte) = self.data.get(self.offset) {
            self.offset += 1;
            let value = values.last_mut().unwrap();
            if is_quoted {
                if byte != b'"' {
                    value.push(byte);
                } else if self.data.get(self.offset) == Some(&b'"') {
                    value.push(byte);
                    self.offset += 1;
                } else {
                    is_quoted = false;
                }
            } else if byte == b'"' && is_start {
                is_quoted = true;
            } else if byte == self.delimiter {
                values.push(Vec::new());
                is_start = true;
                continue;
            } else if matches!(byte, b'\r' | b'\n') {
                break;
            } else {
                value.push(byte);
            }
            is_start = false;
            if value.len() > Self::MAXIMUM_VALUE_SIZE {
                return None;
            }
        }
        if self.data.get(self.offset - 1) == Some(&b'\r') && self.data.get(self.offset) == Some(&b'\n') {
            self.offset += 1;
        }
        Some((start, values))
    }
}
