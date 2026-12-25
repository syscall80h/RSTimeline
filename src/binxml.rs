//! Windows binary XML, as used by the Windows XML Event Log format.
//!
//! The textual output is identical to that of libfwevt, on which Plaso depends.

use crate::bytes::{cp1252z, guid, sid, Bytes, Truncated};
use crate::datetime::civil_from_days;
use std::fmt::Write;

type Result<T> = std::result::Result<T, String>;

const OPEN_START_ELEMENT: u8 = 0x01;
const CLOSE_START_ELEMENT: u8 = 0x02;
const CLOSE_EMPTY_ELEMENT: u8 = 0x03;
const END_ELEMENT: u8 = 0x04;
const VALUE: u8 = 0x05;
const ATTRIBUTE: u8 = 0x06;
const CDATA: u8 = 0x07;
const CHARACTER_REFERENCE: u8 = 0x08;
const ENTITY_REFERENCE: u8 = 0x09;
const TEMPLATE_INSTANCE: u8 = 0x0c;
const NORMAL_SUBSTITUTION: u8 = 0x0d;
const OPTIONAL_SUBSTITUTION: u8 = 0x0e;
const FRAGMENT_HEADER: u8 = 0x0f;
const HAS_MORE_DATA: u8 = 0x40;

const STRING: u8 = 0x01;
const BYTE_STRING: u8 = 0x02;
const BINARY: u8 = 0x0e;
const SIZE: u8 = 0x10;
const FILETIME: u8 = 0x11;
const BINARY_XML: u8 = 0x21;
const ARRAY: u8 = 0x80;

const MAXIMUM_DEPTH: usize = 64;

pub struct XmlValue<'a> {
    kind: u8,
    segments: Vec<&'a [u8]>,
}

#[derive(Default)]
pub struct Tag<'a> {
    name: &'a [u8],
    pub attributes: Vec<Tag<'a>>,
    pub elements: Vec<Tag<'a>>,
    pub value: Option<XmlValue<'a>>,
    is_cdata: bool,
    /// The value replaces a placeholder of the template.
    is_substituted: bool,
}

struct Substitution {
    kind: u8,
    offset: usize,
    size: usize,
}

struct Reader<'a> {
    /// The event log chunk, all offsets are relative to it.
    data: &'a [u8],
}

/// Size of the values of a fixed size type.
fn fixed_size(kind: u8) -> Option<usize> {
    Some(match kind & 0x7f {
        STRING | BYTE_STRING | BINARY | SIZE | 0x13 => 0,
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0b | 0x0d | 0x14 => 4,
        0x09 | 0x0a | 0x0c | FILETIME | 0x15 => 8,
        0x0f | 0x12 => 16,
        _ => return None,
    })
}

impl<'a> Tag<'a> {
    fn set_kind(&mut self, kind: u8) -> Result<&mut XmlValue<'a>> {
        let value = self.value.get_or_insert_with(|| XmlValue { kind, segments: Vec::with_capacity(1) });
        if value.kind != kind {
            return Err("mismatch in value types".into());
        }
        Ok(value)
    }

    fn is_named(&self, name: &str) -> bool {
        self.name.len() >= name.len() * 2
            && self.name[name.len() * 2..].iter().take(2).all(|b| *b == 0)
            && self.name.chunks_exact(2).zip(name.bytes()).all(|(c, n)| c[1] == 0 && c[0].eq_ignore_ascii_case(&n))
    }

    pub fn element(&self, name: &str) -> Option<&Tag<'a>> {
        self.elements.iter().find(|t| t.is_named(name))
    }

    pub fn attribute(&self, name: &str) -> Option<&XmlValue<'a>> {
        self.attributes.iter().find(|t| t.is_named(name)).and_then(|t| t.value.as_ref())
    }

    /// Appends the values that were filled into the template, in document order.
    pub fn substituted<'t>(&'t self, out: &mut Vec<&'t Tag<'a>>) {
        for attribute in &self.attributes {
            attribute.substituted(out);
        }
        if self.elements.is_empty() && self.is_substituted {
            out.push(self);
        }
        for element in &self.elements {
            element.substituted(out);
        }
    }

    pub fn write_xml(&self, level: usize, out: &mut String) {
        for _ in 0..level {
            out.push_str("  ");
        }
        if self.is_cdata {
            out.push_str("<![CDATA[");
            self.value.iter().for_each(|v| v.write(out, false));
            out.push_str("]]>\n");
            return;
        }
        out.push('<');
        write_utf16(self.name, out, false);
        for attribute in &self.attributes {
            out.push(' ');
            write_utf16(attribute.name, out, false);
            out.push_str("=\"");
            attribute.value.iter().for_each(|v| v.write(out, true));
            out.push('"');
        }
        if let Some(value) = &self.value {
            if value.is_empty() {
                out.push('/');
            } else {
                out.push('>');
                value.write(out, true);
                out.push_str("</");
                write_utf16(self.name, out, false);
            }
        } else if !self.elements.is_empty() {
            out.push_str(">\n");
            for element in &self.elements {
                element.write_xml(level + 1, out);
            }
            for _ in 0..level {
                out.push_str("  ");
            }
            out.push_str("</");
            write_utf16(self.name, out, false);
        } else {
            out.push('/');
        }
        out.push_str(">\n");
    }
}

/// Appends a UTF-16 string up to the end-of-string character.
fn write_utf16(data: &[u8], out: &mut String, escape: bool) {
    let mut units = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).peekable();
    if units.peek() == Some(&0xfeff) {
        units.next();
    }
    out.reserve(data.len() / 2);
    for c in char::decode_utf16(units) {
        match c.unwrap_or(char::REPLACEMENT_CHARACTER) {
            '&' if escape => out.push_str("&amp;"),
            '<' if escape => out.push_str("&lt;"),
            '>' if escape => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
}

/// Formats a FILETIME with a precision of 100 nanoseconds.
fn write_filetime(filetime: u64, out: &mut String) {
    let seconds = filetime / 10_000_000;
    let (year, month, day) = civil_from_days((seconds / 86400) as i64 - 134_774);
    let fraction = (filetime % 10_000_000) * 100;
    write_time([year, month as i64, day as i64], seconds % 86400, fraction, out);
}

fn write_time(date: [i64; 3], seconds: u64, fraction: u64, out: &mut String) {
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        date[0], date[1], date[2], hour, minute, second, fraction
    );
}

/// Formats a floating-point value with the rounding of libfwevt.
fn write_float(value: f64, exponent: i32, out: &mut String) {
    if value.is_nan() || value.is_infinite() {
        out.push_str(if value.is_nan() { "NaN" } else { "Inf" });
        return;
    }
    if value.is_sign_negative() {
        out.push('-');
    }
    let mut value = value.abs();
    let mut exponent10 = 0;
    let scale = |v: f64| if exponent < 0 { v * 10.0 } else { v / 10.0 };
    let mut power = 1.0;
    for _ in 0..exponent.abs() {
        power *= 2.0;
        if power >= 10.0 {
            power /= 10.0;
            exponent10 += 1;
            value = scale(value);
        }
    }
    while value != 0.0 && !(1.0..10.0).contains(&value) && exponent10 < 999 {
        exponent10 += 1;
        value = scale(value);
    }
    let mut digits = 0u64;
    for _ in 0..7 {
        digits = digits * 10 + value as u8 as u64;
        value = (value - (value as u8 as f64)) * 10.0;
    }
    if value >= 5.0 {
        digits += 1;
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    let _ = write!(out, "{}.{:06}e{}{:03}", digits / 1_000_000, digits % 1_000_000, sign, exponent10);
}

impl<'a> XmlValue<'a> {
    /// Tests if the value has no textual representation.
    fn is_empty(&self) -> bool {
        match self.kind & 0x7f {
            STRING if self.segments.len() == 1 && self.segments[0].starts_with(b"\n\0") => {
                self.segments[0].len() == 2 || self.segments[0].starts_with(b"\n\0\0\0")
            }
            STRING => self.segments.iter().all(|s| s.len() < 2 || s.starts_with(&[0, 0])),
            BYTE_STRING => self.segments.iter().all(|s| s.first().is_none_or(|b| *b == 0)),
            BINARY => self.segments.iter().all(|s| s.is_empty()),
            _ => self.segments.is_empty(),
        }
    }

    pub fn text(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut out = String::new();
        self.write(&mut out, false);
        Some(out)
    }

    pub fn integer(&self) -> Option<u64> {
        let data = *self.segments.first()?;
        match self.kind {
            STRING => crate::bytes::utf16z(data).parse().ok(),
            0x03..=0x0a | 0x14 | 0x15 => {
                Some(data.iter().rev().fold(0, |value, byte| value << 8 | *byte as u64))
            }
            _ => None,
        }
    }

    pub fn filetime(&self) -> Option<u64> {
        self.segments.first().filter(|_| self.kind == FILETIME).and_then(|d| d.u64(0).ok())
    }

    fn write(&self, out: &mut String, escape: bool) {
        for segment in &self.segments {
            if segment.is_empty() && self.kind & 0x7f == STRING {
                // libfwevt overwrites the previous character in this case.
                out.pop();
            }
            // The size of segments with fixed size types was checked on reading.
            let _ = self.write_segment(segment, out, escape);
        }
    }

    fn write_segment(&self, d: &[u8], out: &mut String, escape: bool) -> std::result::Result<(), Truncated> {
        let _ = match self.kind & 0x7f {
            STRING => {
                write_utf16(d, out, escape);
                Ok(())
            }
            BYTE_STRING => out.write_str(&cp1252z(d)),
            0x03 => write!(out, "{}", d.byte(0)? as i8),
            0x04 => write!(out, "{}", d.byte(0)?),
            0x05 => write!(out, "{}", d.i16(0)?),
            0x06 => write!(out, "{}", d.u16(0)?),
            0x07 => write!(out, "{}", d.i32(0)?),
            0x08 => write!(out, "{}", d.u32(0)?),
            0x09 => write!(out, "{}", d.i64(0)?),
            0x0a => write!(out, "{}", d.u64(0)?),
            0x0b => {
                let exponent = (d.u32(0)? >> 23 & 0xff) as i32;
                let exponent = if d.f32(0)? == 0.0 { 0 } else { exponent - 127 };
                write_float(d.f32(0)? as f64, exponent, out);
                Ok(())
            }
            0x0c => {
                let exponent = (d.u64(0)? >> 52 & 0x7ff) as i32;
                let exponent = if d.f64(0)? == 0.0 { 0 } else { exponent - 1023 };
                write_float(d.f64(0)?, exponent, out);
                Ok(())
            }
            0x0d => out.write_str(if d.u32(0)? == 0 { "false" } else { "true" }),
            BINARY => d.iter().try_for_each(|b| write!(out, "{:02X}", b)),
            0x0f => write!(out, "{{{}}}", guid(d).to_ascii_uppercase()),
            FILETIME => {
                write_filetime(d.u64(0)?, out);
                Ok(())
            }
            0x12 => {
                let f = |i: usize| d.u16(i * 2).map(u64::from);
                let seconds = f(4)? * 3600 + f(5)? * 60 + f(6)?;
                write_time([f(0)? as i64, f(1)? as i64, f(3)? as i64], seconds, f(7)? * 1_000_000, out);
                Ok(())
            }
            0x13 => out.write_str(&sid(d).ok_or(Truncated)?),
            0x14 => write!(out, "0x{:08x}", d.u32(0)?),
            0x15 => write!(out, "0x{:016x}", d.u64(0)?),
            SIZE if d.len() == 4 => write!(out, "0x{:08x}", d.u32(0)?),
            SIZE => write!(out, "0x{:016x}", d.u64(0)?),
            _ => Ok(()),
        };
        Ok(())
    }
}

impl<'a> Reader<'a> {
    /// Reads a name and returns its size.
    fn name(&self, offset: usize) -> Result<(&'a [u8], usize)> {
        let size = self.data.u16(offset + 6)? as usize;
        if size == 0 {
            return Err("invalid name size".into());
        }
        let size = (size + 1) * 2;
        Ok((self.data.at(offset + 8, size)?, 8 + size))
    }

    /// Reads the reference to a name at `at`, returns the name and the offset of the following data.
    fn name_reference(&self, at: usize) -> Result<(&'a [u8], usize)> {
        let offset = self.data.u32(at)? as usize;
        let next = at + 4;
        if offset > next {
            return Err("invalid name offset".into());
        }
        let (name, size) = self.name(offset)?;
        Ok((name, if offset == next { next + size } else { next }))
    }

    /// Reads the contents of a fragment or substitution, returns the offset of the following data.
    fn content(&self, at: usize, values: &[Substitution], parent: &mut Tag<'a>, depth: usize) -> Result<usize> {
        if depth > MAXIMUM_DEPTH {
            return Err("too many nested elements".into());
        }
        match self.data.byte(at)? & !HAS_MORE_DATA {
            OPEN_START_ELEMENT => self.element(at, values, parent, depth + 1),
            FRAGMENT_HEADER => self.content(at + 4, &[], parent, depth + 1),
            TEMPLATE_INSTANCE => self.template_instance(at, parent, depth + 1),
            token => Err(format!("unsupported token: 0x{:02x}", token)),
        }
    }

    fn template_instance(&self, at: usize, parent: &mut Tag<'a>, depth: usize) -> Result<usize> {
        let definition = self.data.u32(at + 6)? as usize;
        let mut offset = at + 10;
        if definition >= offset {
            offset = definition + 24 + self.data.u32(definition + 20)? as usize;
        }
        let count = self.data.u32(offset)? as usize;
        let descriptors = self.data.at(offset + 4, count * 4)?;
        offset += 4 + count * 4;
        let mut values = Vec::with_capacity(count);
        for descriptor in descriptors.chunks_exact(4) {
            let size = descriptor.u16(0)? as usize;
            values.push(Substitution { kind: descriptor[2], offset, size });
            offset += size;
        }
        self.data.at(0, offset)?;
        if self.data.byte(definition + 24)? & !HAS_MORE_DATA != FRAGMENT_HEADER {
            return Err("missing fragment header in template definition".into());
        }
        self.element(definition + 28, &values, parent, depth + 1)?;
        Ok(offset)
    }

    fn attribute(&self, at: usize, values: &[Substitution], parent: &mut Tag<'a>, depth: usize) -> Result<usize> {
        if self.data.byte(at)? & !HAS_MORE_DATA != ATTRIBUTE {
            return Err("missing attribute".into());
        }
        let mut position = 0;
        loop {
            let (name, next) = self.name_reference(at + 1)?;
            let mut tag = Tag { name, ..Tag::default() };
            let (next, is_present) = match self.data.byte(next)? & !HAS_MORE_DATA {
                VALUE => (self.string_value(next, &mut tag)?, true),
                NORMAL_SUBSTITUTION | OPTIONAL_SUBSTITUTION => {
                    (next + 4, self.substitute(next, values, &mut position, &mut tag, depth)?)
                }
                token => return Err(format!("unsupported token in attribute: 0x{:02x}", token)),
            };
            if is_present {
                parent.attributes.push(tag);
            }
            if position == 0 {
                return Ok(next);
            }
        }
    }

    fn string_value(&self, at: usize, tag: &mut Tag<'a>) -> Result<usize> {
        if self.data.byte(at + 1)? != STRING {
            return Err("unsupported value type".into());
        }
        let size = self.data.u16(at + 2)? as usize * 2;
        let data = self.data.at(at + 4, size)?;
        tag.set_kind(STRING)?.segments.push(data);
        Ok(at + 4 + size)
    }

    fn element(&self, at: usize, values: &[Substitution], parent: &mut Tag<'a>, depth: usize) -> Result<usize> {
        let data = self.data;
        let token = data.byte(at)?;
        if token & !HAS_MORE_DATA != OPEN_START_ELEMENT {
            return Err("missing element".into());
        }
        if depth > MAXIMUM_DEPTH {
            return Err("too many nested elements".into());
        }
        // The dependency identifier is not always present.
        let mut size_offset = at + 1;
        if data.u32(size_offset)? as usize > data.len() - at - 7 {
            size_offset = at + 3;
        }
        let start = size_offset + 4;
        let end = start + data.u32(size_offset)? as usize;
        let mut position = 0;
        loop {
            let (name, mut offset) = self.name_reference(start)?;
            let mut tag = Tag { name, ..Tag::default() };
            if token & HAS_MORE_DATA != 0 {
                let attributes_end = offset + 4 + data.u32(offset)? as usize;
                offset += 4;
                while offset < attributes_end {
                    offset = self.attribute(offset, values, &mut tag, depth)?;
                }
            }
            let mut is_present = true;
            match data.byte(offset)? {
                CLOSE_START_ELEMENT => {
                    offset += 1;
                    while offset < end {
                        let token = data.byte(offset)?;
                        if position != 0 && matches!(token & !HAS_MORE_DATA, VALUE | CDATA..=ENTITY_REFERENCE) {
                            return Err("unsupported value in array".into());
                        }
                        match token & !HAS_MORE_DATA {
                            OPEN_START_ELEMENT => offset = self.element(offset, values, &mut tag, depth + 1)?,
                            CLOSE_EMPTY_ELEMENT | END_ELEMENT => {
                                offset += 1;
                                break;
                            }
                            VALUE => offset = self.string_value(offset, &mut tag)?,
                            CDATA => {
                                let size = data.u16(offset + 1)? as usize * 2;
                                tag.is_cdata = true;
                                tag.set_kind(STRING)?.segments.push(data.at(offset + 3, size)?);
                                offset += 3 + size;
                            }
                            CHARACTER_REFERENCE => {
                                tag.set_kind(STRING)?.segments.push(data.at(offset + 1, 2)?);
                                offset += 3;
                            }
                            ENTITY_REFERENCE => {
                                let (name, next) = self.name_reference(offset + 1)?;
                                let text: &[u8] = match crate::bytes::utf16z(name).as_str() {
                                    "gt" => b">\0",
                                    "lt" => b"<\0",
                                    "amp" => b"&\0",
                                    "apos" => b"'\0",
                                    "quot" => b"\"\0",
                                    name => return Err(format!("unsupported entity: {}", name)),
                                };
                                tag.set_kind(STRING)?.segments.push(text);
                                offset = next;
                            }
                            NORMAL_SUBSTITUTION | OPTIONAL_SUBSTITUTION => {
                                is_present = self.substitute(offset, values, &mut position, &mut tag, depth)?;
                                offset += 4;
                            }
                            token => return Err(format!("unsupported token in element: 0x{:02x}", token)),
                        }
                    }
                }
                CLOSE_EMPTY_ELEMENT => offset += 1,
                token => return Err(format!("unsupported token in element: 0x{:02x}", token)),
            }
            if offset != end {
                return Err("invalid element size".into());
            }
            if is_present {
                parent.elements.push(tag);
            }
            if position == 0 {
                return Ok(offset);
            }
        }
    }

    /// Fills a placeholder, returns false if the attribute or element must be omitted.
    ///
    /// `position` is the offset of the next item of an array, 0 when there is none.
    fn substitute(
        &self,
        at: usize,
        values: &[Substitution],
        position: &mut usize,
        tag: &mut Tag<'a>,
        depth: usize,
    ) -> Result<bool> {
        let index = self.data.u16(at + 1)? as usize;
        let value = values.get(index).ok_or_else(|| format!("missing template value: {}", index))?;
        if value.kind == 0 {
            *position = 0;
            if self.data[at] & !HAS_MORE_DATA == NORMAL_SUBSTITUTION {
                return Err("missing value of substitution".into());
            }
            return Ok(false);
        }
        if value.kind == BINARY_XML {
            *position = 0;
            self.content(value.offset, values, tag, depth + 1)?;
            return Ok(true);
        }
        let size = fixed_size(value.kind).ok_or_else(|| format!("unsupported value type: 0x{:02x}", value.kind))?;
        let data = self.data.at(value.offset, value.size)?;
        let segments = &mut tag.set_kind(value.kind)?.segments;
        if value.kind & ARRAY == 0 {
            if size != 0 && size != data.len() || value.kind == STRING && data.len() % 2 != 0 {
                return Err("invalid size of template value".into());
            }
            *position = 0;
            segments.push(data);
        } else if !data.is_empty() {
            let rest = &data[*position..];
            let size = match value.kind & 0x7f {
                STRING => rest.chunks(2).position(|c| c == [0, 0]).map_or(rest.len(), |i| (i + 1) * 2),
                BYTE_STRING => rest.iter().position(|b| *b == 0).map_or(rest.len(), |i| i + 1),
                _ => size,
            };
            if size == 0 {
                return Err("unsupported array".into());
            }
            segments.push(rest.at(0, size)?);
            *position += size;
            if *position == data.len() {
                *position = 0;
            }
        }
        tag.is_substituted = true;
        Ok(true)
    }
}

/// Reads the document at `offset` of an event log chunk.
pub fn read(chunk: &[u8], offset: usize) -> Result<Tag<'_>> {
    let mut document = Tag::default();
    Reader { data: chunk }.content(offset, &[], &mut document, 0)?;
    document.elements.into_iter().next().ok_or_else(|| "missing root element".into())
}
