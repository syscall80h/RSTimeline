//! Property lists in the binary and XML formats.

use std::borrow::Cow;

use base64::Engine;
use quick_xml::events::Event;

use crate::bytes::{guid_be, utf16be, Bytes};
use crate::datetime::{parse_iso8601, Dt};

type Result<T> = std::result::Result<T, String>;

const MAXIMUM_DEPTH: usize = 128;
/// Start of the year 1, in microseconds since the POSIX epoch.
const FIRST_YEAR: i64 = -62_135_596_800_000_000;
/// Limits the size of a list with objects that are referenced many times.
const MAXIMUM_OBJECTS: usize = 20_000_000;

#[derive(Clone, Debug, PartialEq)]
pub enum Plist {
    Null,
    Bool(bool),
    Int(i128),
    Real(f64),
    Text(String),
    Data(Vec<u8>),
    /// Microseconds since the POSIX epoch.
    Date(i64),
    /// Date of a decoded `NSDate`.
    Time(Dt),
    Uid(usize),
    Array(Vec<Plist>),
    Dict(Vec<(String, Plist)>),
}

impl Plist {
    pub fn parse(data: &[u8]) -> Result<Plist> {
        if data.starts_with(b"bplist0") {
            BinaryReader::new(data)?.read_root()
        } else {
            // Quickly rules out other files.
            let is_text_start = |b: &&u8| !matches!(b, 0 | 0xef | 0xbb | 0xbf | 0xfe | 0xff) && !b.is_ascii_whitespace();
            if data.iter().find(is_text_start) != Some(&b'<') {
                return Err("unsupported format".into());
            }
            let text = decode_text(data);
            let text = text.trim_start();
            if !text.starts_with("<?xml") && !text.starts_with("<plist") {
                return Err("unsupported format".into());
            }
            // Data after the end of the property list is ignored.
            const END: &str = "</plist>";
            let end = text.find(END).ok_or("missing end of plist")?;
            parse_xml(&text[..end + END.len()])
        }
    }

    pub fn get(&self, key: &str) -> Option<&Plist> {
        self.dict().iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }

    /// The items of a dictionary, empty for other types.
    pub fn dict(&self) -> &[(String, Plist)] {
        match self {
            Plist::Dict(items) => items,
            _ => &[],
        }
    }

    /// The items of an array, empty for other types.
    pub fn array(&self) -> &[Plist] {
        match self {
            Plist::Array(items) => items,
            _ => &[],
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Plist::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Text of an item of a dictionary.
    pub fn text(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    fn uid(&self) -> Option<usize> {
        match self {
            Plist::Uid(uid) => Some(*uid),
            Plist::Dict(items) => match items.as_slice() {
                [(name, Plist::Int(uid))] if name == "CF$UID" => Some(*uid as usize),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn is_keyed_archive(&self) -> bool {
        self.text("$archiver") == Some("NSKeyedArchiver") && self.get("$version") == Some(&Plist::Int(100000))
    }

    /// Decodes the objects that are stored by `NSKeyedArchiver`.
    pub fn decode_keyed_archive(&self) -> Result<Plist> {
        if !self.is_keyed_archive() {
            return Err("not a keyed archive".into());
        }
        let mut decoder = ArchiveDecoder {
            objects: self.get("$objects").map_or(&[], Plist::array),
            parents: Vec::new(),
            count: 0,
        };
        let mut top = Vec::new();
        for (name, value) in self.get("$top").map_or(&[][..], Plist::dict) {
            top.push((name.clone(), decoder.decode(value)?.unwrap_or(Plist::Null)));
        }
        match top.iter().position(|(name, _)| name == "root") {
            Some(index) if top.len() == 1 => Ok(top.swap_remove(index).1),
            _ => Ok(Plist::Dict(top)),
        }
    }
}

/// Decodes the text of an XML property list using its byte order mark.
fn decode_text(data: &[u8]) -> Cow<'_, str> {
    match data {
        [0xff, 0xfe, 0, 0, ..] | [0, 0, 0xfe, 0xff, ..] => {
            let is_big_endian = data[0] == 0;
            let characters = data[4..].chunks_exact(4).map(|c| {
                let code = if is_big_endian { c.u32be(0) } else { c.u32(0) };
                char::from_u32(code.unwrap()).unwrap_or(char::REPLACEMENT_CHARACTER)
            });
            characters.collect::<String>().into()
        }
        _ => encoding_rs::UTF_8.decode(data).0,
    }
}

struct BinaryReader<'a> {
    data: &'a [u8],
    offset_size: usize,
    reference_size: usize,
    offsets: usize,
    number_of_objects: usize,
    root: usize,
    /// Number of objects that have been read.
    count: usize,
}

fn integer(data: &[u8]) -> usize {
    data.iter().fold(0, |value, byte| value << 8 | *byte as usize)
}

impl<'a> BinaryReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let trailer = data.at(data.len().wrapping_sub(32), 32)?;
        if !(1..=8).contains(&trailer[6]) || !(1..=8).contains(&trailer[7]) {
            return Err("unsupported trailer".into());
        }
        Ok(BinaryReader {
            data,
            offset_size: trailer[6] as usize,
            reference_size: trailer[7] as usize,
            number_of_objects: integer(&trailer[8..16]),
            root: integer(&trailer[16..24]),
            offsets: integer(&trailer[24..32]),
            count: 0,
        })
    }

    fn read_root(&mut self) -> Result<Plist> {
        self.read(self.root, 0)
    }

    fn read(&mut self, index: usize, depth: usize) -> Result<Plist> {
        self.count += 1;
        if index >= self.number_of_objects || depth > MAXIMUM_DEPTH || self.count > MAXIMUM_OBJECTS {
            return Err("invalid object reference".into());
        }
        let position = index.checked_mul(self.offset_size).and_then(|o| o.checked_add(self.offsets));
        let mut offset = integer(self.data.at(position.ok_or("invalid offset")?, self.offset_size)?);
        let marker = self.data.byte(offset)?;
        offset += 1;
        let low = (marker & 15) as usize;
        let mut size = low;
        if low == 15 && matches!(marker >> 4, 4 | 5 | 6 | 10 | 12 | 13) {
            let bytes = 1 << (self.data.byte(offset)? & 3);
            size = integer(self.data.at(offset + 1, bytes)?);
            offset += 1 + bytes;
        }
        let bytes = |size: usize| self.data.at(offset, size);
        Ok(match marker >> 4 {
            0 if marker == 0 => Plist::Null,
            0 if marker == 8 => Plist::Bool(false),
            0 if marker == 9 => Plist::Bool(true),
            1 => {
                let data = bytes(1 << low)?;
                Plist::Int(match data.len() {
                    8 => data.i64be(0)? as i128,
                    16 => i128::from_be_bytes(data.array(0)?),
                    _ => integer(data) as i128,
                })
            }
            2 if low == 2 => Plist::Real(f32::from_be_bytes(self.data.array(offset)?) as f64),
            2 if low == 3 => Plist::Real(f64::from_be_bytes(self.data.array(offset)?)),
            3 if low == 3 => {
                let seconds = f64::from_be_bytes(self.data.array(offset)?);
                Plist::Date((seconds * 1e6).round_ties_even() as i64 + 978_307_200_000_000)
            }
            4 => Plist::Data(bytes(size)?.to_vec()),
            5 => Plist::Text(String::from_utf8_lossy(bytes(size)?).into_owned()),
            6 => Plist::Text(utf16be(bytes(size.saturating_mul(2))?)),
            8 => Plist::Uid(integer(bytes(low + 1)?)),
            10 | 12 => {
                let references = bytes(size.saturating_mul(self.reference_size))?;
                let mut items = Vec::with_capacity(size);
                for reference in references.chunks_exact(self.reference_size) {
                    items.push(self.read(integer(reference), depth + 1)?);
                }
                Plist::Array(items)
            }
            13 => {
                let references = bytes(size.saturating_mul(self.reference_size * 2))?;
                let (keys, values) = references.split_at(size * self.reference_size);
                let mut items = Vec::with_capacity(size);
                for (key, value) in keys.chunks_exact(self.reference_size).zip(values.chunks_exact(self.reference_size)) {
                    let Plist::Text(key) = self.read(integer(key), depth + 1)? else {
                        return Err("unsupported dictionary key".into());
                    };
                    items.push((key, self.read(integer(value), depth + 1)?));
                }
                Plist::Dict(items)
            }
            _ => return Err(format!("unsupported object type: 0x{:02x}", marker)),
        })
    }
}

fn parse_xml(text: &str) -> Result<Plist> {
    enum Open {
        Dict(Vec<(String, Plist)>, Option<String>),
        Array(Vec<Plist>),
    }
    let mut stack: Vec<Open> = Vec::new();
    let mut root = None;
    let mut content = String::new();
    let mut depth = 0;
    let mut reader = quick_xml::Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    loop {
        let event = reader.read_event().map_err(|e| e.to_string())?;
        if matches!(event, Event::End(_)) {
            depth -= 1;
        }
        let value = match event {
            Event::Eof => break,
            Event::Start(tag) => {
                content.clear();
                depth += 1;
                match tag.name().as_ref() {
                    b"dict" => stack.push(Open::Dict(Vec::new(), None)),
                    b"array" => stack.push(Open::Array(Vec::new())),
                    _ => {}
                }
                if stack.len() > MAXIMUM_DEPTH {
                    return Err("too many nested elements".into());
                }
                continue;
            }
            Event::Text(data) => {
                content.push_str(&data.unescape().map_err(|e| e.to_string())?);
                continue;
            }
            Event::CData(data) => {
                content.push_str(&String::from_utf8_lossy(&data));
                continue;
            }
            Event::End(tag) => match tag.name().as_ref() {
                b"key" => {
                    let Some(Open::Dict(_, key)) = stack.last_mut() else { return Err("unexpected key".into()) };
                    *key = Some(std::mem::take(&mut content));
                    continue;
                }
                b"dict" | b"array" => match stack.pop() {
                    Some(Open::Dict(items, None)) => Plist::Dict(items),
                    Some(Open::Array(items)) => Plist::Array(items),
                    _ => return Err("missing value of dictionary key".into()),
                },
                b"string" => Plist::Text(std::mem::take(&mut content)),
                b"integer" => {
                    let text = content.trim();
                    let value = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
                        Some(digits) => i128::from_str_radix(digits, 16),
                        None => text.parse(),
                    };
                    Plist::Int(value.map_err(|_| format!("invalid integer: {}", text))?)
                }
                b"real" => Plist::Real(content.trim().parse().map_err(|_| format!("invalid real: {}", content))?),
                b"true" => Plist::Bool(true),
                b"false" => Plist::Bool(false),
                b"date" => {
                    let time = parse_iso8601(content.trim(), "s").and_then(|t| t.micros());
                    let time = time.ok_or_else(|| format!("invalid date: {}", content))? as i64;
                    // The year 0 is used for dates that are not set.
                    if time < FIRST_YEAR { Plist::Null } else { Plist::Date(time) }
                }
                b"data" => {
                    let text: String = content.split_ascii_whitespace().collect();
                    Plist::Data(base64::engine::general_purpose::STANDARD.decode(text).map_err(|e| e.to_string())?)
                }
                _ => continue,
            },
            _ => continue,
        };
        match stack.last_mut() {
            Some(Open::Dict(items, key)) => {
                let key = key.take().ok_or("missing dictionary key")?;
                match items.iter_mut().find(|(name, _)| *name == key) {
                    Some(item) => item.1 = value,
                    None => items.push((key, value)),
                }
            }
            Some(Open::Array(items)) => items.push(value),
            None => root = Some(value),
        }
    }
    if depth != 0 {
        return Err("missing end of element".into());
    }
    root.ok_or("missing root element".into())
}

struct ArchiveDecoder<'a> {
    objects: &'a [Plist],
    /// Objects that are being decoded, to ignore cyclic references.
    parents: Vec<usize>,
    count: usize,
}

impl<'a> ArchiveDecoder<'a> {
    /// Decodes a value or the object it refers to. Cyclic references have no value.
    fn decode(&mut self, value: &'a Plist) -> Result<Option<Plist>> {
        let Some(uid) = value.uid() else { return self.decode_object(value).map(Some) };
        if self.parents.contains(&uid) {
            return Ok(None);
        }
        let object = self.objects.get(uid).ok_or_else(|| format!("missing object: {}", uid))?;
        self.parents.push(uid);
        let object = self.decode_object(object);
        self.parents.pop();
        object.map(Some)
    }

    fn decode_all(&mut self, values: &'a [Plist]) -> Result<Vec<Option<Plist>>> {
        values.iter().map(|value| self.decode(value)).collect()
    }

    fn decode_composite(&mut self, object: &'a Plist) -> Result<Plist> {
        let mut items = Vec::new();
        for (key, value) in object.dict().iter().filter(|(key, _)| key != "$class") {
            if let Some(value) = self.decode(value)? {
                items.push((key.clone(), value));
            }
        }
        Ok(Plist::Dict(items))
    }

    fn decode_object(&mut self, object: &'a Plist) -> Result<Plist> {
        self.count += 1;
        if self.count > MAXIMUM_OBJECTS || self.parents.len() > MAXIMUM_DEPTH {
            return Err("too many objects".into());
        }
        let Some(class) = object.get("$class") else {
            return Ok(if object.as_str() == Some("$null") { Plist::Null } else { object.clone() });
        };
        let class = class.uid().and_then(|uid| self.objects.get(uid)).ok_or("missing class")?;
        let property = |name: &str| object.get(name).ok_or_else(|| format!("missing {}", name));
        for name in class.get("$classes").map_or(&[][..], Plist::array).iter().filter_map(Plist::as_str) {
            return Ok(match name {
                "NSArray" | "NSSet" => {
                    let values = self.decode_all(property("NS.objects")?.array())?;
                    Plist::Array(values.into_iter().flatten().collect())
                }
                "NSData" => property("NS.data")?.clone(),
                "NSDate" => match property("NS.time")? {
                    Plist::Real(time) => Plist::Time(Dt::cocoa(*time)),
                    _ => return Err("unsupported NS.time".into()),
                },
                "NSDictionary" => {
                    let keys = self.decode_all(property("NS.keys")?.array())?;
                    let values = self.decode_all(property("NS.objects")?.array())?;
                    let items = keys.into_iter().zip(values).filter_map(|item| match item {
                        (Some(Plist::Text(key)), Some(value)) => Some((key, value)),
                        _ => None,
                    });
                    Plist::Dict(items.collect())
                }
                "NSHashTable" => {
                    let table = property("$1")?.uid().and_then(|uid| self.objects.get(uid));
                    self.decode_composite(table.ok_or("missing hash table")?)?
                }
                "NSNull" => Plist::Null,
                "NSString" => property("NS.string")?.clone(),
                "NSURL" => {
                    let base = self.decode(property("NS.base")?)?;
                    let relative = self.decode(property("NS.relative")?)?;
                    let relative = relative.as_ref().and_then(Plist::as_str).unwrap_or("");
                    Plist::Text(match base.as_ref().and_then(Plist::as_str) {
                        Some(base) => format!("{}/{}", base, relative),
                        None => relative.to_owned(),
                    })
                }
                "NSUUID" => match property("NS.uuidbytes")? {
                    Plist::Data(data) if data.len() == 16 => Plist::Text(guid_be(data)),
                    _ => return Err("unsupported NS.uuidbytes".into()),
                },
                "NSObject" => self.decode_composite(object)?,
                _ => continue,
            });
        }
        Err("unsupported class".into())
    }
}
