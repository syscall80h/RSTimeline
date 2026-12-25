//! Windows NT Registry file (REGF) reader.

use crate::bytes::{cp1252, utf16, utf16_len, Bytes};
use crate::datetime::Dt;

pub struct Hive<'a> {
    /// Hive bins, all offsets are relative to the start.
    bins: &'a [u8],
    root: u32,
    minor_version: u32,
}

pub const REG_BINARY: u32 = 3;
pub const REG_MULTI_SZ: u32 = 7;

type R<T> = std::result::Result<T, String>;

impl<'a> Hive<'a> {
    pub fn open(data: &'a [u8]) -> R<Self> {
        if !data.starts_with(b"regf") || data.len() < 4096 + 32 {
            return Err("invalid registry file header".into());
        }
        Ok(Hive { bins: &data[4096..], root: data.u32(36)?, minor_version: data.u32(24)? })
    }

    fn cell(&self, offset: u32) -> R<&'a [u8]> {
        let offset = offset as usize;
        let size = self.bins.i32(offset).map_err(|_| "cell offset out of bounds")?.unsigned_abs() as usize;
        let end = (offset + size).min(self.bins.len());
        self.bins.get(offset + 4..end).ok_or_else(|| "invalid cell size".into())
    }

    pub fn root(&'a self, path: &str) -> R<Key<'a>> {
        let mut key = self.key(self.root, "")?;
        key.path = if path.is_empty() { "\\".to_owned() } else { path.to_owned() };
        Ok(key)
    }

    fn key(&'a self, offset: u32, parent: &str) -> R<Key<'a>> {
        let cell = self.cell(offset)?;
        if !cell.starts_with(b"nk") {
            return Err(format!("unsupported named key at offset 0x{:x}", offset));
        }
        let name_data = cell.at(76, cell.u16(72)? as usize).map_err(|_| "invalid key name size")?;
        let name = if cell.u16(2)? & 0x20 != 0 { cp1252(name_data) } else { utf16(name_data) };
        let name = name.trim_end_matches('\0').to_owned();
        let mut path = String::with_capacity(parent.len() + 1 + name.len());
        path.push_str(parent.trim_end_matches('\\'));
        for segment in name.split('\\').filter(|s| !s.is_empty()) {
            path.push('\\');
            path.push_str(segment);
        }
        Ok(Key { hive: self, cell, name, path })
    }

    fn sub_key_offsets(&self, list: u32, depth: usize, out: &mut Vec<u32>) -> R<()> {
        let cell = self.cell(list)?;
        let count = cell.u16(2)? as usize;
        let step = match cell.at(0, 2)? {
            b"lf" | b"lh" => 8,
            b"li" | b"ri" => 4,
            _ => return Err("unsupported sub keys list signature".into()),
        };
        for i in 0..count {
            let offset = cell.u32(4 + i * step)?;
            if cell[0] == b'r' {
                if depth > 8 {
                    return Err("sub keys list nested too deep".into());
                }
                self.sub_key_offsets(offset, depth + 1, out)?;
            } else {
                out.push(offset);
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Key<'a> {
    hive: &'a Hive<'a>,
    cell: &'a [u8],
    pub name: String,
    pub path: String,
}

impl<'a> Key<'a> {
    pub fn written(&self) -> Dt {
        Dt::filetime_or_not_set(self.cell.u64(4).unwrap_or(0))
    }

    /// Returns the sub keys and problems that were encountered.
    pub fn try_sub_keys(&self) -> (Vec<Key<'a>>, Vec<String>) {
        let mut offsets = Vec::new();
        let mut errors = Vec::new();
        let count = self.cell.u32(20).unwrap_or(0);
        let list = self.cell.u32(28).unwrap_or(u32::MAX);
        if count > 0 && list != u32::MAX {
            if let Err(e) = self.hive.sub_key_offsets(list, 0, &mut offsets) {
                errors.push(e);
            }
        }
        let mut keys = Vec::with_capacity(offsets.len());
        for offset in offsets {
            match self.hive.key(offset, &self.path) {
                Ok(key) => keys.push(key),
                Err(e) => errors.push(e),
            }
        }
        (keys, errors)
    }

    pub fn sub_keys(&self) -> Vec<Key<'a>> {
        self.try_sub_keys().0
    }

    pub fn sub_key(&self, name: &str) -> Option<Key<'a>> {
        self.sub_keys().into_iter().find(|k| same_name(&k.name, name))
    }

    /// Finds a key by the path relative to this key.
    pub fn find(&self, path: &str) -> Option<Key<'a>> {
        path.split('\\').filter(|s| !s.is_empty()).try_fold(self.clone(), |key, name| key.sub_key(name))
    }

    pub fn values(&self) -> Vec<RegValue<'a>> {
        let count = self.cell.u32(36).unwrap_or(0) as usize;
        let Ok(list) = self.hive.cell(self.cell.u32(40).unwrap_or(u32::MAX)) else { return Vec::new() };
        let read = |i: usize| -> R<RegValue<'a>> {
            let cell = self.hive.cell(list.u32(i * 4)?)?;
            if !cell.starts_with(b"vk") {
                return Err("unsupported value key signature".into());
            }
            let size = cell.u16(2)? as usize;
            let name_data = cell.at(20, size)?;
            let name = if cell.u16(16)? & 1 != 0 { cp1252(name_data) } else { utf16(name_data) };
            let data = self.value_data(cell);
            Ok(RegValue { name: name.trim_end_matches('\0').to_owned(), kind: cell.u32(12)?, data })
        };
        if count == 0 {
            return Vec::new();
        }
        (0..count.min(list.len() / 4)).filter_map(|i| read(i).ok()).collect()
    }

    /// Names of the values without their data.
    pub fn value_names(&self) -> Vec<String> {
        self.values().into_iter().map(|v| v.name).collect()
    }

    fn value_data(&self, cell: &'a [u8]) -> R<std::borrow::Cow<'a, [u8]>> {
        let size = cell.u32(4)?;
        let inline = size & 0x8000_0000 != 0;
        let size = (size & 0x7fff_ffff) as usize;
        if size == 0 {
            return Ok((&[][..]).into());
        }
        if inline {
            return Ok(cell.at(8, size).map_err(|_| "invalid inline value data size")?.into());
        }
        let data = self.hive.cell(cell.u32(8)?)?;
        if size > 16344 && data.starts_with(b"db") && self.hive.minor_version > 3 {
            let segments = data.u16(2)? as usize;
            let list = self.hive.cell(data.u32(4)?)?;
            let mut out = Vec::with_capacity(size);
            for i in 0..segments {
                let segment = self.hive.cell(list.u32(i * 4)?)?;
                let wanted = (size - out.len()).min(16344).min(segment.len());
                out.extend_from_slice(&segment[..wanted]);
            }
            return if out.len() == size { Ok(out.into()) } else { Err("incomplete value data".into()) };
        }
        Ok(data.get(..size).ok_or("value data size out of bounds")?.into())
    }

    /// Finds a value by name, ignoring case.
    pub fn value(&self, name: &str) -> Option<RegValue<'a>> {
        self.values().into_iter().find(|v| same_name(&v.name, name))
    }

    pub fn text(&self, name: &str) -> Option<String> {
        match self.value(name)?.object().ok()? {
            Object::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn integer(&self, name: &str) -> Option<i64> {
        match self.value(name)?.object().ok()? {
            Object::Integer(v) => Some(v),
            _ => None,
        }
    }
}

fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || (!a.is_ascii() && a.to_uppercase() == b.to_uppercase())
}

pub struct RegValue<'a> {
    pub name: String,
    pub kind: u32,
    data: R<std::borrow::Cow<'a, [u8]>>,
}

/// Value data converted to its natural type.
#[derive(Clone, Debug)]
pub enum Object {
    None,
    Text(String),
    Integer(i64),
    Strings(Vec<String>),
    Binary(Vec<u8>),
}

impl From<Object> for crate::value::Value {
    fn from(v: Object) -> Self {
        match v {
            Object::None => crate::value::Value::None,
            Object::Text(s) => s.into(),
            Object::Integer(v) => v.into(),
            Object::Strings(l) => l.into(),
            Object::Binary(b) => crate::value::Value::Bytes(b),
        }
    }
}

impl RegValue<'_> {
    /// Value data; empty when the value has no data.
    pub fn data(&self) -> R<&[u8]> {
        match &self.data {
            Ok(data) => Ok(data),
            Err(e) => Err(format!("unable to read data of value: {} with error: {}", self.name, e)),
        }
    }

    pub fn is_string(&self) -> bool {
        matches!(self.kind, 1 | 2 | 6)
    }
    pub fn is_integer(&self) -> bool {
        matches!(self.kind, 4 | 5 | 11)
    }

    pub fn type_name(&self) -> &'static str {
        const NAMES: [&str; 12] = [
            "REG_NONE",
            "REG_SZ",
            "REG_EXPAND_SZ",
            "REG_BINARY",
            "REG_DWORD_LE",
            "REG_DWORD_BE",
            "REG_LINK",
            "REG_MULTI_SZ",
            "REG_RESOURCE_LIST",
            "REG_FULL_RESOURCE_DESCRIPTOR",
            "REG_RESOURCE_REQUIREMENTS_LIST",
            "REG_QWORD",
        ];
        NAMES.get(self.kind as usize).copied().unwrap_or("UNKNOWN")
    }

    /// Text of a string value with data.
    pub fn text(&self) -> Option<String> {
        match self.object().ok()? {
            Object::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn object(&self) -> R<Object> {
        let data = self.data()?;
        let too_small = |_| format!("unable to read integer value: {}", self.name);
        Ok(match self.kind {
            1 | 2 | 6 if data.is_empty() => Object::None,
            1 | 2 | 6 => {
                if data.len() > 1 && data.len() % 2 != 0 && utf16_len(data) == data.len() - 1 {
                    return Err(format!("invalid string size of value: {}", self.name));
                }
                let data = data.strip_prefix(&[0xff, 0xfe]).unwrap_or(data);
                Object::Text(utf16(&data[..utf16_len(data)]))
            }
            4 => Object::Integer(data.i32(0).map_err(too_small)? as i64),
            5 => Object::Integer(data.i32be(0).map_err(too_small)? as i64),
            11 => Object::Integer(data.i64(0).map_err(too_small)?),
            REG_MULTI_SZ => {
                if data.len() < 2 {
                    return Err(format!("invalid multi string size of value: {}", self.name));
                }
                let mut strings = Vec::new();
                let mut rest = data;
                loop {
                    let size = utf16_len(rest);
                    // A string without end-of-string character is ignored.
                    if size == 0 || size + 2 > rest.len() {
                        break;
                    }
                    strings.push(utf16(&rest[..size]));
                    rest = &rest[size + 2..];
                }
                Object::Strings(strings)
            }
            _ if data.is_empty() => Object::None,
            _ => Object::Binary(data.to_vec()),
        })
    }
}
