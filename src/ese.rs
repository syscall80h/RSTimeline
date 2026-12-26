//! Extensible Storage Engine (ESE) databases.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;

use crate::bytes::{cp1252, guid, utf16, Bytes};
use crate::compression::lzxpress;
use crate::value::Value;

type Result<T> = std::result::Result<T, String>;

const CATALOG_PAGE: u32 = 4;
const CATALOG_BACKUP_PAGE: u32 = 24;
const MAXIMUM_DEPTH: usize = 16;

const PAGE_IS_LEAF: u32 = 2;
const PAGE_IS_EMPTY: u32 = 8;

/// The upper bits of the number of tags are reserved in recent format revisions.
const NUMBER_OF_TAGS_MASK: u16 = 0x0fff;

const TAG_IS_DELETED: u16 = 2;
const TAG_HAS_COMMON_KEY: u16 = 4;

const VALUE_IS_COMPRESSED: u8 = 2;
const VALUE_IS_LONG: u8 = 4;
const VALUE_IS_MULTIPLE: u8 = 8;

const COLUMN_BOOLEAN: u32 = 1;
const COLUMN_TEXT: u32 = 10;
const COLUMN_LARGE_TEXT: u32 = 12;

struct Column {
    name: String,
    identifier: u32,
    kind: u32,
    codepage: u32,
    size: usize,
    /// Offset of a column with a fixed size.
    offset: usize,
}

pub struct Table<'a> {
    pub name: String,
    root: u32,
    long_values_root: u32,
    template: String,
    columns: Vec<Column>,
    long_values: OnceLock<Vec<(Vec<u8>, &'a [u8])>>,
}

pub struct Database<'a> {
    data: &'a [u8],
    page_size: usize,
    /// Pages of 16 KiB and more use the extended format since Windows 7.
    is_extended: bool,
    pub tables: Vec<Table<'a>>,
}

#[derive(Clone, Copy)]
pub struct Record<'d, 'a> {
    database: &'d Database<'a>,
    table: &'d Table<'a>,
    data: &'a [u8],
}

impl<'a> Database<'a> {
    pub fn open(data: &'a [u8]) -> Result<Database<'a>> {
        let page_size = data.u32(236)? as usize;
        if !page_size.is_power_of_two() || !(2048..=32768).contains(&page_size) {
            return Err(format!("unsupported page size: {}", page_size));
        }
        let is_extended = data.u32(232)? >= 0x11 && page_size >= 16384;
        let mut database = Database { data, page_size, is_extended, tables: Vec::new() };
        database.tables = match database.read_catalog(CATALOG_PAGE) {
            Ok(tables) if !tables.is_empty() => tables,
            _ => database.read_catalog(CATALOG_BACKUP_PAGE)?,
        };
        Ok(database)
    }

    pub fn table(&self, name: &str) -> Option<&Table<'a>> {
        self.tables.iter().find(|t| t.name == name)
    }

    /// Reads the records of a table, that can be missing.
    pub fn records(&self, table: &str) -> impl Iterator<Item = Record<'_, 'a>> {
        self.table(table).into_iter().flat_map(move |table| {
            self.leaf_values(table.root).into_iter().map(move |data| Record { database: self, table, data })
        })
    }

    fn leaf_values(&self, root: u32) -> Vec<&'a [u8]> {
        let mut values = Vec::new();
        // Pages that cannot be read are skipped.
        self.walk(root, 0, &mut HashSet::new(), &mut |_, _, data| values.push(data));
        values
    }

    /// Calls `visit` with the common key, local key and data of the values of the leaf pages.
    /// Every page is read once, as those of a corrupt database can refer to each other.
    fn walk(
        &self,
        page: u32,
        depth: usize,
        visited: &mut HashSet<u32>,
        visit: &mut dyn FnMut(&'a [u8], &'a [u8], &'a [u8]),
    ) {
        if !visited.insert(page) {
            return;
        }
        let Ok(page) = self.data.at((page as usize + 1) * self.page_size, self.page_size) else { return };
        let header_size = if self.is_extended { 80 } else { 40 };
        let mask = if self.is_extended { 0x7fff } else { 0x1fff };
        let (Ok(number_of_tags), Ok(page_flags)) = (page.u16(34), page.u32(36)) else { return };
        if page_flags & PAGE_IS_EMPTY != 0 || depth > MAXIMUM_DEPTH {
            return;
        }
        let value = |index: usize| -> Option<(&'a [u8], u16)> {
            let tag = self.page_size.checked_sub((index + 1) * 4)?;
            let (size, offset) = (page.u16(tag).ok()?, page.u16(tag + 2).ok()?);
            let data = page.at(header_size + (offset & mask) as usize, (size & mask) as usize).ok()?;
            let flags = if self.is_extended { data.u16(0).unwrap_or(0) } else { offset };
            Some((data, flags >> 13))
        };
        let common_key = value(0).map_or(&[][..], |v| v.0);
        for (data, flags) in (1..(number_of_tags & NUMBER_OF_TAGS_MASK) as usize).filter_map(value) {
            if flags & TAG_IS_DELETED != 0 {
                continue;
            }
            let mut offset = 0;
            let mut size = || {
                offset += 2;
                data.u16(offset - 2).map(|size| (size & 0x1fff) as usize)
            };
            let common_size = if flags & TAG_HAS_COMMON_KEY != 0 { size() } else { Ok(0) };
            let (Ok(common_size), Ok(key_size)) = (common_size, size()) else { continue };
            let (Ok(common_key), Ok(key)) = (common_key.at(0, common_size), data.at(offset, key_size)) else { continue };
            let data = &data[offset + key_size..];
            if page_flags & PAGE_IS_LEAF != 0 {
                visit(common_key, key, data);
            } else if let Ok(child) = data.u32(0) {
                self.walk(child, depth + 1, visited, visit);
            }
        }
    }

    fn read_catalog(&self, root: u32) -> Result<Vec<Table<'a>>> {
        let mut tables: Vec<Table> = Vec::new();
        for d in self.leaf_values(root) {
            let last_variable = d.byte(1)?;
            let variable_offset = d.u16(2)? as usize;
            let variable = |identifier: u8| -> Option<String> {
                let end = |identifier: u8| match identifier {
                    0..=127 => Some(0),
                    _ => Some((d.u16(variable_offset + (identifier as usize - 128) * 2).ok()? & 0x7fff) as usize),
                };
                if identifier > last_variable {
                    return None;
                }
                let start = variable_offset + (last_variable as usize - 127) * 2;
                let (from, to) = (end(identifier - 1)?, end(identifier)?);
                Some(cp1252(d.get(start + from..start + to)?))
            };
            let Some(name) = variable(128) else { continue };
            let (kind, identifier, value) = (d.u16(8)?, d.u32(10)?, d.u32(14)?);
            if kind == 1 {
                tables.push(Table {
                    name,
                    root: value,
                    long_values_root: 0,
                    template: variable(130).unwrap_or_default(),
                    columns: Vec::new(),
                    long_values: OnceLock::new(),
                });
                continue;
            }
            let Some(table) = tables.last_mut() else { continue };
            if kind == 4 {
                table.long_values_root = value;
            } else if kind == 2 {
                let offset = table.columns.last().map_or(4, |c| c.offset + c.size);
                let size = if identifier <= 127 { d.u32(18)? as usize } else { 0 };
                table.columns.push(Column { name, identifier, kind: value, codepage: d.u32(26)?, size, offset });
            }
        }
        Ok(tables)
    }

    /// Reads a value that is stored in segments outside of the record.
    fn long_value(&self, table: &Table<'a>, identifier: &[u8]) -> Vec<u8> {
        let values = table.long_values.get_or_init(|| {
            let mut values = Vec::new();
            if table.long_values_root != 0 {
                self.walk(table.long_values_root, 0, &mut HashSet::new(), &mut |common, key, data| {
                    values.push(([common, key].concat(), data))
                });
            }
            values
        });
        let prefix: Vec<u8> = identifier.iter().rev().copied().collect();
        let first = values.partition_point(|v| v.0 < prefix);
        let mut out = Vec::new();
        for (key, data) in values[first..].iter().take_while(|v| v.0.starts_with(&prefix)) {
            if key.len() == prefix.len() + 4 {
                out.extend_from_slice(data);
            }
        }
        out
    }
}

/// Decompresses a value, that starts with the compression type.
fn decompress(data: &[u8]) -> Option<Vec<u8>> {
    match data.first()? >> 3 {
        1 | 2 => {
            let mut out = Vec::with_capacity(data.len() * 8 / 7);
            let (mut bits, mut available) = (0u32, 0);
            for byte in &data[1..] {
                bits |= (*byte as u32) << available;
                available += 8;
                while available >= 7 {
                    out.push((bits & 0x7f) as u8);
                    bits >>= 7;
                    available -= 7;
                }
            }
            Some(out)
        }
        3 => lzxpress(data.get(3..)?, data.u16(1).ok()? as usize),
        _ => None,
    }
}

impl<'a> Record<'_, 'a> {
    /// Finds the data and flags of a value.
    fn find(&self, column: &Column) -> Option<(&'a [u8], u8)> {
        let d = self.data;
        let (last_fixed, last_variable) = (d.byte(0).ok()? as u32, d.byte(1).ok()? as u32);
        if column.identifier <= 127 {
            let data = d.at(column.offset, column.size).ok()?;
            return (column.identifier <= last_fixed).then_some((data, 0));
        }
        let table = d.u16(2).ok()? as usize;
        let variable_end = |identifier: u32| match identifier {
            0..=127 => Some(0),
            _ => d.u16(table + (identifier as usize - 128) * 2).ok(),
        };
        let start = table + last_variable.saturating_sub(127) as usize * 2;
        if column.identifier <= 255 {
            if column.identifier > last_variable {
                return None;
            }
            let (from, to) = (variable_end(column.identifier - 1)?, variable_end(column.identifier)?);
            if to & 0x8000 != 0 {
                return None;
            }
            return Some((d.get(start + (from & 0x7fff) as usize..start + to as usize)?, 0));
        }
        let tagged = d.tail(start + (variable_end(last_variable)? & 0x7fff) as usize);
        let mask = if self.database.is_extended { 0x7fff } else { 0x3fff };
        let table_size = (tagged.u16(2).ok()? & 0x3fff) as usize;
        for entry in (0..table_size).step_by(4) {
            if tagged.u16(entry).ok()? as u32 != column.identifier {
                continue;
            }
            let offset = tagged.u16(entry + 2).ok()?;
            let end = match entry + 4 {
                next if next < table_size => (tagged.u16(next + 2).ok()? & mask) as usize,
                _ => tagged.len(),
            };
            let data = tagged.get((offset & mask) as usize..end)?;
            if self.database.is_extended || offset & 0x4000 != 0 {
                return data.split_first().map(|(flags, data)| (data, *flags));
            }
            return Some((data, 0));
        }
        None
    }

    /// Columns of the table, that can be based on another table.
    fn columns(&self) -> impl Iterator<Item = &Column> + use<'_, 'a> {
        let template = self.database.table(&self.table.template).filter(|_| !self.table.template.is_empty());
        template.into_iter().flat_map(|t| &t.columns).chain(&self.table.columns)
    }

    /// Reads the data of a value and if it is compressed.
    fn read(&self, column: &Column) -> Option<(Cow<'a, [u8]>, bool)> {
        let (data, flags) = self.find(column)?;
        if data.is_empty() || flags & VALUE_IS_MULTIPLE != 0 {
            return None;
        }
        let mut data = Cow::Borrowed(data);
        if flags & VALUE_IS_LONG != 0 {
            data = Cow::Owned(self.database.long_value(self.table, &data));
        }
        Some((data, flags & VALUE_IS_COMPRESSED != 0))
    }

    pub fn bytes(&self, name: &str) -> Option<Cow<'a, [u8]>> {
        let (data, is_compressed) = self.read(self.columns().find(|c| c.name == name)?)?;
        if is_compressed {
            return decompress(&data).map(Cow::Owned);
        }
        Some(data)
    }

    pub fn value(&self, name: &str) -> Value {
        self.columns().find(|c| c.name == name).map_or(Value::None, |c| self.column_value(c))
    }

    pub fn values(&self) -> Vec<Value> {
        self.columns().map(|c| self.column_value(c)).collect()
    }

    fn column_value(&self, column: &Column) -> Value {
        let Some((data, is_compressed)) = self.read(column) else { return Value::None };
        match (column.kind, data.len()) {
            (COLUMN_BOOLEAN, 1) => (data[0] != 0).into(),
            (2, 1) => data[0].into(),
            (3, 2) => data.i16(0).unwrap().into(),
            (17, 2) => data.u16(0).unwrap().into(),
            (4, 4) => data.i32(0).unwrap().into(),
            (14, 4) => data.u32(0).unwrap().into(),
            (5 | 15, 8) => data.i64(0).unwrap().into(),
            (6, 4) => (data.f32(0).unwrap() as f64).into(),
            (7, 8) => data.f64(0).unwrap().into(),
            (8, 8) => data.u64(0).unwrap().into(),
            (16, 16) => guid(&data).into(),
            (COLUMN_TEXT | COLUMN_LARGE_TEXT, _) => {
                // Seven bit compression stores characters instead of UTF-16.
                let is_seven_bit = is_compressed && data[0] >> 3 != 3;
                let is_unicode = column.codepage == 1200 && !is_seven_bit;
                let data = if is_compressed { decompress(&data).unwrap_or_default() } else { data.into_owned() };
                let text = if is_unicode { utf16(&data) } else { cp1252(&data) };
                text.trim_end_matches('\0').into()
            }
            _ => Value::Bytes(if is_compressed { decompress(&data).unwrap_or_default() } else { data.into_owned() }),
        }
    }

    pub fn text(&self, name: &str) -> Option<String> {
        match self.value(name) {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn integer(&self, name: &str) -> Option<i64> {
        self.value(name).as_i64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE_SIZE: usize = 4096;

    /// Writes a page of which the values have an empty key.
    fn write_page(data: &mut [u8], page: usize, flags: u32, values: &[&[u8]]) {
        let page = &mut data[(page + 1) * PAGE_SIZE..][..PAGE_SIZE];
        // The upper bits contain the number of reserved tags.
        page[34..36].copy_from_slice(&(0x1000 | (values.len() as u16 + 1)).to_le_bytes());
        page[36..40].copy_from_slice(&flags.to_le_bytes());
        let mut offset = 0;
        for (index, value) in values.iter().enumerate() {
            let tag = PAGE_SIZE - (index + 2) * 4;
            page[tag..tag + 2].copy_from_slice(&(value.len() as u16 + 2).to_le_bytes());
            page[tag + 2..tag + 4].copy_from_slice(&(offset as u16).to_le_bytes());
            page[40 + offset + 2..][..value.len()].copy_from_slice(value);
            offset += value.len() + 2;
        }
    }

    #[test]
    fn reserved_tags_and_cycles() {
        let mut data = vec![0; 5 * PAGE_SIZE];
        // The second and third child refer to the page itself and to a page that was read.
        let children = [2u32, 1, 2].map(u32::to_le_bytes);
        write_page(&mut data, 1, 0, &[&children[0], &children[1], &children[2]]);
        write_page(&mut data, 2, PAGE_IS_LEAF, &[b"first", b"second"]);
        let database = Database { data: &data, page_size: PAGE_SIZE, is_extended: false, tables: Vec::new() };
        assert_eq!(database.leaf_values(1), [&b"first"[..], b"second"]);
    }
}
