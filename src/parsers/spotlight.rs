//! Spotlight store databases of macOS and iOS.

use std::collections::{HashMap, HashSet};

use crate::bytes::{until_nul, utf8_backslash, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

const NAME: &str = "spotlight_storedb";
const BLOCK_SIZE: usize = 4096;

/// Type of a metadata attribute.
struct AttributeType {
    name: String,
    value_type: u8,
    property_type: u8,
}

/// Tables that are shared by the metadata items.
#[derive(Default)]
struct Tables {
    types: HashMap<usize, AttributeType>,
    values: HashMap<usize, String>,
    lists: HashMap<usize, Vec<String>>,
    localized_strings: HashMap<usize, Vec<String>>,
}

/// Reads an integer of which the number of leading 1 bits is the number of additional bytes.
fn read_integer(data: &[u8], offset: &mut usize) -> std::result::Result<u64, String> {
    let first = data.byte(*offset)?;
    let size = first.leading_ones() as usize;
    let value = if size > 4 { 0 } else { (first & (0xff_u16 >> size) as u8) as u64 };
    let rest = data.at(*offset + 1, size)?;
    *offset += 1 + size;
    Ok(rest.iter().fold(value, |value, byte| value << 8 | *byte as u64))
}

/// Reads a list of offsets in the table with values.
fn read_index_list(
    data: &[u8],
    offset: &mut usize,
    values: &HashMap<usize, String>,
) -> std::result::Result<Vec<String>, String> {
    let size = read_integer(data, offset)? as usize;
    let list = data.at(*offset, size)?;
    *offset += size;
    // The list is aligned to its end.
    let indexes = list[size % 4..].chunks_exact(4).map(|index| u32::from_le_bytes(index.try_into().unwrap()) as usize);
    Ok(indexes.map(|index| values.get(&index).cloned().unwrap_or_default()).collect())
}

impl Tables {
    /// Reads an item of a table, `data` starts after the index of the item.
    fn read_item(&mut self, table: usize, index: usize, data: &[u8]) -> std::result::Result<usize, String> {
        match table {
            1 => {
                let name = until_nul(data.tail(2));
                let attribute =
                    AttributeType { name: utf8_backslash(name), value_type: data.byte(0)?, property_type: data.byte(1)? };
                self.types.insert(index, attribute);
                Ok(name.len() + 3)
            }
            2 => {
                let name = until_nul(data);
                self.values.insert(index, utf8_backslash(name));
                Ok(name.len() + 1)
            }
            _ => {
                let mut offset = 0;
                let list = read_index_list(data, &mut offset, &self.values)?;
                let lists = if table == 4 { &mut self.lists } else { &mut self.localized_strings };
                lists.insert(index, list);
                Ok(offset)
            }
        }
    }

    /// Reads a table from the pages in the database.
    fn read_pages(&mut self, table: usize, data: &[u8], mut block: usize) -> std::result::Result<(), String> {
        let mut visited = HashSet::new();
        while block != 0 {
            if !visited.insert(block) {
                return Err(format!("property page block number: {} already visited", block));
            }
            let page = data.tail(block * BLOCK_SIZE);
            if !page.starts_with(b"2pbd") {
                return Err(format!("unsupported property page block number: {}", block));
            }
            let used_size = page.u32(8)? as usize;
            let page = page.at(0, used_size)?;
            // The header is followed by the number of the next block.
            let mut offset = 32;
            while offset + 4 <= used_size {
                offset += 4 + self.read_item(table, page.u32(offset)? as usize, page.tail(offset + 4))?;
            }
            block = page.u32(20)? as usize;
        }
        Ok(())
    }

    /// Reads a table from the files next to the database.
    fn read_streams_map(&mut self, table: usize, ctx: &Ctx) -> std::result::Result<(), String> {
        let read_file = |suffix: &str| {
            let name = format!("dbStr-{}.map.{}", table, suffix);
            let file = ctx.entry.sibling(&name).ok_or_else(|| format!("missing file: {}", name))?;
            file.read().map_err(|error| format!("unable to read file: {} with error: {}", name, error))
        };
        let (header, offsets, data) = (read_file("header")?, read_file("offsets")?, read_file("data")?);
        let data_size = header.u32(20)? as usize;
        let count = header.u32(28)? as usize;
        let data = &data[..data_size.min(data.len())];
        let offsets = offsets.at(0, count * 4)?.chunks_exact(4).map(|offset| u32::from_le_bytes(offset.try_into().unwrap()));
        let offsets: Vec<usize> = offsets.map(|offset| offset as usize).chain([data.len()]).collect();
        for (index, range) in offsets.windows(2).enumerate().skip(1) {
            let Some(item) = data.get(range[0]..range[1]) else { continue };
            let mut offset = 0;
            let Ok(size) = read_integer(item, &mut offset) else { continue };
            if table > 2 || offset + size as usize == item.len() {
                self.read_item(table, index, &item[offset..])?;
            }
        }
        Ok(())
    }

    /// Reads the value of an attribute, `None` if the attribute is not used by an event.
    fn read_value(
        &self,
        attribute: &AttributeType,
        data: &[u8],
        offset: &mut usize,
    ) -> std::result::Result<Option<Vec<Value>>, String> {
        let is_list = attribute.property_type & 2 != 0;
        let first_language = |text: &str| text.split("\x16\x02").next().unwrap_or("").to_owned();
        let mut skip = |size: usize| {
            let size = if is_list { read_integer(data, offset)? as usize } else { size };
            let value = data.at(*offset, size)?;
            *offset += size;
            Ok::<_, String>(value)
        };
        Ok(match attribute.value_type {
            _ if attribute.name == "kMDStoreAccumulatedSizes" => {
                *offset = data.len();
                None
            }
            7 if is_list => {
                skip(0)?;
                None
            }
            0 | 2 | 6 | 7 => {
                read_integer(data, offset)?;
                None
            }
            8 => {
                skip(1)?;
                None
            }
            9 => {
                skip(4)?;
                None
            }
            10 | 12 => {
                let values = skip(8)?.chunks_exact(8).map(|value| f64::from_le_bytes(value.try_into().unwrap()).into());
                Some(values.collect())
            }
            11 => {
                let size = read_integer(data, offset)? as usize;
                let text = data.at(*offset, size)?;
                *offset += size;
                let text = text.strip_suffix(b"\0").unwrap_or(text);
                let mut texts = text.split(|byte| *byte == 0).map(utf8_backslash);
                match attribute.property_type & 3 {
                    3 => texts.next().map(|text| vec![first_language(&text).into()]),
                    2 => Some(vec![texts.collect::<Vec<_>>().into()]),
                    _ => texts.next().map(|text| vec![text.into()]),
                }
            }
            14 => {
                let size = read_integer(data, offset)? as usize;
                data.at(*offset, size)?;
                *offset += size;
                None
            }
            15 => {
                let index = read_integer(data, offset)? as usize;
                let unknown = || "(null)".to_owned();
                Some(vec![match attribute.property_type & 3 {
                    3 => {
                        let text = self.localized_strings.get(&index).and_then(|list| list.first());
                        text.map_or_else(unknown, |text| first_language(text)).into()
                    }
                    2 => self.lists.get(&index).cloned().unwrap_or_default().into(),
                    _ => self.values.get(&index).cloned().unwrap_or_else(unknown).into(),
                }])
            }
            _ => None,
        })
    }

    /// Reads a metadata item, `data` starts after the size of the item.
    fn read_metadata_item(&self, data: &[u8]) -> std::result::Result<EventData, String> {
        let mut offset = 0;
        let identifier = read_integer(data, &mut offset)?;
        // Skips the flags and the identifier of the item.
        offset += 1;
        read_integer(data, &mut offset)?;
        let parent_identifier = read_integer(data, &mut offset)?;
        let update_time = read_integer(data, &mut offset)?;

        let mut attributes: HashMap<&str, Vec<Value>> = HashMap::new();
        let mut index = 0;
        while offset < data.len() {
            index += read_integer(data, &mut offset)? as usize;
            let attribute = self.types.get(&index).ok_or_else(|| format!("missing metadata type: {}", index))?;
            if let Some(value) = self.read_value(attribute, data, &mut offset)? {
                attributes.insert(&attribute.name, value);
            }
        }

        let value = |name: &str| attributes.get(name).and_then(|values| values.first()).cloned().unwrap_or(Value::None);
        let times = |name: &str| {
            let values = attributes.get(name).map_or(&[][..], |values| values).iter();
            let times = values.filter_map(|value| if let Value::Float(time) = value { Some(*time) } else { None });
            times.collect::<Vec<f64>>()
        };
        let time = |name: &str| times(name).first().filter(|time| **time != 0.0).map(|time| Dt::cocoa(*time));
        let snapshot_times = ["_kTimeMachineOldestSnapshot", "_kTimeMachineNewestSnapshot"].into_iter().filter_map(time);
        let snapshot_times: Vec<Dt> = snapshot_times.collect();
        let mut used_times: Vec<Dt> = times("kMDItemUsedDates").into_iter().map(Dt::cocoa).collect();
        used_times.extend(time("kMDItemLastUsedDate"));

        let mut event = EventData::new("spotlight:metadata_item");
        if identifier > 1 {
            event.set("file_system_identifier", identifier).set("parent_file_system_identifier", parent_identifier);
        }
        event
            .set("added_time", time("kMDItemDateAdded"))
            .set("attribute_change_time", time("kMDItemAttributeChangeDate"))
            .set("content_creation_time", time("kMDItemContentCreationDate"))
            .set("content_modification_time", time("kMDItemContentModificationDate"))
            .set("content_type", value("kMDItemContentType"))
            .set("creation_time", time("_kMDItemCreationDate"))
            .set("downloaded_time", time("kMDItemDownloadedDate"))
            .set("filename", value("_kMDItemFileName"))
            .set("kind", value("kMDItemKind"))
            .set("modification_time", time("_kMDItemContentChangeDate"))
            .set("purchase_time", time("kMDItemAppStorePurchaseDate"))
            .set("update_time", Some(update_time).filter(|time| *time != 0).map(Dt::posix_us));
        if !snapshot_times.is_empty() {
            event.set("snapshot_times", snapshot_times);
        }
        if !used_times.is_empty() {
            event.set("used_times", used_times);
        }
        Ok(event)
    }
}

/// Decompresses the LZ4 blocks of a page, where each block depends on the previous.
fn decompress_lz4(data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut output: Vec<u8> = Vec::new();
    let mut last = 0;
    let mut offset = 0;
    loop {
        let size = data.u32(offset + 4).unwrap_or(0) as usize;
        let start = output.len();
        match data.at(offset, 4)? {
            b"bv41" => {
                let compressed = data.at(offset + 12, data.u32(offset + 8)? as usize)?;
                let block = lz4_flex::block::decompress_with_dict(compressed, size, &output[last..]);
                output.extend(block.map_err(|error| error.to_string())?);
                offset += 12 + compressed.len();
            }
            b"bv4-" => {
                output.extend(data.at(offset + 8, size)?);
                offset += 8 + size;
            }
            b"bv4$" => return Ok(output),
            _ => return Err("unsupported LZ4 block signature".to_owned()),
        }
        last = start;
    }
}

fn parse_record_page(ctx: &Ctx, tables: &Tables, offset: usize) -> std::result::Result<(), String> {
    let page = ctx.data.at(offset, ctx.data.u32(offset + 4)? as usize)?;
    let page_type = page.u32(12)?;
    if !page.starts_with(b"2pbd") || !matches!(page_type, 0x9 | 0x1009 | 0x5009) {
        return Err(format!("unsupported page type: 0x{:08x}", page_type));
    }
    let content = page.tail(20);
    let content: std::borrow::Cow<[u8]> = match page.u32(16)? {
        0 => content.into(),
        _ if page_type & 0x1000 != 0 && (content.starts_with(b"bv41") || content.starts_with(b"bv4-")) => {
            decompress_lz4(content)?.into()
        }
        _ if content.first() == Some(&0x78) => crate::compression::zlib(content).map_err(|error| error.to_string())?.into(),
        _ => return Err("unsupported compression type".to_owned()),
    };
    let mut offset = 0;
    while offset < content.len() {
        let size = content.u32(offset)? as usize;
        match tables.read_metadata_item(content.at(offset + 4, size)?) {
            Ok(event) => ctx.emit(NAME, event),
            Err(error) => ctx.warn(NAME, format_args!("unable to parse metadata item with error: {}", error)),
        }
        offset += 4 + size;
    }
    Ok(())
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let data = ctx.data;
    let header = data.at(0, 580).map_err(|_| Error::WrongParser)?;
    let mut tables = Tables::default();
    // The table with number 3 is not used.
    for (table, position) in [(1, 48), (2, 52), (4, 60), (5, 64)] {
        match header.u32(position)? {
            0 => tables.read_streams_map(table, ctx)?,
            block => tables.read_pages(table, data, block as usize)?,
        }
    }
    let mut offset = header.u32(36)? as usize;
    let end = offset + header.u32(40)? as usize;
    while offset < end {
        let page_size = data.u32(offset + 4)? as usize;
        if !matches!(data.at(offset, 4)?, b"1mbd" | b"2mbd") || page_size < 20 {
            return Err(format!("unsupported map page at offset: 0x{:08x}", offset).into());
        }
        for index in 0..data.u32(offset + 8)? as usize {
            let block = data.u32(offset + 20 + index * 16 + 8)? as usize;
            if let Err(error) = parse_record_page(ctx, &tables, block * BLOCK_SIZE) {
                ctx.warn(NAME, format_args!("unable to parse record page: {} with error: {}", block, error));
            }
        }
        offset += page_size;
    }
    Ok(())
}
