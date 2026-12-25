//! Apple System Log (ASL), file system events and keychains of macOS.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::bytes::{ascii, hex, until_nul, utf8_backslash, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

/// Reads a string of an ASL record, which is stored in the offset if it is short.
fn read_asl_string(data: &[u8], offset: u64) -> std::result::Result<Option<String>, String> {
    if offset == 0 {
        return Ok(None);
    }
    if offset >> 63 != 0 {
        let size = (offset >> 56 & 0x0f) as usize;
        if offset >> 60 != 8 || size >= 8 {
            return Err(format!("unsupported inline string: 0x{:016x}", offset));
        }
        return Ok(Some(utf8_backslash(&offset.to_be_bytes()[1..1 + size])));
    }
    let offset = offset as usize;
    let text = data.at(offset + 6, data.u32be(offset + 2)? as usize)?;
    Ok(Some(utf8_backslash(until_nul(text))))
}

/// Parses a record and returns the offset of the next.
fn parse_asl_record(ctx: &Ctx, offset: usize) -> std::result::Result<usize, String> {
    const RECORD_SIZE: usize = 98;
    let record = ctx.data.at(offset, RECORD_SIZE)?;
    let extra_size = (record.u32be(2)? as usize + 6).checked_sub(RECORD_SIZE).filter(|size| size % 8 == 0);
    let extra_size = extra_size.ok_or("invalid record additional data size")?;
    // The record ends with the offset of the previous record.
    let extra = ctx.data.at(offset + RECORD_SIZE, extra_size.saturating_sub(8))?;
    let mut fields = BTreeMap::new();
    for field in extra.chunks_exact(16) {
        if let Some(name) = read_asl_string(ctx.data, field.u64be(0)?)? {
            fields.insert(name, read_asl_string(ctx.data, field.u64be(8)?)?);
        }
    }
    let fields = fields.iter().map(|(name, value)| format!("{}: {}", name, value.as_deref().unwrap_or("None")));
    let text = |position: usize| read_asl_string(ctx.data, record.u64be(position)?);
    let time = record.u64be(22)? as i128 * 1_000_000_000 + record.u32be(30)? as i128;
    let event = EventData::new("macos:asl:entry")
        .with("extra_information", fields.collect::<Vec<_>>().join(", "))
        .with("facility", text(82)?)
        .with("group_identifier", record.i32be(46)?)
        .with("hostname", text(66)?)
        .with("level", record.u16be(34)?)
        .with("message_body", text(90)?)
        .with("message_identifier", record.u64be(14)?)
        .with("process_identifier", record.u32be(38)?)
        .with("read_group_identifier", record.i32be(54)?)
        .with("read_user_identifier", record.i32be(50)?)
        .with("record_position", offset)
        .with("sender", text(74)?)
        .with("user_identifier", record.i32be(42)?)
        .with("written_time", Dt::posix_ns(time));
    ctx.emit("asl_log", event);
    Ok(record.u64be(6)? as usize)
}

pub fn parse_asl(ctx: &Ctx) -> Result<()> {
    let header = ctx.data.at(0, 80).map_err(|_| Error::WrongParser)?;
    let mut offset = header.u64be(16)? as usize;
    let mut last_offset = offset;
    let mut visited = HashSet::new();
    while offset != 0 && offset < ctx.data.len() {
        if !visited.insert(offset) {
            return Err(format!("record at offset: 0x{:08x} already parsed", offset).into());
        }
        last_offset = offset;
        offset = parse_asl_record(ctx, offset)?;
    }
    let is_dirty = last_offset != 0 && last_offset as u64 != header.u64be(36)?;
    let creation_time = Some(header.u64be(24)?).filter(|time| *time != 0);
    let event = EventData::new("macos:asl:file")
        .with("creation_time", creation_time.map(Dt::posix))
        .with("format_version", header.u32be(12)?)
        .with("is_dirty", is_dirty);
    ctx.emit("asl_log", event);
    Ok(())
}

/// Parses the disk log stream (DLS) files in "/.fseventsd".
pub fn parse_fseventsd(ctx: &Ctx) -> Result<()> {
    const HEADER_SIZE: usize = 12;
    let data = ctx.data;
    // The events only have the time of the compressed file.
    let time = ctx.entry.fs.container().and_then(|file| file.times.modification.clone());
    let mut page = 0;
    while page < data.len() {
        let has_node = match data.at(page, 4) {
            Ok(b"1SLD") => false,
            Ok(b"2SLD") => true,
            _ => return Err(format!("unsupported page header at offset: 0x{:08x}", page).into()),
        };
        let page_end = page + data.u32(page + 8)? as usize;
        let mut offset = page + HEADER_SIZE;
        while offset < page_end.min(data.len()) {
            let path = until_nul(data.tail(offset));
            let values = offset + path.len() + 1;
            let mut event = EventData::new("macos:fseventsd:record")
                .with("path", utf8_backslash(path))
                .with("event_identifier", data.u64(values)?)
                .with("flags", data.u32(values + 8)?)
                .with("file_entry_modification_time", time.clone());
            offset = values + 12;
            if has_node {
                event.set("node_identifier", data.u64(offset)?);
                offset += 8;
            }
            ctx.emit("fseventsd", event);
        }
        page = offset;
    }
    Ok(())
}

/// Column of a table of a keychain database.
struct Column {
    name: String,
    data_type: u32,
}

enum Attribute<'a> {
    Integer(u32),
    Data(&'a [u8]),
}

type Record<'a> = HashMap<&'a str, Attribute<'a>>;

/// Reads the value of an attribute, of which the offset is relative to the record and starts at 1.
fn read_attribute(record: &[u8], offset: u32, data_type: u32) -> std::result::Result<Option<Attribute<'_>>, String> {
    let Some(offset) = (offset as usize).checked_sub(1) else { return Ok(None) };
    Ok(match data_type {
        // String and binary data.
        0 | 6 => Some(Attribute::Data(record.at(offset + 4, record.u32be(offset)? as usize)?)),
        1 | 2 => Some(Attribute::Integer(record.u32be(offset)?)),
        // Date and time as text.
        5 => Some(Attribute::Data(until_nul(record.at(offset, 16)?))),
        _ => None,
    })
}

pub fn parse_keychain(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "mac_keychain";
    const SCHEMA_ATTRIBUTES: u32 = 2;
    const APPLICATION_PASSWORD: u32 = 0x8000_0000;
    const INTERNET_PASSWORD: u32 = 0x8000_0001;
    let data = ctx.data;
    if !matches!(data.u32be(4), Ok(0x0001_0000)) {
        return Err(Error::WrongParser);
    }
    let tables_offset = data.u32be(12)? as usize;
    let mut columns: HashMap<u32, Vec<Column>> = HashMap::new();
    for index in 0..data.u32be(tables_offset + 4)? as usize {
        let table = data.tail(tables_offset + data.u32be(tables_offset + 8 + index * 4)? as usize);
        let record_type = table.u32be(4)?;
        if !matches!(record_type, SCHEMA_ATTRIBUTES | APPLICATION_PASSWORD | INTERNET_PASSWORD) {
            continue;
        }
        for index in 0..table.u32be(24)? as usize {
            let offset = table.u32be(28 + index * 4)? as usize;
            if offset == 0 {
                continue;
            }
            let record = table.at(offset, table.u32be(offset)? as usize)?;
            if record_type == SCHEMA_ATTRIBUTES {
                let value = |index: usize, data_type| read_attribute(record, record.u32be(24 + index * 4)?, data_type);
                let (Some(Attribute::Integer(table)), Some(Attribute::Integer(identifier))) = (value(0, 2)?, value(1, 2)?)
                else {
                    continue;
                };
                // The identifier of attributes without a name consists of 4 characters.
                let name = match value(3, 0)? {
                    Some(Attribute::Data(name)) => ascii(name),
                    _ => ascii(&identifier.to_be_bytes()),
                };
                let data_type = if let Some(Attribute::Integer(data_type)) = value(5, 2)? { data_type } else { u32::MAX };
                columns.entry(table).or_default().push(Column { name, data_type });
                continue;
            }
            let columns = columns.get(&record_type).map_or(&[][..], |columns| columns);
            let mut attributes = Record::new();
            for (index, column) in columns.iter().enumerate() {
                let value = read_attribute(record, record.u32be(24 + index * 4)?, column.data_type)?;
                attributes.extend(value.map(|value| (column.name.as_str(), value)));
            }
            let key = record.at(24 + columns.len() * 4, record.u32be(16)? as usize)?;
            let Some(hash) = key.strip_prefix(b"ssgp") else {
                ctx.warn(NAME, format_args!("unsupported password record at offset: 0x{:08x}", offset));
                continue;
            };
            ctx.emit(NAME, read_password(&attributes, hash, record_type == INTERNET_PASSWORD));
        }
    }
    Ok(())
}

fn read_password(record: &Record, hash: &[u8], is_internet: bool) -> EventData {
    let mut is_corrupted = false;
    let mut text = |name: &str| match record.get(name)? {
        Attribute::Data(data) if !data.is_empty() => {
            is_corrupted |= std::str::from_utf8(data).is_err();
            Some(utf8_backslash(data))
        }
        _ => None,
    };
    let tag = |name: &str| match record.get(name)? {
        Attribute::Integer(value) if *value != 0 => Some(utf8_backslash(&value.to_be_bytes())),
        _ => None,
    };
    // Times are stored as "YYYYMMDDhhmmssZ".
    let time = |name: &str| {
        let Attribute::Data(text) = record.get(name)? else { return None };
        let number = |start: usize, size: usize| std::str::from_utf8(text.get(start..start + size)?).ok()?.parse::<u32>().ok();
        if text.get(14) != Some(&b'Z') {
            return None;
        }
        Dt::elements(number(0, 4)? as i32, number(4, 2)?, number(6, 2)?, number(8, 2)?, number(10, 2)?, number(12, 2)?)
    };
    let mut event = EventData::new(if is_internet { "macos:keychain:internet" } else { "macos:keychain:application" });
    event
        .set("account_name", text("acct"))
        .set("comments", tag("crtr"))
        .set("creation_time", time("cdat"))
        .set("entry_name", text("PrintName"))
        .set("modification_time", time("mdat"))
        .set("ssgp_hash", hex(hash))
        .set("text_description", text("desc"));
    if is_internet {
        let protocol = tag("ptcl").unwrap_or_else(|| "\0\0\0\0".to_owned());
        event
            .set("protocol", if protocol == "htps" { "https".to_owned() } else { protocol })
            .set("type_protocol", text("atyp"))
            .set("where", text("srvr"));
    }
    event.corrupted = is_corrupted && !is_internet;
    event
}
