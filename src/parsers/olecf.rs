//! OLE compound files: automatic destinations jump lists and document properties.

use super::{distributed_link_tracking, lnk};
use crate::bytes::{cp1252z, guid, utf16z, Bytes};
use crate::cfb::{CompoundFile, Item};
use crate::datetime::Dt;
use crate::engine::{display_name, Ctx, Error, Result};
use crate::value::{intern, write_py_bytes_repr, EventData, Value};

pub const PLUGINS: &[&str] =
    &["olecf_automatic_destinations", "olecf_default", "olecf_document_summary", "olecf_summary"];

const DOCUMENT_SUMMARY: &[(u32, &str)] = &[
    (1, "codepage"),
    (2, "category"),
    (3, "presentation_format"),
    (4, "number_of_bytes"),
    (5, "number_of_lines"),
    (6, "number_of_paragraphs"),
    (7, "number_of_slides"),
    (8, "number_of_notes"),
    (9, "number_of_hidden_slides"),
    (10, "number_of_clips"),
    (11, "scale"),
    (13, "document_parts"),
    (14, "manager"),
    (15, "company"),
    (16, "links_up_to_date"),
    (17, "number_of_characters_with_white_space"),
    (19, "shared_document"),
    (23, "application_version"),
    (26, "content_type"),
    (27, "content_status"),
    (28, "language"),
    (29, "document_version"),
];

const SUMMARY: &[(u32, &str)] = &[
    (1, "codepage"),
    (2, "title"),
    (3, "subject"),
    (4, "author"),
    (5, "keywords"),
    (6, "comments"),
    (7, "template"),
    (8, "last_saved_by"),
    (9, "revision_number"),
    (10, "edit_duration"),
    (11, "last_printed_time"),
    (12, "creation_time"),
    (13, "last_save_time"),
    (14, "number_of_pages"),
    (15, "number_of_words"),
    (16, "number_of_characters"),
    (18, "application"),
    (19, "security_flags"),
];

fn creation_time(item: &Item) -> Option<Dt> {
    (!matches!(item.creation_time, 0 | u64::MAX)).then(|| Dt::filetime(item.creation_time))
}

fn modification_time(item: &Item) -> Option<Dt> {
    (item.modification_time != 0).then(|| Dt::filetime(item.modification_time))
}

fn parse_item(ctx: &Ctx, item: &Item) {
    ctx.emit(
        "olecf/olecf_default",
        EventData::new("olecf:item")
            .with("creation_time", creation_time(item))
            .with("modification_time", modification_time(item))
            .with("name", &item.name)
            .with("size", item.size),
    );
    item.children.iter().for_each(|child| parse_item(ctx, child));
}

/// Reads a property value at `offset`.
fn property_value(d: &[u8], offset: usize) -> Result<Value> {
    let data = offset + 4;
    let bytes = |offset, size| -> Result<Value> {
        let mut text = String::new();
        write_py_bytes_repr(d.at(offset, size)?, &mut text);
        Ok(text.into())
    };
    Ok(match d.u32(offset)? {
        2 => d.i16(data)?.into(),
        3 => d.i32(data)?.into(),
        11 => (d.byte(data)? != 0).into(),
        30 => cp1252z(d.at(data + 4, d.u32(data)? as usize)?).into(),
        31 => utf16z(d.at(data + 4, d.u32(data)? as usize * 2)?).into(),
        64 => match d.u64(data)? {
            0 => Value::None,
            filetime => Dt::filetime(filetime).into(),
        },
        16 | 17 => bytes(data, 1)?,
        18 => bytes(data, 2)?,
        4 | 10 | 19 | 22 | 23 => bytes(data, 4)?,
        5 | 6 | 7 | 20 | 21 => bytes(data, 8)?,
        14 | 72 => bytes(data, 16)?,
        // Arrays of variants are read as if their number of elements was a size, as Plaso does.
        0 | 1 | 8 | 9 | 12 | 13 | 24..=29 | 65..=71 | 73 | 0x100c => match d.u32(data)? as usize {
            0 => Value::None,
            size => bytes(data + 4, size)?,
        },
        _ => Value::None,
    })
}

fn parse_properties(ctx: &Ctx, file: &CompoundFile, stream: &str) -> Result<()> {
    let (chain, data_type, identifier, names) = if stream == "\x05SummaryInformation" {
        ("olecf/olecf_summary", "olecf:summary_info", "f29f85e0-4ff9-1068-ab91-08002b27b3d9", SUMMARY)
    } else {
        (
            "olecf/olecf_document_summary",
            "olecf:document_summary_info",
            "d5cdd502-2e9c-101b-9397-08002b2cf9ae",
            DOCUMENT_SUMMARY,
        )
    };
    let Some(item) = file.root.children.iter().find(|i| i.name == stream) else { return Ok(()) };
    let mut event = EventData::new(data_type)
        .with("item_creation_time", creation_time(&file.root))
        .with("item_modification_time", modification_time(&file.root));
    let data = file.read(item);
    let mut seen = Vec::new();
    for section in 0..data.u32(24)? as usize {
        let header = data.at(28 + section * 20, 20)?;
        if guid(header) != identifier {
            continue;
        }
        let section = data.tail(header.u32(16)? as usize);
        for index in 0..section.u32(4)? as usize {
            let entry = section.at(8 + index * 8, 8)?;
            let property = entry.u32(0)?;
            if seen.contains(&property) {
                continue;
            }
            seen.push(property);
            let value = property_value(section, entry.u32(4)? as usize)?;
            match names.iter().find(|n| n.0 == property) {
                Some((_, "application_version")) => {
                    let version = value.as_i64().ok_or_else(|| Error::Failure("unsupported version".into()))?;
                    event.set("application_version", format!("{}.{}", version >> 16, version & 0xffff));
                }
                Some((_, name)) => drop(event.set(name, value)),
                None => drop(event.set(intern(&format!("0x{:04}", property)), value)),
            }
        }
    }
    ctx.emit(chain, event);
    Ok(())
}

fn parse_destination_list(ctx: &Ctx, d: &[u8]) -> Result<()> {
    const CHAIN: &str = "olecf/olecf_automatic_destinations";
    if d.is_empty() {
        return Ok(());
    }
    let (path_size_offset, padding) = match d.u32(0)? {
        1 => (112, 0),
        2..=4 => (128, 4),
        version => {
            ctx.warn(CHAIN, format!("unsupported format version: {}", version));
            return Ok(());
        }
    };
    let mut offset = 32;
    while offset < d.len() {
        let entry = d.tail(offset);
        let path_size = entry.u16(path_size_offset)? as usize * 2;
        let size = path_size_offset + 2 + path_size + padding;
        let entry = entry.at(0, size)?;
        let origin = format!("DestList entry at offset: 0x{:08x}", offset);
        let identifier = |offset: usize| {
            let data = &entry[offset..offset + 16];
            distributed_link_tracking(ctx, CHAIN, data, &origin);
            format!("{{{}}}", guid(data))
        };
        let text = |s: String| (!s.is_empty()).then_some(s);
        let modification_time = entry.u64(100)?;
        ctx.emit(
            CHAIN,
            EventData::new("olecf:dest_list:entry")
                .with("droid_volume_identifier", identifier(8))
                .with("droid_file_identifier", identifier(24))
                .with("birth_droid_volume_identifier", identifier(40))
                .with("birth_droid_file_identifier", identifier(56))
                .with("hostname", text(crate::bytes::utf8z(entry.at(72, 16)?)))
                .with("entry_number", entry.u32(88)?)
                .with("offset", offset)
                .with("path", text(utf16z(entry.at(path_size_offset + 2, path_size)?)))
                .with("pin_status", entry.i32(108)?)
                .with("modification_time", (modification_time != 0).then(|| Dt::filetime(modification_time))),
        );
        offset += size;
    }
    Ok(())
}

fn parse_automatic_destinations(ctx: &Ctx, file: &CompoundFile) {
    let is_shortcut = |name: &str| {
        !name.is_empty() && !name.starts_with('0') && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    for item in &file.root.children {
        let chain = "olecf/olecf_automatic_destinations/lnk";
        let result = if item.name == "DestList" {
            parse_destination_list(ctx, &file.read(item))
        } else if is_shortcut(&item.name) {
            let display_name = format!("{} # {}", display_name(ctx.entry), item.name);
            lnk::parse_shortcut(ctx, chain, &file.read(item), &display_name).map(drop)
        } else {
            Ok(())
        };
        if let Err(Error::Failure(e)) = result {
            ctx.warn(chain, format!("unable to parse item: {} with error: {}", item.name, e));
        }
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let file = CompoundFile::open(ctx.data)?;
    let enabled = |plugin: &str| ctx.app.options.parser_filter.enabled(&format!("olecf/{}", plugin));
    if enabled("olecf_automatic_destinations") && file.root.children.iter().any(|i| i.name == "DestList") {
        parse_automatic_destinations(ctx, &file);
    }
    for (plugin, stream) in [
        ("olecf_document_summary", "\x05DocumentSummaryInformation"),
        ("olecf_summary", "\x05SummaryInformation"),
    ] {
        if enabled(plugin) {
            if let Err(Error::Failure(e)) = parse_properties(ctx, &file, stream) {
                ctx.warn("olecf", format!("unable to parse properties with error: {}", e));
            }
        }
    }
    if enabled("olecf_default") {
        parse_item(ctx, &file.root);
    }
    Ok(())
}
