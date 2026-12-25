//! Application compatibility cache (shim cache).

use super::{Plugin, Reg, R};
use crate::bytes::{utf16, utf16z, Bytes};
use crate::datetime::Dt;
use crate::regf::Key;
use crate::value::EventData;

pub const PLUGIN: Plugin = Plugin {
    name: "appcompatcache",
    paths: &[
        "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\Session Manager\\AppCompatibility",
        "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
    ],
    parse,
};

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Xp,
    Windows2003,
    Windows7,
    Windows8,
    Windows10,
}

struct Entry {
    size: usize,
    modified: u64,
    updated: u64,
    insertion_flags: Option<u32>,
    path: Option<String>,
}

type Parsed<T> = std::result::Result<T, String>;

/// Entry of Windows 2003 up to Windows 7.
fn entry_2003(data: &[u8], offset: usize, format: Format, is_64bit: bool) -> Parsed<Entry> {
    let d = data.tail(offset);
    let path_size = d.u16(0)? as usize;
    let (path_offset, next) = if is_64bit { (d.u64(8)? as usize, 16) } else { (d.u32(4)? as usize, 8) };
    let modified = d.u64(next)?;
    let next = next + 8;
    let (insertion_flags, size) = if format == Format::Windows2003 {
        d.u64(next)?;
        (None, next + 8)
    } else {
        // Insertion and shim flags followed by data size and offset.
        let end = next + 8 + if is_64bit { 16 } else { 8 };
        d.at(0, end)?;
        (Some(d.u32(next)?), end)
    };
    let path = (path_offset > 0 && path_size > 0).then(|| {
        let start = path_offset.min(data.len());
        utf16(&data[start..(start + path_size).min(data.len())])
    });
    Ok(Entry { size, modified, updated: 0, insertion_flags, path })
}

fn entry_xp(d: &[u8]) -> Parsed<Entry> {
    d.at(0, 552)?;
    let path = Some(utf16z(&d[..528]));
    Ok(Entry { size: 552, modified: d.u64(528)?, updated: d.u64(544)?, insertion_flags: None, path })
}

fn entry_8(d: &[u8], format: Format) -> Parsed<Entry> {
    let signature = d.at(0, 4)?;
    if signature != b"00ts" && signature != b"10ts" {
        return Err("unsupported cache entry signature".into());
    }
    let size = 12 + d.u32(8)? as usize;
    let path_size = d.u16(12)? as usize;
    let path = Some(utf16(d.at(14, path_size)?));
    let mut next = 14 + path_size;
    let mut insertion_flags = None;
    if format == Format::Windows8 {
        insertion_flags = Some(d.u32(next)?);
        next += if signature == b"10ts" { 10 } else { 8 };
    }
    d.u32(next + 8)?;
    Ok(Entry { size, modified: d.u64(next)?, updated: 0, insertion_flags, path })
}

fn control_set(path: &str) -> Option<i64> {
    path.split('\\').find_map(|p| {
        let upper = p.to_uppercase();
        upper.strip_prefix("CONTROLSET").and_then(|n| n.parse().ok())
    })
}

fn parse(reg: &Reg, key: &Key) -> R {
    let Some(value) = key.value("AppCompatCache") else { return Ok(()) };
    let data = value.data()?;
    let signature = data.u32(0)?;
    let entry_signature = data.tail(signature as usize).get(..4).unwrap_or(&[]);
    let (format, header_size) = match signature {
        0xdeadbeef => (Format::Xp, 400),
        0xbadc0ffe => (Format::Windows2003, 8),
        0xbadc0fee => (Format::Windows7, 128),
        0x80 if matches!(entry_signature, b"00ts" | b"10ts") => (Format::Windows8, 128),
        0x30 | 0x34 => (Format::Windows10, signature as usize),
        0x80 => (Format::Windows8, 128),
        _ => {
            reg.warn(PLUGIN.name, key, "unsupported signature in AppCompatCache");
            return Ok(());
        }
    };
    let count = match format {
        Format::Windows8 => 0,
        Format::Windows10 => data.u32(36)?,
        _ => data.u32(4)?,
    } as usize;
    if data.len() <= header_size {
        return Ok(());
    }
    let mut is_64bit = false;
    if matches!(format, Format::Windows2003 | Format::Windows7) {
        let first = &data[header_size..];
        let (size, maximum_size) = (first.u16(0)?, first.u16(2)?);
        if size == 0 || size.checked_add(2) != Some(maximum_size) {
            return Err("unsupported path size values".into());
        }
        is_64bit = first.u32(4)? == 0 && first.u64(8)? != 0;
    }
    let control_set = control_set(&key.path);
    let mut offset = header_size;
    let mut index = 0;
    while offset < data.len() {
        let entry = match format {
            Format::Xp => entry_xp(&data[offset..])?,
            Format::Windows2003 | Format::Windows7 => entry_2003(data, offset, format, is_64bit)?,
            Format::Windows8 | Format::Windows10 => entry_8(&data[offset..], format)?,
        };
        let time = |v: u64| (v != 0).then(|| Dt::filetime(v));
        let event = EventData::new("windows:registry:appcompatcache")
            .with("entry_index", index + 1)
            .with("key_path", key.path.as_str())
            .with("offset", offset)
            .with("path", entry.path)
            .with("control_set", control_set)
            .with("registry_last_written_time", key.written())
            .with("file_entry_modification_time", time(entry.modified))
            .with("last_update_time", time(entry.updated))
            .with("insertion_flags", entry.insertion_flags);
        reg.emit(PLUGIN.name, event);
        offset += entry.size;
        index += 1;
        if index == count {
            break;
        }
    }
    Ok(())
}
