//! Windows shell item lists.

use crate::bytes::{cp1252, guid, until_nul, utf16_len, utf16_path, Bytes, SURROGATES};
use crate::datetime::Dt;
use crate::engine::Ctx;
use crate::value::EventData;
use crate::windows_tables::shell_folder;

const DELEGATE_ITEM: [u8; 16] =
    [0x74, 0x1a, 0x59, 0x5e, 0x96, 0xdf, 0xd3, 0x48, 0x8d, 0x67, 0x17, 0x33, 0xbc, 0xee, 0x28, 0xba];
/// Delegate folders whose inner data has an additional header.
const USERS_FILES: &str = "dffacdc5-679f-4156-8947-c5c76bc0b67f";
const REMOVABLE_DRIVES: &str = "f5fb2c77-0e2f-4a16-a381-3e560c68bc83";
const SEARCH_FOLDER: &str = "04731b67-d933-450a-90e6-4acd2e9408fe";

/// Extension of a file entry with its long name and additional times.
struct Extension {
    created: u32,
    accessed: u32,
    file_reference: u64,
    long_name: String,
    localized_name: Option<String>,
}

/// Formats an NTFS file reference as "MFT entry-sequence number".
pub fn file_reference(v: u64) -> String {
    format!("{}-{}", v & 0xffff_ffff_ffff, v >> 48)
}

enum Item {
    ControlPanelCategory(u32),
    ControlPanelItem(String),
    FileEntry { modified: u32, name: String, extensions: Vec<Extension> },
    Network(String),
    Root(String),
    UsersPropertyView,
    Volume { name: Option<String>, identifier: Option<String> },
    CompressedFolder,
    Uri,
    Unknown(u8),
}

type R<T> = Result<T, String>;

/// Escapes the characters that Plaso considers unsafe in paths.
pub fn sanitize(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 4);
    for c in path.chars() {
        match c as u32 {
            0x5c => out.push_str("\\\\"),
            v @ (0..=31 | 127..=159) => out.push_str(&format!("\\x{:02x}", v)),
            v @ SURROGATES.. => out.push_str(&format!("\\U{:08x}", v - SURROGATES + 0xd800)),
            _ => out.push(c),
        }
    }
    out
}

fn split_items(mut data: &[u8]) -> R<Vec<Item>> {
    let mut items: Vec<Item> = Vec::new();
    if data.len() < 2 {
        return Err("shell item list too small".into());
    }
    while data.len() >= 2 {
        let size = data.u16(0)? as usize;
        if size == 0 {
            break;
        }
        if size > data.len() || size < 4 {
            return Err("invalid shell item size".into());
        }
        items.push(item(&data[..size], items.last())?);
        data = &data[size..];
    }
    Ok(items)
}

/// Returns the data of the item inside a delegate item.
fn inner_data(data: &[u8]) -> R<&[u8]> {
    if data.len() < 38 {
        return Ok(data);
    }
    let end = data.u16(data.len() - 2)? as usize;
    let end = if end >= 32 && end < data.len() - 2 { end } else { data.len() };
    if data.at(end - 32, 16)? != DELEGATE_ITEM {
        return Ok(data);
    }
    let folder = guid(data.at(end - 16, 16)?);
    let size = data.u16(4)? as usize;
    if end < 38 || size > end - 38 {
        return Err("invalid delegate folder inner data size".into());
    }
    Ok(match folder.as_str() {
        SEARCH_FOLDER => data,
        USERS_FILES | REMOVABLE_DRIVES => data.at(10, size.saturating_sub(4))?,
        _ => data.at(6, size)?,
    })
}

fn is_compressed_folder(d: &[u8]) -> bool {
    let has = |chars: &[(usize, u8)]| chars.iter().all(|&(i, c)| d.get(i..i + 2) == Some(&[c, 0]));
    (d.len() >= 56 && has(&[(28, b'/'), (34, b'/'), (40, b' '), (42, b' '), (48, b':'), (54, 0)]))
        || (d.len() >= 78
            && (has(&[(36, b'N'), (38, b'/'), (40, b'A'), (42, 0)])
                || has(&[(40, b'/'), (46, b'/'), (56, b' '), (58, b' '), (64, b':'), (70, b':'), (76, 0)])))
}

fn item(data: &[u8], parent: Option<&Item>) -> R<Item> {
    let d = inner_data(data)?;
    let class = d.byte(2).unwrap_or(0);
    let is_signature = d.len() >= 8
        && matches!(d.u32(4)?, 0x39de2184 | 0x4d677541 | 0x49534647 | 0xc001b000 | 0xffffff38)
        || d.len() >= 6 && d.u32(2)? == 0xacb16752;
    let property_view = d.len() >= 10
        && matches!(d.u32(6)?, 0x10141981 | 0x23a3dfd5 | 0x23febbee | 0x3b93afbb | 0x49505241 | 0xbeebee00);
    let mtp = d.len() >= 10 && matches!(d.u32(6)?, 0x07192006 | 0x10312005);
    let item = match parent {
        Some(Item::CompressedFolder) => Item::CompressedFolder,
        Some(Item::Uri) => Item::Unknown(class),
        _ if is_signature => match d.u32(4)? {
            0x39de2184 if d.len() >= 12 => Item::ControlPanelCategory(d.u32(8)?),
            _ => Item::Unknown(0),
        },
        _ if mtp => Item::Unknown(0),
        _ if property_view => match d.len() {
            ..=13 => Item::Unknown(0),
            _ => {
                let identifier_size = d.u16(12)? as usize;
                if identifier_size > d.len() - 14 {
                    return Err("invalid users property view identifier size".into());
                }
                Item::UsersPropertyView
            }
        },
        _ if is_compressed_folder(d) => Item::CompressedFolder,
        _ => match class & 0x70 {
            0x10 if class == 0x1f => match d.len() {
                20.. => Item::Root(guid(&d[4..20])),
                _ => Item::Unknown(0),
            },
            0x20 => volume(d, class),
            0x30 => file_entry(d, class, extensions(data)?),
            0x40 => match class {
                0x41 | 0x42 | 0x46 | 0x47 | 0x4c | 0xc3 if d.len() >= 6 => Item::Network(cp1252(until_nul(&d[5..]))),
                _ => Item::Unknown(0),
            },
            0x60 if class == 0x61 => Item::Uri,
            0x70 if class == 0x71 => match d.len() {
                30.. => Item::ControlPanelItem(guid(&d[14..30])),
                _ => Item::Unknown(0),
            },
            _ => Item::Unknown(class),
        },
    };
    Ok(item)
}

fn volume(d: &[u8], class: u8) -> Item {
    match class {
        0x2e if d.len() >= 20 => Item::Volume { name: None, identifier: Some(guid(&d[4..20])) },
        0x23 | 0x25 | 0x29 | 0x2a | 0x2f if d.len() >= 25 => {
            Item::Volume { name: Some(cp1252(until_nul(&d[3..23]))), identifier: None }
        }
        _ => Item::Unknown(0),
    }
}

fn file_entry(d: &[u8], class: u8, extensions: Vec<Extension>) -> Item {
    if d.len() < 14 || !matches!(class, 0x30 | 0x31 | 0x32 | 0x35 | 0x36 | 0xb1) {
        return Item::Unknown(0);
    }
    let unicode = class & 4 != 0 || (d.len() > 30 && d[d.len() - 30..].starts_with(b"S.W.N.1"));
    let name = &d[14..];
    let name = if unicode { utf16_path(name) } else { cp1252(until_nul(name)) };
    Item::FileEntry { modified: d.u32(8).unwrap_or(0), name, extensions }
}

/// Reads the file entry extension blocks at the end of a shell item.
fn extensions(data: &[u8]) -> R<Vec<Extension>> {
    let mut out = Vec::new();
    let mut offset = data.u16(data.len() - 2)? as usize;
    if offset < 4 || offset >= data.len() - 2 {
        return Ok(out);
    }
    while data.len() - offset > 2 {
        let block = &data[offset..];
        let size = block.u16(0)? as usize;
        if size < 10 || block.len() < 8 || block.u32(4)? >> 16 != 0xbeef {
            break;
        }
        if size > block.len() {
            return Err("invalid extension block size".into());
        }
        if block.u32(4)? == 0xbeef0004 {
            out.extend(file_entry_extension(&block[..size]));
        }
        offset += size;
    }
    Ok(out)
}

fn file_entry_extension(d: &[u8]) -> Option<Extension> {
    let version = d.u16(2).ok()?;
    if d.len() < 20 || !matches!(version, 3 | 7 | 8 | 9) {
        return None;
    }
    let mut file_reference = 0;
    let mut offset = 18;
    if version >= 7 {
        file_reference = d.u64(20).ok()?;
        offset += 18;
    }
    let localized_offset = d.u16(offset).ok()?;
    offset += 2;
    offset += match version {
        9 => 8,
        8 => 4,
        _ => 0,
    };
    let names = d.get(offset..d.len() - 2).unwrap_or(&[]);
    let mut long_name = String::new();
    let mut rest = names;
    if d.u16(16).ok()? > 0 {
        let size = utf16_len(names);
        long_name = utf16_path(names);
        rest = names.tail(size + 2);
    }
    let localized_name = (localized_offset > 0 && !rest.is_empty()).then(|| {
        if version >= 7 {
            utf16_path(rest)
        } else {
            cp1252(until_nul(rest))
        }
    });
    Some(Extension {
        created: d.u32(8).ok()?,
        accessed: d.u32(12).ok()?,
        file_reference,
        long_name,
        localized_name,
    })
}

fn path_segment(item: &Item) -> String {
    match item {
        Item::ControlPanelCategory(id) => format!("<Control panel category: {}>", id),
        Item::ControlPanelItem(id) => format!("<Control panel item: {}>", id),
        Item::FileEntry { name, extensions, .. } => match extensions.last() {
            Some(e) if !e.long_name.is_empty() => sanitize(&e.long_name),
            _ if !name.is_empty() => sanitize(name),
            _ => "<UNKNOWN: 0x31>".into(),
        },
        Item::Network(location) if !location.is_empty() => location.clone(),
        Item::Network(_) => "<UNKNOWN: 0x41>".into(),
        Item::Root(id) => match shell_folder(id) {
            Some(description) => format!("<{}>", description),
            None => format!("<{{{}}}>", id),
        },
        Item::UsersPropertyView => "<Users property view>".into(),
        Item::Volume { name: Some(name), .. } if !name.is_empty() => sanitize(name),
        Item::Volume { identifier: Some(id), .. } => format!("{{{}}}", id),
        Item::Volume { .. } => "<UNKNOWN: 0x2f>".into(),
        Item::CompressedFolder => "<UNKNOWN: 0x00>".into(),
        Item::Uri => "<UNKNOWN: 0x61>".into(),
        Item::Unknown(class) => format!("<UNKNOWN: 0x{:02x}>", class),
    }
}

/// Combines path segments, as done by Plaso.
fn join(segments: &[String]) -> Option<String> {
    let mut out = segments.first()?.clone();
    for (i, segment) in segments.iter().enumerate().skip(1) {
        let mut segment = segment.as_str();
        if segment.ends_with("\\\\") && segments.len() - i > 1 {
            segment = &segment[..segment.len() - 2];
        }
        if (segment.starts_with('<') && segment.ends_with('>')) || i == 1 {
            out.push(' ');
        } else if !segment.starts_with('\\') {
            out.push_str("\\\\");
        }
        out.push_str(segment);
    }
    Some(out)
}

/// Shell item list with the parser chain and origin of its events.
pub struct ShellItems {
    pub segments: Vec<String>,
}

impl ShellItems {
    pub fn path(&self) -> Option<String> {
        join(&self.segments)
    }

    pub fn path_or_na(&self) -> String {
        self.path().unwrap_or_else(|| "N/A".into())
    }

    /// Parses the list and produces events for its file entries.
    pub fn parse(ctx: &Ctx, chain: &str, origin: &str, data: &[u8], parents: &[String]) -> R<ShellItems> {
        let mut list = ShellItems { segments: parents.to_vec() };
        for item in split_items(data)? {
            list.segments.push(path_segment(&item));
            let Item::FileEntry { modified, name, extensions } = &item else { continue };
            let time = |v: u32| if v == 0 { None } else { Dt::fat(v) };
            let mut event = EventData::new("windows:shell_item:file_entry");
            let modified = time(*modified);
            let has_modified = modified.is_some();
            event.set("modification_time", modified);
            event.set("name", (!name.is_empty()).then(|| sanitize(name)));
            event.set("origin", origin);
            event.set("shell_item_path", list.path());
            let chain = format!("{}/shell_items", chain);
            let mut produced = false;
            for extension in extensions {
                let (accessed, created) = (time(extension.accessed), time(extension.created));
                let has_time = has_modified || accessed.is_some() || created.is_some();
                event.set("access_time", accessed).set("creation_time", created);
                let reference = extension.file_reference;
                let reference = (reference != 0).then(|| file_reference(reference));
                event.set("file_reference", reference);
                event.set("localized_name", extension.localized_name.clone());
                event.set("long_name", (!extension.long_name.is_empty()).then(|| sanitize(&extension.long_name)));
                if has_time {
                    ctx.emit(&chain, event.clone());
                    produced = true;
                }
            }
            if !produced && has_modified {
                ctx.emit(&chain, event);
            }
        }
        Ok(list)
    }
}
