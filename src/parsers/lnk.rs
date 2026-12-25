//! Windows Shortcut (LNK) files and custom destinations jump lists.

use super::distributed_link_tracking;
use super::shell_items::{sanitize, ShellItems};
use crate::bytes::{cp1252, cp1252z, guid, utf16_path, Bytes, Truncated};
use crate::datetime::Dt;
use crate::engine::{display_name, Ctx, Error, Result};
use crate::value::EventData;

const NAME: &str = "lnk";
const HEADER_SIZE: usize = 76;
const IDENTIFIER: &[u8] = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F";

/// Reads a string that is also stored as UTF-16 if `unicode_offset` is set.
fn string(data: &[u8], offset: u32, unicode_offset: u32) -> Option<String> {
    match (offset, unicode_offset) {
        (0, 0) => None,
        (offset, 0) => Some(cp1252z(data.tail(offset as usize))),
        (_, offset) => Some(utf16_path(data.tail(offset as usize))),
    }
}

fn join(path: Option<String>, common_path: Option<&str>) -> Option<String> {
    let mut path = path?;
    let common_path = common_path.unwrap_or("");
    if !path.is_empty() && !path.ends_with('\\') && !common_path.is_empty() {
        path.push('\\');
    }
    Some(path + common_path)
}

fn add_location(event: &mut EventData, d: &[u8]) -> std::result::Result<(), Truncated> {
    let header_size = d.u32(4)?;
    if header_size == 0 {
        event.set("drive_serial_number", 0).set("drive_type", 0);
        return Ok(());
    }
    let flags = d.u32(8)?;
    let optional = |minimum: u32, offset| if header_size > minimum { d.u32(offset) } else { Ok(0) };
    let common_path = string(d, d.u32(24)?, optional(32, 32)?);
    let (mut drive_type, mut serial_number) = (0, 0);
    let volume = d.u32(12)? as usize;
    if flags & 1 != 0 {
        if volume != 0 {
            let volume = d.at(volume, d.u32(volume)? as usize)?;
            (drive_type, serial_number) = (volume.u32(4)?, volume.u32(8)?);
            let label = volume.u32(12)?;
            let unicode_label = if label > 16 { volume.u32(16)? } else { 0 };
            event.set("volume_label", string(volume, label, unicode_label));
        }
        let path = join(string(d, d.u32(16)?, optional(28, 28)?), common_path.as_deref());
        event.set("local_path", path.and_then(sanitized));
    }
    let share = d.u32(20)? as usize;
    if flags & 2 != 0 && share != 0 {
        let share = d.at(share, d.u32(share)? as usize)?;
        let name = share.u32(8)?;
        let unicode_name = if name > 20 { share.u32(20)? } else { 0 };
        event.set("network_path", join(string(share, name, unicode_name), common_path.as_deref()).and_then(sanitized));
    }
    event.set("drive_serial_number", serial_number).set("drive_type", drive_type);
    Ok(())
}

fn sanitized(text: String) -> Option<String> {
    (!text.is_empty()).then(|| sanitize(&text))
}

/// Parses a shortcut and returns its size.
pub fn parse_shortcut(ctx: &Ctx, chain: &str, d: &[u8], display_name: &str) -> Result<usize> {
    if d.at(4, 16)? != IDENTIFIER {
        return Err(Error::Failure("unsupported class identifier".into()));
    }
    let flags = d.u32(20)?;
    let time = |offset| d.u64(offset).map(|t| (t != 0).then(|| Dt::filetime(t)));
    let mut event = EventData::new("windows:lnk:link")
        .with("creation_time", time(28)?)
        .with("access_time", time(36)?)
        .with("modification_time", time(44)?)
        .with("file_attribute_flags", d.u32(24)?)
        .with("file_size", d.u32(52)?);
    let mut origin = display_name;
    let mut offset = HEADER_SIZE;
    if flags & 1 != 0 {
        let size = d.u16(offset)? as usize;
        let data = d.at(offset + 2, size)?;
        if !data.is_empty() {
            origin = ctx.entry.name();
            match ShellItems::parse(ctx, chain, origin, data, &[]) {
                Ok(items) => drop(event.set("link_target", items.path())),
                Err(e) => ctx.warn(chain, format!("unable to parse link target identifier with error: {}", e)),
            }
        }
        offset += 2 + size;
    }
    if flags & 2 != 0 {
        let size = (d.u32(offset)? as usize).max(4);
        if size > 4 {
            add_location(&mut event, d.at(offset, size)?)?;
        }
        offset += size;
    }
    let is_unicode = flags & 0x80 != 0;
    let names = ["description", "relative_path", "working_directory", "command_line_arguments", "icon_location"];
    for (index, name) in names.into_iter().enumerate() {
        if flags & (4 << index) == 0 {
            continue;
        }
        let characters = d.u16(offset)? as usize;
        let size = if is_unicode { characters * 2 } else { characters };
        let data = d.at(offset + 2, size)?;
        let text = if is_unicode { utf16_path(data) } else { cp1252(data) };
        event.set(name, sanitized(text.trim_end_matches('\0').to_owned()));
        offset += 2 + size;
    }

    let mut droid: Option<&[u8]> = None;
    loop {
        let size = d.u32(offset).unwrap_or(0) as usize;
        if size < 8 {
            offset = (offset + 4).min(d.len());
            break;
        }
        let block = d.at(offset, size)?;
        match block.u32(4)? {
            0xa000_0001 if event.get("env_var_location").is_none() => {
                let unicode = block.at(268, 520).map(utf16_path).unwrap_or_default();
                let text = if unicode.is_empty() { cp1252z(block.at(8, 260)?) } else { unicode };
                event.set("env_var_location", sanitized(text));
            }
            0xa000_0003 if droid.is_none() => droid = Some(block.at(32, 64)?),
            _ => {}
        }
        offset += size;
    }
    if let Some(droid) = droid {
        event
            .set("droid_volume_identifier", guid(&droid[..16]))
            .set("droid_file_identifier", guid(&droid[16..32]))
            .set("birth_droid_volume_identifier", guid(&droid[32..48]))
            .set("birth_droid_file_identifier", guid(&droid[48..]));
    }
    ctx.emit(chain, event);
    if let Some(droid) = droid {
        distributed_link_tracking(ctx, chain, &droid[16..32], origin);
        if droid[16..32] != droid[48..] {
            distributed_link_tracking(ctx, chain, &droid[48..], origin);
        }
    }
    Ok(offset)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    parse_shortcut(ctx, NAME, ctx.data, &display_name(ctx.entry)).map(drop)
}

pub fn parse_custom_destinations(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "custom_destinations";
    const FOOTER_SIGNATURE: &[u8] = b"\xab\xfb\xbf\xba";
    let wrong = |_: Truncated| Error::WrongParser;

    let d = ctx.data;
    if d.u32(0).map_err(wrong)? != 2 {
        return Err(Error::WrongParser);
    }
    let mut offset = 12;
    for _ in 0..d.u32(4).map_err(wrong)? {
        let category_type = d.u32(offset).map_err(wrong)?;
        offset += 4;
        let count = match category_type {
            0 => {
                offset += 2 + d.u16(offset).map_err(wrong)? as usize * 2;
                d.u32(offset).map_err(wrong)?
            }
            1 => 0,
            2 => d.u32(offset).map_err(wrong)?,
            _ => return Err(Error::WrongParser),
        };
        offset += 4;
        for index in 0..count {
            let Ok(identifier) = d.at(offset, 16) else { break };
            if identifier == IDENTIFIER {
                offset += 16;
                let display_name = format!("{} # 0x{:08x}", ctx.entry.name(), offset);
                offset += parse_shortcut(ctx, "custom_destinations/lnk", d.tail(offset), &display_name)?;
            } else {
                if !identifier.starts_with(FOOTER_SIGNATURE) {
                    ctx.warn(NAME, format!("unsupported entry GUID: {}", index));
                }
                break;
            }
        }
        d.at(offset, 4).map_err(wrong)?;
        offset += 4;
    }
    Ok(())
}
