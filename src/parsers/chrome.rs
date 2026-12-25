//! Google Chrome cache and preferences.

use std::collections::HashMap;

use serde_json::Value as Json;

use crate::bytes::{until_nul, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};
use crate::vfs::Data;

/// Name of the file and offset of the data of a cache address.
fn resolve_address(address: u32) -> Option<(String, usize)> {
    const HEADER_SIZE: usize = 8192;
    let block_size = match address >> 28 & 7 {
        _ if address == 0 => return None,
        0 => return Some((format!("f_{:06x}", address & 0x0fff_ffff), 0)),
        1 => 36,
        2 => 256,
        3 => 1024,
        4 => 4096,
        _ => return None,
    };
    Some((format!("data_{}", address >> 16 & 0xff), HEADER_SIZE + (address & 0xffff) as usize * block_size))
}

/// Parses the index of the disk cache and the entries in the related data files.
pub fn parse_cache(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "chrome_cache";
    const INDEX_TABLE_OFFSET: usize = 368;
    const MAXIMUM_CHAIN_LENGTH: usize = 64;

    let (minor, major) = (ctx.data.u16(4)?, ctx.data.u16(6)?);
    if !matches!((major, minor), (2, 0 | 1) | (3, 0)) {
        return Err(Error::WrongParser);
    }
    let read_data_file = |name: &str| {
        let data = ctx.entry.sibling(name).and_then(|entry| entry.read().ok());
        let is_supported = |data: &Data| {
            matches!(data.u32(0), Ok(0xc104_cac3))
                && matches!(data.u16(6), Ok(2))
                && matches!(data.u16(4), Ok(0 | 1))
                && matches!(data.u32(12), Ok(256 | 1024 | 4096))
        };
        let data = data.filter(is_supported);
        if data.is_none() {
            ctx.warn(PARSER, format!("unable to read data block file: {}", name));
        }
        data
    };
    let mut files: HashMap<String, Option<Data>> = HashMap::new();
    for address in ctx.data.tail(INDEX_TABLE_OFFSET).chunks_exact(4) {
        let mut address = address.u32(0)?;
        for _ in 0..MAXIMUM_CHAIN_LENGTH {
            let Some((name, offset)) = resolve_address(address) else { break };
            let file = files.entry(name).or_insert_with_key(|name| read_data_file(name));
            let Some(entry) = file.as_ref().map(|data| data.tail(offset)).filter(|entry| entry.len() >= 256) else {
                break;
            };
            address = entry.u32(4)?;
            let key = until_nul(&entry[96..256]);
            if !key.is_ascii() {
                ctx.warn(PARSER, "unable to decode original URL in key");
                break;
            }
            let key = String::from_utf8_lossy(key);
            // The key starts with "_dk_" and the origins when the cache is partitioned.
            let url = match key.find("_dk_") {
                Some(0..=16) => key.trim().rsplit(' ').next().unwrap_or(""),
                _ => &key,
            };
            let mut payloads = Vec::new();
            for index in 0..4 {
                match resolve_address(entry.u32(56 + index * 4)?) {
                    Some((name, offset)) if offset > 0 => payloads.push(format!("{} (offset: 0x{:08x})", name, offset)),
                    _ => {}
                }
            }
            ctx.emit(
                PARSER,
                EventData::new("chrome:cache:entry")
                    .with("creation_time", Dt::webkit(entry.u64(24)?))
                    .with("original_url", url)
                    .with("payloads", payloads),
            );
        }
    }
    Ok(())
}

/// Parses the Preferences file, in JSON format.
pub fn parse_preferences(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "chrome_preferences";
    const MAXIMUM_SIZE: usize = 16 << 20;
    const PERMISSIONS: [&str; 6] =
        ["geolocation", "media_stream_camera", "media_stream_mic", "midi_sysex", "notifications", "push_messaging"];

    if ctx.data.first() != Some(&b'{') || ctx.data.len() > MAXIMUM_SIZE {
        return Err(Error::WrongParser);
    }
    let preferences: Json = serde_json::from_slice(ctx.data).map_err(|_| Error::WrongParser)?;
    let extensions = &preferences["extensions"];
    let Some(settings) = extensions["settings"].as_object().filter(|s| !s.is_empty()) else {
        return Err(Error::WrongParser);
    };
    if preferences.get("browser").is_none() {
        return Err(Error::WrongParser);
    }
    let webkit_time = |value: &Json| value.as_str()?.trim().parse::<i64>().ok().map(Dt::webkit);

    for (time, message) in [
        (&extensions["autoupdate"]["last_check"], "Chrome extensions autoupdater last run"),
        (&extensions["autoupdate"]["next_check"], "Chrome extensions autoupdater next run"),
        (&preferences["browser"]["last_clear_browsing_data_time"], "Chrome history was cleared by user"),
    ] {
        if let Some(time) = webkit_time(time) {
            ctx.emit(
                PARSER,
                EventData::new("chrome:preferences:extensions_autoupdater")
                    .with("message_body", message)
                    .with("recorded_time", time),
            );
        }
    }

    for (identifier, extension) in settings {
        let time = webkit_time(&extension["install_time"]);
        let mut event = EventData::new("chrome:preferences:extension_installation");
        event.corrupted = time.is_none() || !Value::from(&extension["manifest"]).truthy();
        event
            .set("extension_identifier", identifier)
            .set("extension_name", Value::from(&extension["manifest"]["name"]))
            .set("installation_time", time)
            .set("path", Value::from(&extension["path"]));
        ctx.emit(PARSER, event);
    }

    let exceptions = preferences["profile"]["content_settings"]["exceptions"].as_object();
    for (permission, urls) in exceptions.into_iter().flatten().filter(|(name, _)| PERMISSIONS.contains(&name.as_str())) {
        for (urls, exception) in urls.as_object().into_iter().flatten() {
            let Some(last_used) = exception["last_used"].as_f64().filter(|t| *t != 0.0) else { continue };
            let (primary_url, secondary_url) = urls.split_once(',').unwrap_or((urls, ""));
            ctx.emit(
                PARSER,
                EventData::new("chrome:preferences:content_settings:exceptions")
                    .with("last_visited_time", Dt::posix_us((last_used * 1e6) as i64))
                    .with("permission", permission)
                    .with("primary_url", Some(primary_url).filter(|url| !url.is_empty()))
                    .with("secondary_url", Some(secondary_url).filter(|url| !url.is_empty())),
            );
        }
    }
    Ok(())
}
