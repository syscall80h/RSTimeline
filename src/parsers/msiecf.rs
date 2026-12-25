//! Internet Explorer cache files (index.dat).

use crate::bytes::{ascii, cp1252z, until_nul, Bytes, Truncated};
use crate::datetime::{days_from_civil, Dt};
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

const NAME: &str = "msiecf";
const BLOCK_SIZE: usize = 128;
const ALLOCATION_TABLE_OFFSET: usize = 0x250;
const BLOCKS_OFFSET: usize = 0x4000;

#[derive(Default)]
struct Item {
    signature: [u8; 4],
    offset: usize,
    size: usize,
    is_recovered: bool,
    /// The end of the record has been overwritten.
    is_partial: bool,
    /// Data follows the record.
    is_tainted: bool,
}

/// Scans the blocks for records.
fn scan(d: &[u8], file_size: usize) -> std::result::Result<Vec<Item>, Truncated> {
    let table = d.at(ALLOCATION_TABLE_OFFSET, (d.u32(36)? / 8) as usize)?;
    let is_allocated = |offset: usize| match offset.checked_sub(BLOCKS_OFFSET) {
        Some(offset) => {
            let block = offset / BLOCK_SIZE;
            table.get(block / 8).is_none_or(|b| b >> (block % 8) & 1 != 0)
        }
        None => true,
    };

    let mut items: Vec<Item> = Vec::new();
    let mut has_last_item = false;
    let mut signature = [0; 4];
    let (mut size, mut remaining) = (0, 0);
    let mut offset = d.u32(32)? as usize;
    while offset < file_size {
        let header = d.at(offset, 8)?;
        let mut number_of_blocks = 1;
        let new_signature = match &header[..4] {
            b"URL " | b"REDR" | b"LEAK" | b"HASH" => {
                number_of_blocks = header.u32(4)? as usize;
                Some(header.array::<4>(0)?)
            }
            b"\x0d\xf0\xad\x0b" | b"\xef\xbe\xad\xde" => Some([0; 4]),
            _ => {
                if remaining == 0 {
                    signature = [0; 4];
                }
                None
            }
        };
        if number_of_blocks == 0 || number_of_blocks > (file_size - offset) / BLOCK_SIZE {
            number_of_blocks = 1;
        }
        if std::mem::take(&mut has_last_item) && remaining == 0 && new_signature.is_none() {
            items.last_mut().unwrap().is_tainted = true;
        }
        if let Some(new_signature) = new_signature {
            if remaining != 0 {
                let size = size - remaining;
                items.push(Item {
                    signature,
                    offset: offset - size,
                    size,
                    is_recovered: true,
                    is_partial: true,
                    is_tainted: false,
                });
                has_last_item = true;
            }
            signature = if &new_signature == b"HASH" { [0; 4] } else { new_signature };
            remaining = 0;
        }
        if remaining == 0 {
            size = number_of_blocks * BLOCK_SIZE;
            if signature != [0; 4] {
                if is_allocated(offset) {
                    items.push(Item { signature, offset, size, ..Item::default() });
                    has_last_item = true;
                    signature = [0; 4];
                } else {
                    remaining = size;
                }
            }
        }
        if remaining == 0 {
            offset += size;
            continue;
        }
        offset += BLOCK_SIZE;
        remaining -= BLOCK_SIZE;
        if remaining == 0 {
            items.push(Item { signature, offset: offset - size, size, is_recovered: true, ..Item::default() });
            has_last_item = true;
            signature = [0; 4];
        }
    }
    Ok(items)
}

fn url_type(url: &[u8]) -> &'static str {
    const PREFIXES: [(&[u8], &str); 9] = [
        (b"iedownload:", "download"),
        (b"DOMStore:", "dom-store"),
        (b"feedplat:", "rss-feed"),
        (b"iecompat:", "compatibility"),
        (b"PrivacIE:", "inprivate-filtering"),
        (b"userdata:", "user-data"),
        (b"Visited:", "history"),
        (b"Cookie:", "cookie"),
        (b"ietld:", "tld"),
    ];
    // The date range of the history, for example ":2013031020130311:".
    if url.len() >= 18 && url[0] == b':' && url[17] == b':' && url[1..17].iter().all(u8::is_ascii_digit) {
        let number = |from: usize, to: usize| url[from..to].iter().fold(0, |n, b| n * 10 + (b - b'0') as i64);
        let days = |offset: usize| {
            let month = number(offset + 4, offset + 6) as i32;
            days_from_civil(number(offset, offset + 4), month.clamp(1, 12), number(offset + 6, offset + 8) as i32)
        };
        match days(9) - days(1) {
            1 => return "history-daily",
            7 => return "history-weekly",
            _ => {}
        }
    }
    PREFIXES.iter().find(|(prefix, _)| url.starts_with(prefix)).map_or("cache", |p| p.1)
}

fn filetime(time: u64) -> Option<Dt> {
    (time != 0).then(|| Dt::filetime(time))
}

fn parse_item(ctx: &Ctx, item: &Item, directories: &[String], is_version_4: bool) -> Result<()> {
    let size = if item.is_tainted { item.size + BLOCK_SIZE } else { item.size };
    let d = ctx.data.at(item.offset, size)?;
    let text = |offset: usize| -> Result<Option<&[u8]>> {
        if offset == 0 || offset > d.len() && item.is_partial {
            return Ok(None);
        }
        let data = d.get(offset..).ok_or(Truncated)?;
        let text = until_nul(data);
        if text.len() == data.len() && !item.is_partial {
            return Err(Error::Failure("missing end-of-string character".into()));
        }
        Ok(Some(text))
    };
    let directory_fields = |event: &mut EventData, index: i8| {
        event
            .set("cache_directory_index", index)
            .set("cache_directory_name", directories.get(index as u8 as usize).cloned());
    };

    let mut event = match &item.signature {
        b"REDR" => EventData::new("msiecf:redirected").with("url", text(16)?.map(cp1252z)),
        b"LEAK" => {
            let mut event = EventData::new("msiecf:leak")
                .with("cached_file_size", d.u32(32)?)
                .with("cached_filename", text(d.u32(60)? as usize)?.map(cp1252z));
            directory_fields(&mut event, d.byte(56)? as i8);
            event
        }
        _ => {
            // The expiration time has 8 bytes instead of 4 in version 4.7.
            let shift = if is_version_4 { 4 } else { 0 };
            let url = text(d.u32(52 + shift)? as usize)?;
            let filename = text(d.u32(60 + shift)? as usize)?;
            let url_type = url.map_or("", url_type);
            let mut headers = String::new();
            let (offset, size) = (d.u32(68 + shift)? as usize, d.u32(72 + shift)? as usize);
            if offset != 0 && !(offset > d.len() && item.is_partial) {
                let data = match d.at(offset, size) {
                    Ok(data) => data,
                    Err(_) if item.is_partial => d.tail(offset),
                    Err(e) => return Err(e.into()),
                };
                if data.starts_with(b"HTTP") && url_type == "cache" {
                    headers = ascii(&data[..data.len() - 1]);
                }
            }
            let mut event = EventData::new("msiecf:url")
                .with("cached_file_size", d.u32(32)?)
                .with("cached_filename", filename.map(cp1252z))
                .with("http_headers", headers)
                .with("number_of_hits", d.u32(84 + shift)?)
                .with("url", url.map(cp1252z));
            directory_fields(&mut event, d.byte(56 + shift)? as i8);

            let mut secondary_time = filetime(d.u64(8)?);
            if matches!(url_type, "history-daily" | "history-weekly") {
                secondary_time = secondary_time.map(Dt::local);
            }
            let names = match url_type {
                "cache" | "cookie" => ["access_time", "modification_time"],
                "history" | "history-daily" => ["last_visited_time", "secondary_time"],
                "history-weekly" => ["creation_time", "last_visited_time"],
                _ => ["primary_time", "secondary_time"],
            };
            event.set(names[0], filetime(d.u64(16)?)).set(names[1], secondary_time);
            let expiration_time = if is_version_4 {
                match d.u64(24)? {
                    0x7fff_ffff_ffff_ffff => Some(Dt::never()),
                    time => filetime(time),
                }
            } else {
                match d.u32(24)? {
                    0 => None,
                    u32::MAX => Some(Dt::never()),
                    time => Dt::fat(time),
                }
            };
            event.set("expiration_time", expiration_time);
            let last_checked_time = d.u32(80 + shift)?;
            if last_checked_time != 0 {
                event.set("synchronization_time", Dt::fat(last_checked_time));
            }
            event
        }
    };
    event.set("offset", item.offset);
    event.recovered = item.is_recovered;
    ctx.emit(NAME, event);
    Ok(())
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let d = ctx.data;
    let is_version_4 = match d.at(24, 3)? {
        b"4.7" => true,
        b"5.2" => false,
        version => return Err(Error::Failure(format!("unsupported version: {}", ascii(version)))),
    };
    let entries = d.at(76, d.u32(72)?.min(32) as usize * 12)?;
    let directories: Vec<String> = entries.chunks_exact(12).map(|e| ascii(until_nul(&e[4..]))).collect();
    let items = scan(d, d.u32(28)? as usize)?;
    for is_recovered in [false, true] {
        for item in items.iter().filter(|i| i.is_recovered == is_recovered) {
            if let Err(Error::Failure(e)) = parse_item(ctx, item, &directories, is_version_4) {
                ctx.warn(NAME, format!("unable to parse item at offset: 0x{:08x} with error: {}", item.offset, e));
            }
        }
    }
    Ok(())
}
