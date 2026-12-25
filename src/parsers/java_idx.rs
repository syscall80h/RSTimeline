//! Java WebStart cache index files (.idx).

use crate::bytes::{ascii, until_nul, Bytes};
use crate::datetime::{month_number, Dt};
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

/// Parses a date such as "Sun, 13 Jan 2013 16:22:01 GMT".
fn parse_rfc1123(text: &str) -> Option<Dt> {
    let mut parts = text.split_once(',')?.1.split_ascii_whitespace();
    let day = parts.next()?.parse().ok()?;
    let month = month_number(parts.next()?)?;
    let year = parts.next()?.parse().ok()?;
    let mut time = parts.next()?.split(':').map(|part| part.parse().ok());
    let time = Dt::elements(year, month, day, time.next()??, time.next()??, time.next()??)?;
    let offset = match parts.next() {
        Some("GMT" | "UTC" | "UT" | "Z") => 0,
        Some(zone) if zone.len() == 5 => {
            let minutes = zone[1..3].parse::<i32>().ok()? * 60 + zone[3..].parse::<i32>().ok()?;
            if zone.starts_with('-') { -minutes } else { minutes }
        }
        _ => return Some(time),
    };
    Some(time.offset(offset))
}

/// Reads a text that is preceded by its size.
fn read_text(data: &[u8], offset: &mut usize) -> Result<String> {
    let text = data.at(*offset + 2, data.u16be(*offset)? as usize)?;
    *offset += 2 + text.len();
    Ok(ascii(until_nul(text)))
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "java_idx";
    let data = ctx.data;
    let version = data.at(0, 6).map_err(|_| Error::WrongParser)?.u32be(2)?;
    if !(602..=605).contains(&version) {
        return Err(Error::WrongParser);
    }
    // The first section starts with 2 bytes that are not in version 605.
    let times = if version == 605 { 11 } else { 13 };
    let (modification_time, expiration_time) = (data.u64be(times)?, data.u64be(times + 8)?);

    let mut offset = if version == 602 { times + 16 } else { 128 };
    read_text(data, &mut offset)?;
    let url = read_text(data, &mut offset)?;
    read_text(data, &mut offset)?;
    let ip_address = if version == 602 { None } else { Some(read_text(data, &mut offset)?) };
    if url.is_empty() {
        return Err(Error::WrongParser);
    }
    let number_of_headers = data.u32be(offset)?;
    offset += 4;
    let mut event = EventData::new("java:download:idx");
    for _ in 0..number_of_headers {
        let (Ok(name), Ok(value)) = (read_text(data, &mut offset), read_text(data, &mut offset)) else {
            event.corrupted = true;
            break;
        };
        if name == "date" {
            let time = parse_rfc1123(&value);
            event.corrupted = time.is_none();
            event.set("downloaded_time", time);
            break;
        }
    }
    event
        .set("expiration_time", Some(expiration_time).filter(|t| *t != 0).map(Dt::java))
        .set("idx_version", version)
        .set("ip_address", ip_address)
        .set("modification_time", Dt::java(modification_time))
        .set("url", url);
    ctx.emit(PARSER, event);
    Ok(())
}
