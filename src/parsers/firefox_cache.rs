//! Mozilla Firefox disk cache, version 1 and 2.

use crate::bytes::{ascii, until_nul, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

const MAXIMUM_URL_LENGTH: u32 = 65536;

/// Returns the request method and the response code.
fn parse_http_headers(data: &[u8]) -> (Option<String>, Option<String>) {
    let headers = ascii(data);
    let value_after = |name| headers.find(name).and_then(|start| headers[start..].split('\0').nth(1));
    let Some(request_method) = value_after("request-method") else { return (None, None) };
    let start = headers.find("request-method").unwrap();
    let response = headers[start..].find("response-head").and_then(|offset| headers[start + offset..].split('\0').nth(1));
    let code = response.and_then(|text| text.split("\r\n").next()).filter(|code| !code.is_empty());
    (Some(request_method.to_owned()), code.map(str::to_owned))
}

fn optional_time(time: u32) -> Option<Dt> {
    Some(time).filter(|t| *t != 0).map(Dt::posix)
}

struct Record<'a> {
    header: &'a [u8],
    request: &'a [u8],
    information: &'a [u8],
}

impl Record<'_> {
    const HEADER_SIZE: usize = 36;

    fn size(&self) -> usize {
        Self::HEADER_SIZE + self.request.len() + self.information.len()
    }
}

/// Reads a record of a version 1 cache file, `None` when there is no valid record at the offset.
fn read_record(data: &[u8], offset: usize) -> Result<Option<Record<'_>>> {
    let header = data.at(offset, Record::HEADER_SIZE)?;
    let request_size = header.u32be(28)?;
    let is_valid = (1..MAXIMUM_URL_LENGTH).contains(&request_size)
        && header.u16be(0)? == 1
        && header.u32be(12)? > 0
        && header.i32be(8)? > 0;
    if !is_valid {
        return Ok(None);
    }
    let request = data.at(offset + Record::HEADER_SIZE, request_size as usize)?;
    let information = data.at(offset + Record::HEADER_SIZE + request.len(), header.u32be(32)? as usize)?;
    Ok(Some(Record { header, request, information }))
}

/// Parses a version 1 cache file.
pub fn parse_cache1(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "firefox_cache";
    const MINIMUM_BLOCK_SIZE: usize = 256;
    const MAXIMUM_FIRST_OFFSET: usize = 4 << 20;

    let name = ctx.entry.name();
    let is_separate_file = name.len() == 8
        && name.bytes().enumerate().all(|(index, b)| match index {
            0..=4 => b.is_ascii_hexdigit(),
            5 => b == b'm',
            _ => b.is_ascii_digit(),
        });
    if !is_separate_file && !name.starts_with("_CACHE_00") {
        return Err(Error::WrongParser);
    }

    let mut offset = 0;
    let first = loop {
        if offset >= ctx.data.len().min(MAXIMUM_FIRST_OFFSET) {
            return Err(Error::WrongParser);
        }
        match read_record(ctx.data, offset)? {
            Some(record) => break record,
            None => offset += MINIMUM_BLOCK_SIZE,
        }
    };
    let block_size = match first.size() {
        4096.. => 4096,
        1024.. => 1024,
        _ => 256,
    };
    while offset < ctx.data.len() {
        let Some(record) = read_record(ctx.data, offset)? else {
            offset += block_size;
            continue;
        };
        offset += record.size().next_multiple_of(block_size);
        let header = record.header;
        let (request_method, response_code) = parse_http_headers(record.information);
        let mut event = EventData::new("firefox:cache:record");
        event.corrupted = !record.information.is_ascii();
        event
            .set("data_size", header.u32be(24)?)
            .set("expiration_time", optional_time(header.u32be(20)?))
            .set("fetch_count", header.i32be(8)?)
            .set("info_size", record.information.len())
            .set("last_fetched_time", Dt::posix(header.u32be(12)?))
            .set("last_modified_time", optional_time(header.u32be(16)?))
            .set("location", header.u32be(4)?)
            .set("request_method", request_method)
            .set("request_size", record.request.len())
            .set("response_code", response_code)
            .set("url", ascii(until_nul(record.request)))
            .set("version", format!("{}.{}", header.u16be(0)?, header.u16be(2)?));
        ctx.emit(PARSER, event);
    }
    Ok(())
}

/// Parses a version 2 cache entry.
pub fn parse_cache2(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "firefox_cache2";
    const CHUNK_SIZE: usize = 512 << 10;

    let name = ctx.entry.name();
    if name.len() != 40 || !name.bytes().all(|b| b.is_ascii_hexdigit()) || ctx.data.len() < 36 {
        return Err(Error::WrongParser);
    }
    // The metadata is stored after the data and the hashes of its chunks.
    let data_size = ctx.data.u32be(ctx.data.len() - 4)? as usize;
    let metadata = ctx.data.tail(data_size + data_size.div_ceil(CHUNK_SIZE) * 2 + 4);
    let header = metadata.at(0, 28).map_err(|_| Error::WrongParser)?;
    let version = header.u32be(0)?;
    let key_size = header.u32be(24)?;
    let fetch_count = header.i32be(4)?;
    let last_fetched_time = header.u32be(8)?;
    let is_valid = (1..MAXIMUM_URL_LENGTH).contains(&key_size)
        && (1..=3).contains(&version)
        && last_fetched_time > 0
        && fetch_count > 0;
    if !is_valid {
        return Err(Error::WrongParser);
    }
    let key_offset = if version >= 2 { 32 } else { 28 };
    let url = metadata.at(key_offset, key_size as usize)?;
    let headers = metadata.tail(key_offset + url.len());
    let headers = &headers[..headers.len().saturating_sub(4)];
    let (request_method, response_code) = parse_http_headers(headers);
    let mut event = EventData::new("firefox:cache:record");
    event.corrupted = !headers.is_ascii() || !url.is_ascii();
    event
        .set("expiration_time", optional_time(header.u32be(20)?))
        .set("fetch_count", fetch_count)
        .set("frequency", header.u32be(16)?)
        .set("last_fetched_time", Dt::posix(last_fetched_time))
        .set("last_modified_time", optional_time(header.u32be(12)?))
        .set("request_method", request_method)
        .set("request_size", key_size)
        .set("response_code", response_code)
        .set("url", ascii(url))
        .set("version", "2");
    ctx.emit(PARSER, event);
    Ok(())
}
