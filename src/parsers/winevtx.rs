//! Windows XML Event Log (EVTX) files.

use crate::binxml::{self, Tag, XmlValue};
use crate::bytes::Bytes;
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};
use rayon::prelude::*;

const NAME: &str = "winevtx";
const CHUNK_SIZE: usize = 65536;
const CHUNK_HEADER_SIZE: usize = 512;
const RECORD_HEADER_SIZE: usize = 24;
const RECORD_SIGNATURE: &[u8] = b"**\0\0";

struct Record {
    offset: usize,
    size: usize,
    recovered: bool,
}

/// Reads the size of the record at `offset`.
fn record_size(chunk: &[u8], offset: usize) -> Option<usize> {
    if chunk.at(offset, 4).ok()? != RECORD_SIGNATURE {
        return None;
    }
    let size = chunk.u32(offset + 4).ok()? as usize;
    let is_valid = size >= RECORD_HEADER_SIZE + 4 && chunk.u32(offset + size - 4).ok()? as usize == size;
    is_valid.then_some(size)
}

/// Finds the records of a chunk: first those in use, then the remnants of older ones.
fn find_records(chunk: &[u8], recovered: bool) -> std::result::Result<Vec<Record>, String> {
    let mut records = Vec::new();
    let mut offset = 0;
    if chunk.starts_with(b"ElfChnk\0") {
        let free_space = chunk.u32(48)? as usize;
        if chunk.u32(40)? != 128 || !(CHUNK_HEADER_SIZE..=chunk.len()).contains(&free_space) {
            return Err("invalid chunk header".into());
        }
        let last = chunk.u32(44)? as usize;
        offset = CHUNK_HEADER_SIZE;
        while offset <= last {
            let Some(size) = record_size(chunk, offset) else { break };
            records.push(Record { offset, size, recovered });
            offset += size;
        }
    }
    while offset + 4 < chunk.len() {
        if let Some(size) = record_size(chunk, offset) {
            let xml = chunk.tail(offset + RECORD_HEADER_SIZE);
            let xml_size = size - RECORD_HEADER_SIZE - 4;
            if xml_size >= 5 && xml.starts_with(&[0x0a]) || xml_size >= 4 && xml.starts_with(&[0x0f, 1, 1, 0]) {
                records.push(Record { offset, size, recovered: true });
                offset += size;
                continue;
            }
        }
        offset += 4;
    }
    Ok(records)
}

fn strings(root: &Tag) -> Option<Vec<Value>> {
    let data = root.element("EventData").or_else(|| root.element("ProcessingErrorData")).or_else(|| {
        let user_data = root.element("UserData")?;
        user_data.elements.first().filter(|_| user_data.elements.len() == 1)
    })?;
    let mut tags = Vec::new();
    data.substituted(&mut tags);
    Some(tags.iter().map(|t| t.value.as_ref().and_then(XmlValue::text).into()).collect())
}

fn parse_record(chunk: &[u8], record: &Record) -> std::result::Result<EventData, String> {
    let root = binxml::read(chunk, record.offset + RECORD_HEADER_SIZE)?;
    let system = root.element("System").ok_or("missing System element")?;
    let value = |name: &str| system.element(name).and_then(|t| t.value.as_ref());
    let text = |value: Option<&XmlValue>| value.and_then(XmlValue::text);

    let identifier = value("EventID").and_then(XmlValue::integer).ok_or("missing event identifier")? as u32;
    let qualifiers = system.element("EventID").and_then(|t| t.attribute("Qualifiers")).and_then(XmlValue::integer);
    let level = value("Level").and_then(XmlValue::integer).ok_or("missing event level")? as u8;
    let provider = system.element("Provider");
    let provider_name = |name| provider.and_then(|t| t.attribute(name));
    let creation_time = system.element("TimeCreated").and_then(|t| t.attribute("SystemTime"));
    let mut xml = String::with_capacity(record.size * 2);
    root.write_xml(0, &mut xml);

    let mut event = EventData::new("windows:evtx:record")
        .with("record_number", chunk.u64(record.offset + 8)?)
        // Always 0 since libevtx does not provide the offset of a record.
        .with("offset", 0)
        .with("event_identifier", identifier)
        .with("message_identifier", identifier | (qualifiers.unwrap_or(0) as u32) << 16)
        .with("provider_identifier", text(provider_name("Guid")).map(|s| s.to_lowercase()))
        .with("event_level", level)
        .with("event_version", value("Version").and_then(XmlValue::integer).map(|v| v as u8))
        .with("source_name", text(provider_name("EventSourceName").or_else(|| provider_name("Name"))))
        .with("hostname", text(value("Computer")))
        .with("user_sid", text(system.element("Security").and_then(|t| t.attribute("UserID"))))
        .with("strings", strings(&root).ok_or("missing event data")?)
        .with("xml_string", xml)
        .with("written_time", Dt::filetime(chunk.u64(record.offset + 16)?));
    if let Some(time) = creation_time {
        event.set("creation_time", Dt::filetime(time.filetime().ok_or("unsupported creation time")?));
    }
    event.recovered = record.recovered;
    Ok(event)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let data = ctx.data;
    if data.len() < 4096 {
        return Err(Error::Failure("unable to read file header".into()));
    }
    let header_size = data.u16(40)? as usize;
    let number_of_chunks = data.u32(42)? as usize;
    let is_dirty = data.u32(120)? & 1 != 0;
    let chunks: Vec<&[u8]> = data.tail(header_size).chunks_exact(CHUNK_SIZE).collect();
    chunks.par_iter().enumerate().for_each(|(index, chunk)| {
        if chunk.iter().all(|b| *b == 0) {
            return;
        }
        match find_records(chunk, index >= number_of_chunks && !is_dirty) {
            Ok(records) => {
                for record in &records {
                    match parse_record(chunk, record) {
                        Ok(event) => ctx.emit(NAME, event),
                        Err(e) => ctx.warn(NAME, format!("unable to parse event record in chunk: {} at offset: {} with error: {}", index, record.offset, e)),
                    }
                }
            }
            Err(e) => ctx.warn(NAME, format!("unable to read chunk: {} with error: {}", index, e)),
        }
    });
    Ok(())
}
