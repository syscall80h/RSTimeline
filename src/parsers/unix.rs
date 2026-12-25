//! Locate databases, print jobs of CUPS and history of the fish shell.

use std::collections::HashMap;

use crate::bytes::{until_nul, utf8_backslash, Bytes};
use crate::datetime::{Dt, Sub};
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

pub fn parse_locate_database(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "locate_database";
    let data = ctx.data;
    if !matches!(data.byte(12), Ok(0)) {
        return Err(Error::WrongParser);
    }
    let read_string = |offset: &mut usize| {
        let text = until_nul(data.tail(*offset));
        *offset += text.len() + 1;
        utf8_backslash(text)
    };
    let mut offset = 16;
    read_string(&mut offset);
    offset += data.u32be(8)? as usize;
    while offset + 16 < data.len() {
        let time = data.u64be(offset)? as i128 * 1_000_000_000 + data.u32be(offset + 8)? as i128;
        offset += 16;
        let path = read_string(&mut offset);
        let mut entries = Vec::new();
        // The list ends with an entry of type 2.
        let is_complete = loop {
            match data.byte(offset) {
                Ok(2) => break true,
                Ok(_) => {
                    offset += 1;
                    entries.push(read_string(&mut offset));
                }
                Err(_) => break false,
            }
        };
        offset += 1;
        let mut event = EventData::new("linux:locate_database:entry");
        event.set("path", path).set("written_time", Dt::posix_ns(time));
        if !entries.is_empty() {
            event.set("entries", entries);
        }
        event.corrupted = !is_complete;
        ctx.emit(NAME, event);
    }
    Ok(())
}

/// Reads the date and time of an Internet Printing Protocol (IPP) attribute.
fn read_ipp_time(value: &[u8]) -> Option<Dt> {
    let value: &[u8; 11] = value.try_into().ok()?;
    let [year1, year2, month, day, hours, minutes, seconds, deciseconds, direction, offset_hours, offset_minutes] =
        value.map(u32::from);
    let sub = Sub::Milli(deciseconds * 100);
    let time = Dt::elements_sub((year1 << 8 | year2) as i32, month, day, hours, minutes, seconds, sub)?;
    let offset = (offset_hours * 60 + offset_minutes) as i32;
    Some(time.offset(if direction == u32::from(b'-') { -offset } else { offset }))
}

pub fn parse_cups_ipp(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "cups_ipp";
    let data = ctx.data;
    if !matches!(data.at(0, 2), Ok([1, 0] | [1, 1] | [2, 0])) {
        return Err(Error::WrongParser);
    }
    let mut texts: HashMap<&[u8], Vec<String>> = HashMap::new();
    let mut integers: HashMap<&[u8], i32> = HashMap::new();
    let mut times: HashMap<&[u8], Vec<Dt>> = HashMap::new();
    let mut read_attributes = || {
        let mut offset = 8;
        loop {
            match data.byte(offset)? {
                3 => return Ok(()),
                1 | 2 | 4 | 5 => offset += 1,
                tag @ 0x10..=0x7f => {
                    let name_size = data.u16be(offset + 1)? as usize;
                    let name = data.at(offset + 3, name_size)?;
                    let value_offset = offset + 3 + name_size;
                    let value = data.at(value_offset + 2, data.u16be(value_offset)? as usize)?;
                    match tag {
                        0x21 | 0x23 => {
                            integers.entry(name).or_insert(value.i32be(0)?);
                        }
                        0x31 => times.entry(name).or_default().extend(read_ipp_time(value)),
                        0x41 | 0x42 | 0x44..=0x49 => texts.entry(name).or_default().push(utf8_backslash(value)),
                        _ => {}
                    }
                    offset = value_offset + 2 + value.len();
                }
                tag => return Err(format!("unsupported attributes group start tag: 0x{:02x}", tag)),
            }
        }
    };
    if let Err(error) = read_attributes() {
        let is_empty = texts.is_empty() && integers.is_empty() && times.is_empty();
        return Err(if is_empty { Error::WrongParser } else { error.into() });
    }
    let text = |name: &str| {
        let values = texts.get(name.as_bytes())?.iter();
        let values = values.map(|value| if value.contains(',') { format!("\"{}\"", value) } else { value.clone() });
        Some(values.collect::<Vec<_>>().join(", ")).filter(|_| !texts[name.as_bytes()].is_empty())
    };
    let time = |state: &str| -> Value {
        if let Some(times) = times.get(format!("date-time-at-{}", state).as_bytes()).filter(|times| !times.is_empty()) {
            return times.clone().into();
        }
        integers.get(format!("time-at-{}", state).as_bytes()).map(|time| Dt::posix(*time)).into()
    };
    let event = EventData::new("cups:ipp:event")
        .with("application", text("com.apple.print.JobInfo.PMApplicationName"))
        .with("copies", integers.get(&b"copies"[..]).copied().unwrap_or(0))
        .with("creation_time", time("creation"))
        .with("document_type", text("document-format"))
        .with("end_time", time("completed"))
        .with("hostname", text("job-originating-host-name"))
        .with("job_identifier", text("job-uuid"))
        .with("job_name", text("job-name"))
        .with("owner", text("com.apple.print.JobInfo.PMJobOwner"))
        .with("printer_id", text("DestinationPrinterID"))
        .with("start_time", time("processing"))
        .with("uri", text("printer-uri"))
        .with("username", text("job-originating-user-name"));
    ctx.emit(NAME, event);
    Ok(())
}

/// Parses the history of fish, which resembles YAML but the commands are not quoted.
pub fn parse_fish_history(ctx: &Ctx) -> Result<()> {
    if ctx.entry.name() != "fish_history" || !ctx.data.starts_with(b"- cmd: ") {
        return Err(Error::WrongParser);
    }
    let text = utf8_backslash(ctx.data);
    let mut command: Option<&str> = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("- cmd: ") {
            command = Some(value);
        } else if let Some(time) = line.strip_prefix("  when: ") {
            let Some(command) = command.take() else { continue };
            let time = time.trim().parse::<i64>().ok();
            let mut event = EventData::new("fish:history:entry");
            event.set("command", command).set("written_time", time.map(Dt::posix));
            event.corrupted = time.is_none();
            ctx.emit("fish_history", event);
        }
    }
    Ok(())
}
