//! Windows Event Log (EVT) files.

use crate::bytes::{sid, utf16, utf16_len, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

const NAME: &str = "winevt";
const HEADER_SIZE: usize = 48;
const SIGNATURE: &[u8] = b"LfLe";
const END_OF_FILE_SIGNATURE: &[u8] = b"\x11\x11\x11\x11\x22\x22\x22\x22\x33\x33\x33\x33\x44\x44\x44\x44";

enum Record {
    Event(EventData),
    EndOfFile,
}

struct Reader<'a> {
    data: &'a [u8],
    has_wrapped: bool,
}

impl Reader<'_> {
    /// Reads the record at `offset`, returns it with the offset of the next one.
    fn record(&mut self, offset: usize, strict: bool) -> std::result::Result<(Record, usize), String> {
        let size = self.data.u32(offset)? as usize;
        if size < 8 {
            return Err(format!("invalid record size: {}", size));
        }
        let tail = self.data.tail(offset);
        let mut record = tail[..size.min(tail.len())].to_vec();
        let mut next = offset + record.len();
        if record.len() < size {
            // The record continues after the file header.
            if self.has_wrapped {
                return Err("record exceeds the file size".into());
            }
            self.has_wrapped = true;
            let rest = size - record.len();
            record.extend_from_slice(self.data.at(HEADER_SIZE, rest)?);
            next = HEADER_SIZE + rest;
        }
        if record.at(4, 4)? == &END_OF_FILE_SIGNATURE[..4] {
            return Ok((Record::EndOfFile, next));
        }
        if record.at(4, 4)? != SIGNATURE {
            return Err("unsupported record signature".into());
        }
        if strict && record.u32(size - 4)? as usize != size {
            return Err("mismatch in record size".into());
        }
        Ok((Record::Event(event(&record, offset)?), next))
    }

    fn scan(&mut self, start: usize, end: usize, events: &mut Vec<EventData>) {
        let mut offset = start;
        while offset + 4 <= end {
            if self.data.at(offset, 4).is_ok_and(|s| s == SIGNATURE) {
                if let Ok((Record::Event(mut event), next)) = self.record(offset - 4, false) {
                    event.recovered = true;
                    events.push(event);
                    if next < offset {
                        return;
                    }
                    offset = next;
                    continue;
                }
            }
            offset += 4;
        }
    }
}

fn event(d: &[u8], offset: usize) -> std::result::Result<EventData, String> {
    d.at(0, 56)?;
    let end = d.len() - 4;
    let string = |offset: usize| {
        let data = d.get(offset..end).unwrap_or(&[]);
        let size = utf16_len(data);
        (utf16(&data[..size]), offset + size + 2)
    };
    let (source_name, next) = string(56);
    let (computer_name, next) = string(next);

    let sid_size = d.u32(40)? as usize;
    let sid_offset = d.u32(44)? as usize;
    let user_sid = if sid_size == 0 {
        None
    } else {
        Some(sid(d[..end].at(sid_offset, sid_size)?).ok_or("invalid security identifier")?)
    };
    let mut strings = Vec::new();
    if d.u16(26)? != 0 {
        let strings_offset = d.u32(36)? as usize;
        let data_offset = d.u32(52)? as usize;
        let strings_end = if data_offset == 0 || data_offset >= end { end } else { data_offset };
        if strings_offset < next || strings_offset >= strings_end {
            return Err("invalid strings offset".into());
        }
        let mut data = &d[strings_offset..strings_end];
        while data.len() >= 2 {
            let size = utf16_len(data);
            if size + 2 > data.len() {
                break;
            }
            strings.push(utf16(&data[..size]));
            data = data.tail(size + 2);
        }
    }
    let identifier = d.u32(20)?;
    Ok(EventData::new("windows:evt:record")
        .with("record_number", d.u32(8)?)
        .with("offset", offset)
        .with("event_identifier", identifier & 0xffff)
        .with("facility", identifier >> 16 & 0x0fff)
        .with("severity", identifier >> 30)
        .with("message_identifier", identifier)
        .with("event_type", d.u16(24)?)
        .with("event_category", d.u16(28)?)
        .with("source_name", Some(source_name).filter(|_| end > 56))
        .with("hostname", Some(computer_name).filter(|_| end > 58))
        .with("user_sid", user_sid)
        .with("strings", strings)
        .with("creation_time", Dt::posix(d.u32(12)?))
        .with("written_time", Dt::posix(d.u32(16)?)))
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let data = ctx.data;
    let mut reader = Reader { data, has_wrapped: false };
    let mut events = Vec::new();
    data.at(0, HEADER_SIZE)?;
    let mut first = data.u32(16)? as usize;
    let mut end_of_file = data.u32(20)? as usize;
    let mut last = first;
    let mut failure = None;

    for attempt in 0..2 {
        let mut offset = first;
        while (HEADER_SIZE..data.len()).contains(&offset) {
            last = offset;
            match reader.record(offset, true) {
                Ok((Record::Event(event), next)) => {
                    events.push(event);
                    let size = data.u32(offset)? as usize;
                    offset = next;
                    if next > end_of_file && next < end_of_file + size {
                        break;
                    }
                }
                Ok((Record::EndOfFile, _)) => {
                    last = offset + data.u32(offset)? as usize;
                    break;
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if last != first || attempt == 1 {
            break;
        }
        // The file header was not updated, look for the end of file record.
        let start = if (HEADER_SIZE..data.len()).contains(&end_of_file) { end_of_file } else { HEADER_SIZE };
        let find = |from: usize| {
            memchr::memmem::find_iter(data.tail(from), END_OF_FILE_SIGNATURE)
                .map(|i| i + from)
                .find(|i| *i >= 4 + HEADER_SIZE && i % 4 == 0)
        };
        let Some(found) = find(start).or_else(|| find(HEADER_SIZE)) else {
            first = HEADER_SIZE;
            last = HEADER_SIZE;
            break;
        };
        end_of_file = found - 4;
        let next = |from: usize| memchr::memmem::find(data.tail(from), SIGNATURE).map(|i| i + from - 4);
        first = next(found + 16).or_else(|| next(HEADER_SIZE)).unwrap_or(HEADER_SIZE);
        last = first;
    }
    if !reader.has_wrapped {
        reader.scan(HEADER_SIZE, first, &mut events);
        reader.scan(last, data.len(), &mut events);
    } else {
        reader.scan(last, first, &mut events);
    }
    if let (Some(e), true) = (&failure, events.is_empty()) {
        return Err(Error::Failure(e.clone()));
    }
    events.into_iter().for_each(|e| ctx.emit(NAME, e));
    Ok(())
}
