//! Systemd journal files.

use std::collections::HashSet;

use crate::bytes::{utf8_backslash, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

const NAME: &str = "systemd_journal";

/// Flag of files of which the offsets have 32 bits.
const INCOMPATIBLE_COMPACT: u32 = 0x10;

struct Journal<'a> {
    data: &'a [u8],
    is_compact: bool,
    /// End of the hash tables, no other object precedes it.
    first_object_offset: usize,
}

impl Journal<'_> {
    /// Reads the offsets of the entries from the chain of arrays.
    fn read_entry_offsets(&self, mut offset: usize) -> std::result::Result<Vec<usize>, String> {
        let mut offsets = Vec::new();
        let mut visited = HashSet::new();
        while offset != 0 {
            if !visited.insert(offset) {
                return Err(format!("entry array object at offset: 0x{:08x} already visited", offset));
            }
            let header = self.data.at(offset, 24)?;
            if header[0] != 6 || header[1] != 0 {
                return Err(format!("unsupported entry array object at offset: 0x{:08x}", offset));
            }
            let size = (header.u64(8)? as usize).checked_sub(24).ok_or("invalid size of entry array object")?;
            let items = self.data.at(offset + 24, size)?;
            if self.is_compact {
                offsets.extend(items.chunks_exact(4).map(|item| u32::from_le_bytes(item.try_into().unwrap()) as usize));
            } else {
                offsets.extend(items.chunks_exact(8).map(|item| u64::from_le_bytes(item.try_into().unwrap()) as usize));
            }
            offset = header.u64(16)? as usize;
        }
        Ok(offsets)
    }

    /// Reads the content of a data object, which is the name and value of a field.
    fn read_data(&self, offset: usize) -> std::result::Result<std::borrow::Cow<'_, [u8]>, String> {
        let header_size = if self.is_compact { 72 } else { 64 };
        let header = self.data.at(offset, header_size)?;
        if header[0] != 1 {
            return Err(format!("unsupported object type: {} at offset: 0x{:08x}", header[0], offset));
        }
        let size = (header.u64(8)? as usize).checked_sub(header_size).ok_or("invalid size of data object")?;
        let data = self.data.at(offset + header_size, size)?;
        let failure = |error: &dyn std::fmt::Display| {
            format!("unable to decompress data object at offset: 0x{:08x} with error: {}", offset, error)
        };
        Ok(match header[1] {
            0 => data.into(),
            1 => crate::compression::decompress_xz(data).map_err(|error| failure(&error))?.into(),
            2 => {
                let size = data.u64(0)? as usize;
                if size > 1 << 30 {
                    return Err(failure(&"unsupported size"));
                }
                lz4_flex::block::decompress(&data[8..], size).map_err(|error| failure(&error))?.into()
            }
            4 => crate::compression::zstd(data).map_err(|error| failure(&error))?.into(),
            flags => return Err(format!("unsupported object flags: 0x{:02x} at offset: 0x{:08x}", flags, offset)),
        })
    }

    fn read_entry(&self, offset: usize) -> std::result::Result<EventData, String> {
        let header = self.data.at(offset, 64)?;
        if header[0] != 3 || header[1] != 0 {
            return Err(format!("unsupported entry object at offset: 0x{:08x}", offset));
        }
        let size = (header.u64(8)? as usize).checked_sub(64).ok_or("invalid size of entry object")?;
        let items = self.data.at(offset + 64, size)?;

        let mut event = EventData::new("systemd:journal");
        let (mut identifier, mut command, mut pid, mut syslog_pid) = (Value::None, Value::None, None, None);
        for item in items.chunks_exact(if self.is_compact { 4 } else { 16 }) {
            let offset = if self.is_compact { item.u32(0)? as usize } else { item.u64(0)? as usize };
            if offset < self.first_object_offset {
                return Err("object offset should be after hash tables".to_owned());
            }
            let data = self.read_data(offset)?;
            let separator = memchr::memchr(b'=', &data).unwrap_or(data.len());
            let value = data.get(separator + 1..).filter(|value| !value.is_empty());
            let is_text = value.is_none_or(|value| std::str::from_utf8(value).is_ok());
            event.corrupted |= !is_text;
            let text = value.map(utf8_backslash);
            let mut integer = || match text.as_ref()?.trim().parse::<i64>() {
                Ok(value) => Some(Value::from(value)),
                Err(_) => {
                    event.corrupted = true;
                    text.clone().map(Value::from)
                }
            };
            match &data[..separator] {
                b"_AUDIT_LOGINUID" => event.set("audit_login_identifier", text),
                b"_AUDIT_SESSION" => {
                    let value = integer();
                    event.set("audit_session_identifier", value)
                }
                b"_BOOT_ID" => event.set("boot_identifier", text),
                b"_CMDLINE" => event.set("command_line", text),
                b"_SYSTEMD_CGROUP" => event.set("control_group", text),
                b"_CAP_EFFECTIVE" => event.set("effective_capabilities", text),
                b"_EXE" => event.set("executable", text),
                b"SYSLOG_FACILITY" => {
                    let number = text.as_ref().and_then(|text| text.trim().parse::<usize>().ok());
                    let facility = number.and_then(|number| super::text::SYSLOG_FACILITIES.get(number));
                    event.set("facility", facility.map(|name| (*name).to_owned()).or(text))
                }
                b"_GID" => {
                    let value = integer();
                    event.set("group_identifier", value)
                }
                b"_HOSTNAME" => event.set("hostname", text),
                b"_MACHINE_ID" => event.set("machine_identifier", text),
                b"MESSAGE" => event.set("message_body", text),
                b"MESSAGE_ID" => event.set("message_type_identifier", text),
                b"_SYSTEMD_OWNER_UID" => {
                    let value = integer();
                    event.set("owner_user_identifier", value)
                }
                b"_COMM" => {
                    command = text.clone().into();
                    event.set("process_name", text)
                }
                b"SYSLOG_IDENTIFIER" => {
                    identifier = text.into();
                    &mut event
                }
                b"_SELINUX_CONTEXT" => event.set("selinux_context", text),
                b"PRIORITY" => {
                    let value = integer();
                    event.set("severity", value)
                }
                b"_SYSTEMD_INVOCATION_ID" => event.set("systemd_invocation_identifier", text),
                b"_SYSTEMD_SESSION" => event.set("systemd_session_identifier", text),
                b"_SYSTEMD_SLICE" => event.set("systemd_slice", text),
                b"_SYSTEMD_UNIT" => event.set("systemd_unit", text),
                b"_TRANSPORT" => event.set("transport", text),
                b"_UID" => {
                    let value = integer();
                    event.set("user_identifier", value)
                }
                b"_PID" => {
                    pid = integer();
                    &mut event
                }
                b"SYSLOG_PID" => {
                    syslog_pid = integer();
                    &mut event
                }
                b"_SOURCE_REALTIME_TIMESTAMP" => {
                    let time = integer().and_then(|value| value.as_i64());
                    event.set("recorded_time", time.map(Dt::posix_us))
                }
                _ => &mut event,
            };
        }
        let reporter = if identifier.is_none() { command } else { identifier };
        if reporter.as_str().is_some_and(|reporter| reporter != "kernel") {
            event.set("pid", pid.or(syslog_pid).unwrap_or(Value::None));
        }
        event.set("reporter", reporter).set("written_time", Dt::posix_us(header.u64(24)?));
        Ok(event)
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let data = ctx.data;
    let header = data.at(0, 208).map_err(|_| Error::WrongParser)?;
    if !matches!(header.u64(88)?, 208 | 224 | 240 | 256 | 264 | 272) {
        return Err(Error::WrongParser);
    }
    let end = |offset: usize| Ok::<_, String>(header.u64(offset)?.saturating_add(header.u64(offset + 8)?) as usize);
    let journal = Journal {
        data,
        is_compact: header.u32(12)? & INCOMPATIBLE_COMPACT != 0,
        first_object_offset: end(104)?.max(end(120)?),
    };
    for offset in journal.read_entry_offsets(header.u64(176)? as usize)?.into_iter().filter(|offset| *offset != 0) {
        match journal.read_entry(offset) {
            Ok(event) => ctx.emit(NAME, event),
            Err(error) => {
                ctx.warn(NAME, format_args!("unable to parse entry at offset: 0x{:08x} with error: {}", offset, error))
            }
        }
    }
    Ok(())
}
