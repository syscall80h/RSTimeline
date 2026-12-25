//! Login records of Linux and macOS.

use crate::bytes::{cp1252z, ipv6_full, Bytes, Truncated};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

/// Layout of the entries, which depends on the architecture.
#[derive(Clone, Copy)]
enum Layout {
    Linux32,
    Linux64BigEndian,
    Linux64,
}

struct Entry {
    login_type: i32,
    pid: u32,
    terminal: String,
    terminal_identifier: u32,
    username: String,
    hostname: String,
    exit_status: i16,
    seconds: i64,
    microseconds: i64,
    address: [u8; 16],
}

impl Layout {
    fn entry_size(self) -> usize {
        match self {
            Layout::Linux32 => 384,
            _ => 400,
        }
    }

    fn read(self, data: &[u8]) -> std::result::Result<Entry, Truncated> {
        let data = data.at(0, self.entry_size())?;
        let text = |offset, size| cp1252z(&data[offset..offset + size]).trim_end().to_owned();
        let (login_type, pid, terminal_identifier, exit_status) = match self {
            Layout::Linux64BigEndian => (data.i16be(0)? as i32, data.u32be(4)?, data.u32be(40)?, data.i16be(334)?),
            _ => (data.i32(0)?, data.u32(4)?, data.u32(40)?, data.i16(334)?),
        };
        let (seconds, microseconds, address) = match self {
            Layout::Linux32 => (data.i32(340)? as i64, data.i32(344)? as i64, data.array(348)?),
            Layout::Linux64BigEndian => (data.i64be(344)?, data.i64be(352)?, data.array(360)?),
            Layout::Linux64 => (data.i64(344)?, data.i64(352)?, data.array(360)?),
        };
        Ok(Entry {
            login_type,
            pid,
            terminal: text(8, 32),
            terminal_identifier,
            username: text(44, 32),
            hostname: text(76, 256),
            exit_status,
            seconds,
            microseconds,
            address,
        })
    }

    /// Counts the valid entries at the start of the file, 0 if the first is not valid.
    fn count_valid(self, data: &[u8]) -> usize {
        let is_valid = |entry: &Entry| {
            (0..=8).contains(&entry.login_type)
                && (0..1_000_000).contains(&entry.microseconds)
                && (entry.login_type == 0 || entry.terminal_identifier != 0 || !entry.terminal.is_empty())
        };
        let mut entries = data.chunks_exact(self.entry_size()).take(16).filter_map(|entry| self.read(entry).ok()).peekable();
        if !entries.peek().is_some_and(is_valid) {
            return 0;
        }
        entries.filter(|entry| entry.login_type != 0 && is_valid(entry)).count()
    }
}

fn terminal_name(terminal: String) -> Option<String> {
    match terminal.as_str() {
        "" => None,
        "~" => Some("system boot".to_owned()),
        _ => Some(terminal),
    }
}

pub fn parse_utmp(ctx: &Ctx) -> Result<()> {
    let mut best = None;
    let mut best_count = 1;
    for layout in [Layout::Linux32, Layout::Linux64BigEndian, Layout::Linux64] {
        let count = layout.count_valid(ctx.data);
        if count > best_count {
            best = Some(layout);
            best_count = count;
        }
    }
    let layout = best.ok_or(Error::WrongParser)?;
    for (index, data) in ctx.data.chunks_exact(layout.entry_size()).enumerate() {
        let offset = index * layout.entry_size();
        let entry = layout.read(data)?;
        if !(0..=9).contains(&entry.login_type) {
            ctx.warn("utmp", format_args!("unsupported type: {} at offset: 0x{:08x}", entry.login_type, offset));
            continue;
        }
        let address = match entry.address {
            [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] => format!("{}.{}.{}.{}", a, b, c, d),
            address => ipv6_full(&address),
        };
        let hostname = if matches!(entry.hostname.as_str(), "" | ":0") { "localhost" } else { &entry.hostname };
        ctx.emit(
            "utmp",
            EventData::new("linux:utmp:event")
                .with("exit_status", entry.exit_status)
                .with("hostname", hostname)
                .with("ip_address", address)
                .with("login_type", entry.login_type)
                .with("offset", offset)
                .with("pid", entry.pid)
                .with("terminal", terminal_name(entry.terminal))
                .with("terminal_identifier", entry.terminal_identifier)
                .with("username", Some(entry.username).filter(|username| !username.is_empty()))
                .with("written_time", Dt::posix_us(entry.seconds as i128 * 1_000_000 + entry.microseconds as i128)),
        );
    }
    Ok(())
}

pub fn parse_utmpx(ctx: &Ctx) -> Result<()> {
    const ENTRY_SIZE: usize = 628;
    const HEADER_TYPE: i16 = 10;
    if !matches!(ctx.data.i16(296), Ok(HEADER_TYPE)) {
        return Err(Error::WrongParser);
    }
    for (index, data) in ctx.data.chunks_exact(ENTRY_SIZE).enumerate().skip(1) {
        let login_type = data.i16(296)?;
        if !(0..12).contains(&login_type) {
            ctx.warn("utmpx", format_args!("unsupported type: {} at offset: 0x{:08x}", login_type, index * ENTRY_SIZE));
            continue;
        }
        let text = |offset, size| Some(cp1252z(&data[offset..offset + size]).trim_end().to_owned()).filter(|t| !t.is_empty());
        ctx.emit(
            "utmpx",
            EventData::new("macos:utmpx:entry")
                .with("hostname", text(308, 256).unwrap_or_else(|| "localhost".to_owned()))
                .with("login_type", login_type)
                .with("offset", index * ENTRY_SIZE)
                .with("pid", data.u32(292)?)
                .with("terminal", text(260, 32).and_then(terminal_name))
                .with("terminal_identifier", data.u32(256)?)
                .with("username", text(0, 256))
                .with("written_time", Dt::posix_us(data.i32(300)? as i64 * 1_000_000 + data.i32(304)? as i64)),
        );
    }
    Ok(())
}
