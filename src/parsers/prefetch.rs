//! Windows Prefetch files.

use crate::bytes::{utf16z, Bytes};
use crate::compression::lzxpress_huffman;
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};
use std::borrow::Cow;

const NAME: &str = "prefetch";

/// Reads a string for which the number of characters is stored.
fn string(data: &[u8], offset: usize, characters: u32) -> Result<String> {
    Ok(utf16z(data.at(offset, characters as usize * 2)?))
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let data: Cow<[u8]> = if ctx.data.starts_with(b"MAM\x04") {
        let size = ctx.data.u32(4)? as usize;
        let data = lzxpress_huffman(ctx.data.tail(8), size)
            .ok_or_else(|| Error::Failure("unable to decompress data".into()))?;
        if data.at(4, 4)? != b"SCCA" {
            return Err(Error::WrongParser);
        }
        data.into()
    } else {
        ctx.data.into()
    };
    let version = data.u32(0)?;
    let executable = utf16z(data.at(16, 60)?);
    let information = data.tail(84);
    let metrics_offset = information.u32(0)? as usize;
    let (times_offset, number_of_times, run_count_offset) = match version {
        17 => (36, 1, 60),
        23 => (44, 1, 68),
        30 if metrics_offset == 0x128 => (44, 8, 116),
        26 | 30 => (44, 8, 124),
        31 => (44, 8, 116),
        _ => return Err(Error::Failure(format!("unsupported format version: {}", version))),
    };
    let strings_offset = information.u32(16)? as usize;
    let strings = data.at(strings_offset, information.u32(20)? as usize)?;
    let filenames: Vec<String> =
        strings.split_inclusive_utf16().map(utf16z).filter(|s| !s.is_empty()).collect();

    let volumes = data.tail(information.u32(24)? as usize);
    let volume_size = match version {
        17 => 40,
        23 | 26 => 104,
        _ => 96,
    };
    let number_of_volumes = information.u32(28)? as usize;
    let mut serial_numbers = Vec::new();
    let mut device_paths = Vec::new();
    let mut path_hints = Vec::new();
    let executable_lower = executable.to_lowercase();
    let is_truncated = executable.chars().count() == 29;
    for index in 0..number_of_volumes {
        let volume = volumes.at(index * volume_size, volume_size)?;
        let device_path = string(volumes, volume.u32(0)? as usize, volume.u32(4)?)?;
        let creation_time = volume.u64(8)?;
        let serial_number = volume.u32(16)?;
        if creation_time != 0 {
            ctx.emit(
                NAME,
                EventData::new("windows:volume:creation")
                    .with("creation_time", Dt::filetime(creation_time))
                    .with("device_path", &device_path)
                    .with("origin", ctx.entry.name())
                    .with("serial_number", serial_number),
            );
        }
        for path in filenames.iter().filter_map(|f| f.strip_prefix(device_path.as_str())) {
            let name = path.rsplit('\\').next().unwrap_or("").to_lowercase();
            if name == executable_lower || is_truncated && name.starts_with(&executable_lower) {
                path_hints.push(path.to_owned());
            }
        }
        serial_numbers.push(Value::from(serial_number));
        device_paths.push(device_path);
    }

    let (metrics_size, name_offset) = if version == 17 { (20, 8) } else { (32, 12) };
    let mut mapped_files = Vec::new();
    for index in 0..information.u32(4)? as usize {
        let metrics = data.at(metrics_offset + index * metrics_size, metrics_size)?;
        let name = utf16z(strings.tail(metrics.u32(name_offset)? as usize));
        if name.is_empty() {
            ctx.warn(NAME, format!("missing filename for file metrics entry: {}", index));
            continue;
        }
        let reference = if version == 17 { 0 } else { metrics.u64(24)? };
        mapped_files.push(if reference == 0 {
            name
        } else {
            format!("{} [{}-{}]", name, reference & 0xffff_ffff_ffff, reference >> 48)
        });
    }
    let mut event = EventData::new("windows:prefetch:execution")
        .with("executable", executable)
        .with("mapped_files", mapped_files)
        .with("number_of_volumes", number_of_volumes)
        .with("path_hints", path_hints)
        .with("prefetch_hash", data.u32(76)?)
        .with("run_count", information.u32(run_count_offset)?)
        .with("version", version)
        .with("volume_device_paths", device_paths)
        .with("volume_serial_numbers", serial_numbers);
    let mut times = Vec::new();
    for index in 0..number_of_times {
        times.push(information.u64(times_offset + index * 8)?);
    }
    if times[0] != 0 {
        event.set("last_run_time", Dt::filetime(times[0]));
    }
    let previous: Vec<Dt> = times[1..].iter().filter(|t| **t != 0).map(|t| Dt::filetime(*t)).collect();
    if !previous.is_empty() {
        event.set("previous_run_times", previous);
    }
    ctx.emit(NAME, event);
    Ok(())
}

trait SplitUtf16 {
    /// Splits after every end-of-string character.
    fn split_inclusive_utf16(&self) -> impl Iterator<Item = &[u8]>;
}

impl SplitUtf16 for [u8] {
    fn split_inclusive_utf16(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self;
        std::iter::from_fn(move || {
            if rest.len() < 2 {
                return None;
            }
            let size = (crate::bytes::utf16_len(rest) + 2).min(rest.len());
            let (head, tail) = rest.split_at(size);
            rest = tail;
            Some(head)
        })
    }
}
