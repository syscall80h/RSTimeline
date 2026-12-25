//! Small Windows metadata files: scheduled tasks (.job), recycle bin and restore points.

use crate::bytes::{cp1252z, utf16z, Bytes, Truncated};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

fn wrong(_: Truncated) -> Error {
    Error::WrongParser
}

fn filetime(time: u64) -> Option<Dt> {
    (time != 0).then(|| Dt::filetime(time))
}

pub fn parse_winjob(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "winjob";
    const PRODUCT_VERSIONS: [u16; 8] = [0x400, 0x500, 0x501, 0x600, 0x601, 0x602, 0x603, 0xa00];
    let d = ctx.data;
    if !PRODUCT_VERSIONS.contains(&d.u16(0).map_err(wrong)?) || d.u16(2).map_err(wrong)? != 1 {
        return Err(Error::WrongParser);
    }
    let last_run_time = d.at(52, 16).map_err(wrong)?;
    let mut offset = 70;
    let mut texts = [const { None }; 5];
    for text in &mut texts {
        let size = d.u16(offset).map_err(wrong)? as usize * 2;
        *text = Some(utf16z(d.at(offset + 2, size).map_err(wrong)?)).filter(|t| !t.is_empty());
        offset += 2 + size;
    }
    // User data and reserved data.
    for _ in 0..2 {
        offset += 2 + d.u16(offset).map_err(wrong)? as usize;
    }
    let number_of_triggers = d.u16(offset).map_err(wrong)?;
    offset += 2;

    let [application, parameters, working_directory, username, comment] = &texts;
    let event = |data_type| {
        EventData::new(data_type)
            .with("application", application.clone())
            .with("parameters", parameters.clone())
            .with("working_directory", working_directory.clone())
            .with("username", username.clone())
            .with("comment", comment.clone())
    };
    let mut job = event("windows:tasks:job");
    if last_run_time.iter().any(|b| *b != 0) {
        let time = Dt::systemtime(std::array::from_fn(|i| last_run_time.u16(i * 2).unwrap()));
        if time.is_none() {
            ctx.warn(NAME, "invalid last run time");
            job.corrupted = true;
        }
        job.set("last_run_time", time);
    }
    ctx.emit(NAME, job);

    for index in 0..number_of_triggers {
        let Ok(trigger) = d.at(offset, 48) else {
            ctx.warn(NAME, format!("unable to parse trigger: {}", index));
            break;
        };
        offset += 48;
        let value = |offset| trigger.u16(offset).unwrap() as u32;
        let mut data = event("windows:tasks:trigger").with("trigger_type", trigger.u32(32)?);
        for (name, precision, [year, month, day, hours, minutes]) in [
            ("start_time", "1min", [value(4), value(6), value(8), value(16), value(18)]),
            ("end_time", "1d", [value(10), value(12), value(14), 0, 0]),
        ] {
            if [year, month, day, hours, minutes] == [0; 5] {
                continue;
            }
            match Dt::elements(year as i32, month, day, hours, minutes, 0) {
                Some(time) => drop(data.set(name, time.precision(precision).local())),
                None => {
                    ctx.warn(NAME, format!("invalid trigger {}", name));
                    data.corrupted = true;
                }
            }
        }
        ctx.emit(NAME, data);
    }
    Ok(())
}

pub fn parse_recycle_bin(ctx: &Ctx) -> Result<()> {
    let d = ctx.data;
    if !ctx.entry.name().starts_with("$I") {
        return Err(Error::WrongParser);
    }
    let deletion_time = d.u64(16).map_err(wrong)?;
    let name = match d.u64(0).map_err(wrong)? {
        1 => Ok(d.tail(24)),
        2 => d.u32(24).and_then(|size| d.at(28, size as usize * 2)),
        _ => return Err(Error::WrongParser),
    };
    let mut event = EventData::new("windows:metadata:deleted_item")
        .with("file_size", d.u64(8)?)
        .with("deletion_time", filetime(deletion_time));
    match name {
        Ok(name) => drop(event.set("original_filename", utf16z(name))),
        Err(_) => {
            ctx.warn("recycle_bin", "unable to parse original filename");
            event.corrupted = true;
        }
    }
    ctx.emit("recycle_bin", event);
    Ok(())
}

pub fn parse_recycle_bin_info2(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "recycle_bin_info2";
    const HEADER_SIZE: usize = 20;
    const UNICODE_NAME_OFFSET: usize = 280;
    let d = ctx.data;
    if !ctx.entry.name().starts_with("INFO2") {
        return Err(Error::WrongParser);
    }
    let record_size = d.u32(12).map_err(wrong)? as usize;
    if d.u32(0)? != 5 || !matches!(record_size, 280 | 800) {
        return Err(Error::Failure("unsupported file header".into()));
    }
    let mut offset = HEADER_SIZE;
    while offset < d.len() {
        let record = d.at(offset, record_size)?;
        let short_name = cp1252z(&record[..260]);
        let mut event = EventData::new("windows:metadata:deleted_item")
            .with("record_index", record.u32(260)?)
            .with("drive_number", record.u32(264)?)
            .with("deletion_time", filetime(record.u64(268)?))
            .with("file_size", record.u32(276)?);
        let name = utf16z(record.tail(UNICODE_NAME_OFFSET));
        // Plaso uses the offset of the Unicode name when there is one.
        event.set("offset", if record_size > UNICODE_NAME_OFFSET { offset + UNICODE_NAME_OFFSET } else { offset });
        if name.is_empty() {
            event.set("original_filename", short_name);
        } else {
            if name != short_name {
                event.set("short_filename", short_name);
            }
            event.set("original_filename", name);
        }
        ctx.emit(NAME, event);
        offset += record_size;
    }
    Ok(())
}

pub fn parse_restore_point(ctx: &Ctx) -> Result<()> {
    let d = ctx.data;
    if !ctx.entry.name().eq_ignore_ascii_case("rp.log") || d.len() < 24 {
        return Err(Error::WrongParser);
    }
    ctx.emit(
        "rplog",
        EventData::new("windows:restore_point:info")
            .with("restore_point_event_type", d.u32(0)?)
            .with("restore_point_type", d.u32(4)?)
            .with("sequence_number", d.u64(8)?)
            .with("description", utf16z(&d[16..]))
            .with("creation_time", filetime(d.u64(d.len() - 8)?)),
    );
    Ok(())
}
