//! Logs with delimiter separated values.

use crate::bytes::{cp1252, Bytes};
use crate::datetime::{parse_iso8601, Dt};
use crate::engine::{Ctx, Error, Result};
use crate::text::{decode_utf16, CsvReader};
use crate::value::EventData;

/// Reads all rows, provided that the first has the expected number of values.
fn rows(data: &[u8], delimiter: u8, columns: usize) -> Result<Vec<(usize, Vec<Vec<u8>>)>> {
    let mut reader = CsvReader::new(data, delimiter);
    let first = reader.next().filter(|(_, row)| row.len() == columns).ok_or(Error::WrongParser)?;
    Ok(std::iter::once(first).chain(reader).collect())
}

fn skip_byte_order_mark(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)
}

fn text(row: &[Vec<u8>], index: usize) -> Option<String> {
    row.get(index).map(|value| cp1252(value))
}

/// Parses the Windows Program Compatibility Assistant logs.
fn parse_windows_pca(
    ctx: &Ctx,
    parser: &str,
    names: &[&'static str],
    [time_index, program_index]: [usize; 2],
) -> Result<()> {
    // PcaGeneralDb0.txt is encoded in UTF-16 little-endian on some versions of Windows.
    let decoded = decode_utf16(ctx.data).map(String::into_bytes);
    let is_utf16 = decoded.is_some();
    let data = decoded.as_deref().unwrap_or(skip_byte_order_mark(ctx.data));
    let text = |value: &Vec<u8>| if is_utf16 { String::from_utf8_lossy(value).into_owned() } else { cp1252(value) };
    for (index, (_, row)) in rows(data, b'|', names.len())?.into_iter().enumerate() {
        let time = row.get(time_index).and_then(|time| parse_iso8601(&text(time), "ms"));
        if index == 0 && (time.is_none() || !row[program_index].contains(&b'\\')) {
            return Err(Error::WrongParser);
        }
        let mut event = EventData::new("windows:pca_log:entry");
        event.corrupted = time.is_none();
        for (name, value) in names.iter().zip(&row) {
            event.set(name, text(value));
        }
        event.set("last_execution_time", time);
        ctx.emit(parser, event);
    }
    Ok(())
}

pub fn parse_windows_pca_dictionary(ctx: &Ctx) -> Result<()> {
    parse_windows_pca(ctx, "winpca_dic", &["executable", "last_execution_time"], [1, 0])
}

pub fn parse_windows_pca_database(ctx: &Ctx) -> Result<()> {
    let names = [
        "last_execution_time",
        "run_status",
        "executable",
        "description",
        "vendor",
        "version",
        "program_identifier",
        "exit_code",
    ];
    parse_windows_pca(ctx, "winpca_db0", &names, [0, 2])
}

pub fn parse_network_miner(ctx: &Ctx) -> Result<()> {
    const COLUMNS: [&str; 13] = [
        "source_ip",
        "source_port",
        "destination_ip",
        "destination_port",
        "filename",
        "file_path",
        "file_size",
        "",
        "file_md5",
        "",
        "file_details",
        "",
        "written_time",
    ];
    for (index, (_, row)) in rows(skip_byte_order_mark(ctx.data), b',', COLUMNS.len())?.into_iter().enumerate() {
        let time = text(&row, 12).unwrap_or_default();
        if time == "Timestamp" {
            continue;
        }
        let time = parse_iso8601(&time, "us");
        if index == 0 && time.is_none() {
            return Err(Error::WrongParser);
        }
        let mut event = EventData::new("networkminer:fileinfos:file");
        event.corrupted = time.is_none();
        for (index, name) in COLUMNS.iter().enumerate().filter(|(_, name)| !name.is_empty()) {
            event.set(name, text(&row, index));
        }
        event.set("written_time", time);
        ctx.emit("networkminer_fileinfo", event);
    }
    Ok(())
}

/// Parses a date and time such as "9/27/2013" and "2:42:26 PM".
fn parse_mcafee_time(date: &str, time: &str) -> Option<Dt> {
    let numbers = |text: &str, separator: char| {
        let values: Option<Vec<u32>> = text.split(separator).map(|n| n.trim().parse().ok()).collect();
        values.filter(|values| values.len() == 3)
    };
    let date = numbers(date, '/')?;
    let (time, suffix) = time.split_once(' ')?;
    let time = numbers(time, ':')?;
    let hours = match (suffix, time[0] % 12) {
        _ if time[0] > 12 => return None,
        ("AM", hours) => hours,
        ("PM", hours) => hours + 12,
        _ => return None,
    };
    Some(Dt::elements(date[2] as i32, date[0], date[1], hours, time[1], time[2])?.local())
}

pub fn parse_mcafee(ctx: &Ctx) -> Result<()> {
    let data = skip_byte_order_mark(ctx.data);
    // Like Plaso, the byte order mark is part of the first row.
    let start = |offset| if offset == 0 { 0 } else { ctx.data.len() - data.len() + offset };
    for (index, (offset, row)) in rows(data, b'\t', 8)?.into_iter().enumerate() {
        let text = |index: usize| row.get(index).map(|value| String::from_utf8_lossy(value).into_owned());
        let time = text(0).zip(text(1)).and_then(|(date, time)| parse_mcafee_time(&date, &time));
        let status = text(2).unwrap_or_default();
        let is_supported = status.contains("Access Protection") || status.contains("Would be blocked");
        if index == 0 && (time.is_none() || !is_supported) {
            return Err(Error::WrongParser);
        }
        let mut event = EventData::new("av:mcafee:accessprotectionlog");
        event.corrupted = time.is_none();
        event
            .set("action", text(7))
            .set("filename", text(4))
            .set("offset", start(offset))
            .set("rule", text(6))
            .set("status", status.trim_end())
            .set("trigger_location", text(5))
            .set("username", text(3))
            .set("written_time", time);
        ctx.emit("mcafee_protection", event);
    }
    Ok(())
}

/// Parses a time that consists of 6 hexadecimal numbers.
fn parse_symantec_time(text: &str) -> Option<Dt> {
    if text.len() != 12 || !text.is_ascii() {
        return None;
    }
    let number = |index: usize| u32::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok();
    let time = Dt::elements(1970 + number(0)? as i32, number(1)? + 1, number(2)?, number(3)?, number(4)?, number(5)?)?;
    Some(time.local())
}

pub fn parse_symantec(ctx: &Ctx) -> Result<()> {
    const COLUMNS: [&str; 60] = [
        "timestamp",
        "event_code",
        "category",
        "logger",
        "hostname",
        "username",
        "virus",
        "file_path",
        "action1",
        "action2",
        "action0",
        "virustype",
        "flags",
        "description",
        "scan_identifier",
        "new_ext",
        "group_identifier",
        "event_fields",
        "vbin_identifier",
        "virus_identifier",
        "quarfwd_status",
        "access",
        "snd_status",
        "compressed",
        "depth",
        "still_infected",
        "definfo",
        "def_sequence_number",
        "cleaninfo",
        "deleteinfo",
        "backup_identifier",
        "parent",
        "identifier",
        "client_group",
        "address",
        "domain_name",
        "ntdomain",
        "mac_address",
        "version",
        "remote_machine",
        "remote_ip_address",
        "action1_status",
        "action2_status",
        "license_feature_name",
        "license_feature_version",
        "license_serial_number",
        "license_fulfillment_identifier",
        "license_start_date",
        "license_expiration_date",
        "license_lifecycle",
        "license_seats_total",
        "license_seats",
        "error_code",
        "license_seats_delta",
        "status",
        "domain_identifier",
        "log_session_identifier",
        "vbin_session_identifier",
        "login_domain",
        "extra",
    ];
    let data = skip_byte_order_mark(ctx.data);
    // Like Plaso, the byte order mark is part of the first row.
    let start = |offset| if offset == 0 { 0 } else { ctx.data.len() - data.len() + offset };
    for (index, (offset, row)) in rows(data, b',', COLUMNS.len())?.into_iter().enumerate() {
        let time = parse_symantec_time(&text(&row, 0).unwrap_or_default());
        if index == 0 {
            let is_in = |index, range: std::ops::RangeInclusive<u32>| {
                text(&row, index).and_then(|v| v.trim().parse().ok()).is_some_and(|v| range.contains(&v))
            };
            if time.is_none() || !is_in(1, 1..=77) || !is_in(2, 1..=4) {
                return Err(Error::WrongParser);
            }
        }
        let mut event = EventData::new("av:symantec:scanlog");
        event.corrupted = time.is_none();
        for (index, name) in COLUMNS.iter().enumerate().skip(1) {
            event.set(name, text(&row, index).filter(|value| !value.is_empty()));
        }
        let fields = text(&row, 17).unwrap_or_default();
        event
            .set("event_fields", fields.split('\t').map(str::to_owned).collect::<Vec<_>>())
            .set("last_written_time", time)
            .set("offset", start(offset));
        ctx.emit("symantec_scanlog", event);
    }
    Ok(())
}

/// Parses the logs of Trend Micro Office Scan.
///
/// The values of the integer columns are converted, unnamed columns are ignored.
fn parse_trend_micro(
    ctx: &Ctx,
    parser: &str,
    data_type: &'static str,
    columns: &[&'static str],
    integers: &[&str],
    (minimum, time_index): (usize, usize),
    is_supported: fn(&[&str]) -> bool,
) -> Result<()> {
    const DELIMITER: &str = "<;>";
    let data = skip_byte_order_mark(ctx.data);
    if data.at(8, DELIMITER.len()).ok() != Some(DELIMITER.as_bytes()) {
        return Err(Error::WrongParser);
    }
    let mut offset = ctx.data.len() - data.len();
    for (index, line) in data.split_inclusive(|b| *b == b'\n').enumerate() {
        let decoded = cp1252(line);
        let values: Vec<&str> = decoded.trim().split(DELIMITER).collect();
        let parse_time = || {
            let (date, time) = (values[0], values[1]);
            if date.len() != 8 || !matches!(time.len(), 3 | 4) || !date.is_ascii() || !time.is_ascii() {
                return None;
            }
            let number = |text: &str| text.parse::<u32>().ok();
            let (hours, minutes) = time.split_at(time.len() - 2);
            let (month, day) = (number(&date[4..6])?, number(&date[6..])?);
            let time = Dt::elements(number(&date[..4])? as i32, month, day, number(hours)?, number(minutes)?, 0)?;
            Some(time.precision("1min").local())
        };
        let is_valid = if index == 0 {
            values.len() == columns.len() && parse_time().is_some() && is_supported(&values)
        } else {
            (minimum..=columns.len()).contains(&values.len())
        };
        if !is_valid {
            return Err(if index == 0 { Error::WrongParser } else { "unsupported number of values".to_owned().into() });
        }
        let time = match values.get(time_index) {
            Some(time) => time.trim().parse::<i64>().ok().map(Dt::posix),
            None => parse_time(),
        };
        let mut event = EventData::new(data_type);
        event.corrupted = time.is_none();
        event.set("offset", offset).set("written_time", time);
        for (name, value) in columns.iter().zip(&values).filter(|(name, _)| !name.is_empty()) {
            if integers.contains(name) {
                let value = value.trim().parse::<i64>().ok();
                event.corrupted |= value.is_none();
                event.set(name, value);
            } else {
                event.set(name, *value);
            }
        }
        ctx.emit(parser, event);
        offset += line.len();
    }
    Ok(())
}

pub fn parse_trend_micro_virus_detection(ctx: &Ctx) -> Result<()> {
    let columns = ["", "", "threat", "action", "scan_type", "", "path", "filename", "", "", "", ""];
    let is_supported = |values: &[&str]| values[3].trim().parse().is_ok_and(|action| matches!(action, 0..=8 | 10..=16 | 25));
    let integers = ["action", "scan_type"];
    parse_trend_micro(ctx, "trendmicro_vd", "av:trendmicro:scan", &columns, &integers, (8, 9), is_supported)
}

pub fn parse_trend_micro_web_reputation(ctx: &Ctx) -> Result<()> {
    let columns = [
        "",
        "",
        "block_mode",
        "url",
        "group_code",
        "group_name",
        "credibility_rating",
        "policy_identifier",
        "application_name",
        "credibility_score",
        "ip",
        "threshold",
        "",
        "",
    ];
    let integers = ["block_mode", "credibility_rating", "credibility_score", "policy_identifier", "threshold"];
    let is_supported = |values: &[&str]| matches!(values[2].trim(), "0" | "1");
    parse_trend_micro(ctx, "trendmicro_url", "av:trendmicro:webrep", &columns, &integers, (12, 12), is_supported)
}
