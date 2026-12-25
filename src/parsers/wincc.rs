//! Siemens WinCC and SIMATIC logs.

use crate::bytes::utf16;
use crate::datetime::{parse_iso8601, Dt, Sub};
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

/// Parses a SIMATIC S7 protocol suite log.
pub fn parse_simatic_s7(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "simatic_s7";
    const FIRST_LINES: [&str; 3] = ["Log starting ...", "| LogFileName", "| LogFileCount"];
    if !ctx.data.first().is_some_and(u8::is_ascii_digit) || ctx.data.get(19) != Some(&b',') {
        return Err(Error::WrongParser);
    }
    let text = String::from_utf8_lossy(ctx.data);
    let mut lines = text.split_inclusive("\r\n");
    let has_first_lines = FIRST_LINES.iter().all(|start| lines.next().is_some_and(|line| line.contains(start)));
    if !has_first_lines {
        return Err(Error::WrongParser);
    }
    for line in text.split_inclusive("\r\n") {
        let Some((time, message)) = line.split_once(',') else {
            return Err("unsupported line".to_owned().into());
        };
        let time = parse_iso8601(time, "s");
        let mut event = EventData::new("wincc:simatic_s7:entry");
        event.corrupted = time.is_none();
        event.set("creation_time", time).set("message_body", message.trim());
        ctx.emit(PARSER, event);
    }
    Ok(())
}

fn parse_time(date: &str, time: &str) -> Option<Dt> {
    let numbers = |text: &str, separator| {
        text.split(separator).map(|n: &str| n.trim().parse::<u32>().ok()).collect::<Option<Vec<u32>>>()
    };
    let (date, time) = (numbers(date, '.')?, numbers(time, ':')?);
    let ([day, month, year], [hours, minutes, seconds, milliseconds]) = (date.as_slice(), time.as_slice()) else {
        return None;
    };
    let fraction = Sub::Milli(Some(*milliseconds).filter(|m| *m < 1000)?);
    Some(Dt::elements_sub(*year as i32, *month, *day, *hours, *minutes, *seconds, fraction)?.local())
}

/// Parses a WinCC system log.
pub fn parse_system_log(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "wincc_sys";
    const END_OF_LOG: &str = "======>";
    if !matches!(ctx.data, [b'0'..=b'9' | b'=', 0, ..]) {
        return Err(Error::WrongParser);
    }
    let text = utf16(ctx.data);
    // The log ends at the first empty line.
    let lines = text.split("\r\n").map(str::trim).take_while(|line| !line.is_empty());
    let mut is_first = true;
    for line in lines.filter(|line| !line.starts_with(END_OF_LOG)) {
        let values: Vec<&str> = line.split(',').collect();
        let [identifier, date, time, event_number, _, _, hostname, source, message @ ..] = values.as_slice() else {
            if is_first {
                return Err(Error::WrongParser);
            }
            ctx.warn(PARSER, "invalid number of values in line");
            continue;
        };
        let identifier = identifier.trim().parse::<i64>().ok();
        let event_number = event_number.trim().parse::<i64>().ok();
        let time = parse_time(date, time);
        let has_values = message.len() >= 2 && identifier.is_some() && event_number.is_some() && time.is_some();
        let is_hostname = (1..=16).contains(&hostname.len()) && !hostname.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']);
        if is_first && (!has_values || !is_hostname) {
            return Err(Error::WrongParser);
        }
        is_first = false;
        ctx.emit(
            PARSER,
            EventData::new("wincc:sys_log:entry")
                .with("creation_time", time)
                .with("event_number", event_number)
                .with("log_hostname", *hostname)
                .with("log_identifier", identifier)
                .with("message_body", message.join(" "))
                .with("source_device", *source),
        );
    }
    if is_first {
        return Err(Error::WrongParser);
    }
    Ok(())
}
