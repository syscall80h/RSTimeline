//! Ivanti Connect Secure logs (.vc0).

use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

const PARSER: &str = "ivanti_vc0";

/// Returns the type of the log based on the name of the file.
fn log_type(name: &str) -> Option<&'static str> {
    const TYPES: [&str; 6] = ["access", "admin", "diagnosticlog", "events", "policytrace", "sensorslog"];
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(".old").unwrap_or(&name).strip_suffix(".vc0")?;
    let (_, log_type) = name.rsplit_once('.')?;
    TYPES.into_iter().find(|name| *name == log_type)
}

fn is_message_code(text: &str) -> bool {
    text.len() == 8 && text.bytes().enumerate().all(|(i, b)| if i < 3 { b.is_ascii_uppercase() } else { b.is_ascii_digit() })
}

/// Joins the fields that are not available as another attribute.
fn message_body(fields: &[&str], metadata: &[Option<&str>]) -> Option<String> {
    const MAXIMUM_NUMBER_OF_VALUES: usize = 8;
    let values: Vec<&str> = fields
        .iter()
        .map(|field| field.trim())
        .filter(|field| !field.is_empty())
        .skip_while(|field| metadata.contains(&Some(*field)))
        .collect();
    if values.is_empty() {
        return None;
    }
    let (values, more) = values.split_at(values.len().min(MAXIMUM_NUMBER_OF_VALUES));
    let mut body = values.join(" | ");
    if !more.is_empty() {
        body.push_str(&format!(" | ... ({} more fields)", more.len()));
    }
    Some(body)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const HEADER_SIZE: usize = 8192;
    let log_type = log_type(ctx.entry.name()).ok_or(Error::WrongParser)?;
    let (header, records) = ctx.data.split_at_checked(HEADER_SIZE).ok_or(Error::WrongParser)?;
    if header[..8] != *b"\x05\0\0\0\x01\0\0\0" || header[8..].iter().any(|b| *b != 0) {
        return Err(Error::WrongParser);
    }
    for record in records.split(|b| *b == 5).filter(|record| !record.is_empty()) {
        let text = String::from_utf8_lossy(record);
        let fields: Vec<&str> = text.split('\t').collect();
        let identifier = fields[0];
        let number = |text: &str| i64::from_str_radix(text.trim(), 16).ok();
        let numbers = identifier.split_once('.').and_then(|(time, line)| Some((number(time)?, number(line)?)));
        let Some((time, line_number)) = numbers.filter(|_| fields.len() >= 3) else {
            ctx.warn(PARSER, format!("unsupported record: {}", identifier));
            continue;
        };
        let field = |index: usize| fields.get(index).copied().filter(|field| !field.is_empty());
        let message_code = std::iter::once(&fields[2]).chain(&fields).map(|f| f.trim()).find(|f| is_message_code(f));
        let address = field(5).and_then(|field| field.trim().parse::<std::net::IpAddr>().ok()).map(|a| a.to_string());
        let metadata = [address.as_deref(), field(4), field(6)];
        let mut event = EventData::new("ivanti:connect_secure:vc0:record");
        event.corrupted = message_code.is_none();
        event
            .set("authentication_realm", field(4))
            .set("hostname", field(1))
            .set("line_number", line_number)
            .set("log_type", log_type)
            .set("message_body", message_body(fields.get(5..).unwrap_or(&[]), &metadata))
            .set("message_code", message_code)
            .set("record_identifier", identifier)
            .set("recorded_time", Dt::posix(time))
            .set("username", field(6))
            .set("ip_address", address);
        ctx.emit(PARSER, event);
    }
    Ok(())
}
