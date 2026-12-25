//! Application compatibility database (AMCache.hve).

use super::{event, Plugin, Reg, R};
use crate::datetime::Dt;
use crate::regf::{Key, Object, RegValue};
use crate::value::{EventData, Value};

pub const PLUGIN: Plugin = Plugin { name: "amcache", paths: &["\\Root"], parse };

const APPLICATION_VALUES: &[(&str, &str)] = &[
    ("FileId", "file_identifier"),
    ("LowerCaseLongPath", "full_path"),
    ("Name", "filename"),
    ("ProductName", "product_name"),
    ("ProductVersion", "file_version"),
    ("ProgramId", "program_identifier"),
    ("Publisher", "company_name"),
    ("Size", "file_size"),
];
const FILE_VALUES: &[(&str, &str)] = &[
    ("0", "product_name"),
    ("1", "company_name"),
    ("3", "language_code"),
    ("5", "file_version"),
    ("6", "file_size"),
    ("c", "file_description"),
    ("15", "full_path"),
    ("100", "program_identifier"),
    ("101", "sha1"),
];
const PROGRAM_VALUES: &[(&str, &str)] = &[
    ("0", "name"),
    ("1", "version"),
    ("2", "publisher"),
    ("3", "language_code"),
    ("6", "entry_type"),
    ("7", "uninstall_key"),
    ("d", "file_paths"),
    ("f", "product_code"),
    ("10", "package_code"),
    ("11", "msi_product_code"),
    ("12", "msi_package_code"),
];

fn value(reg: &Reg, key: &Key, name: &str) -> std::result::Result<Value, String> {
    let Some(value) = key.value(name) else { return Ok(Value::None) };
    if value.data()?.is_empty() {
        return Ok("(empty)".into());
    }
    Ok(value.object().map(Value::from).unwrap_or_else(|e| {
        reg.warn("amcache", key, e);
        Value::None
    }))
}

fn set_values(reg: &Reg, key: &Key, names: &[(&str, &'static str)], event: &mut EventData) -> R {
    for (name, attribute) in names {
        event.set(attribute, value(reg, key, name)?);
    }
    Ok(())
}

/// Integer value converted to a time.
fn time(key: &Key, name: &str, convert: fn(i64) -> Dt) -> std::result::Result<Option<Dt>, String> {
    Ok(match key.value(name).map(|v| v.object()).transpose()? {
        Some(Object::Integer(v)) => Some(convert(v)),
        _ => None,
    })
}

/// Parses a "MM/DD/YYYY hh:mm:ss" string.
pub fn parse_us_date(s: &str) -> Option<(i32, u32, u32, u32, u32, u32)> {
    let b = s.as_bytes();
    let number = |start: usize, len: usize| -> Option<u32> {
        let digits = b.get(start..start + len)?;
        digits.iter().all(u8::is_ascii_digit).then(|| digits.iter().fold(0, |a, d| a * 10 + (d - b'0') as u32))
    };
    let separators = [(2, b'/'), (5, b'/'), (10, b' '), (13, b':'), (16, b':')];
    if separators.iter().any(|&(i, c)| b.get(i) != Some(&c)) {
        return None;
    }
    Some((number(6, 4)? as i32, number(0, 2)?, number(3, 2)?, number(11, 2)?, number(14, 2)?, number(17, 2)?))
}

fn date_string(reg: &Reg, key: &Key, value: &RegValue, event: &mut EventData) -> Option<Dt> {
    let text = value.text()?;
    let parsed = parse_us_date(&text);
    let date_time = parsed.and_then(|(y, mo, d, h, mi, s)| Dt::elements(y, mo, d, h, mi, s));
    if date_time.is_none() {
        event.corrupted |= parsed.is_some();
        reg.warn("amcache", key, format!("unsupported {} value data: {}", value.name, text));
    }
    date_time
}

fn application(reg: &Reg, key: &Key) -> R {
    let mut event = EventData::new("windows:registry:amcache");
    set_values(reg, key, APPLICATION_VALUES, &mut event)?;
    for (name, attribute) in [
        ("InstallDate", "installation_time"),
        ("InstallDateMsi", "msi_installation_time"),
        ("LinkDate", "link_time"),
    ] {
        if let Some(value) = key.value(name) {
            let time = date_string(reg, key, &value, &mut event);
            event.set(attribute, time);
        }
    }
    event.set("application_key_last_written_time", key.written());
    reg.emit("amcache", event);
    Ok(())
}

fn file_reference(name: &str) -> Option<String> {
    if name.contains("0000") {
        let mut parts = name.split("0000");
        let (sequence, entry) = (parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let entry = i64::from_str_radix(entry, 16).ok()?;
        return Some(format!("{}-{}", entry, i64::from_str_radix(sequence, 16).ok()?));
    }
    Some(i64::from_str_radix(name, 16).ok()?.to_string())
}

fn file(reg: &Reg, key: &Key) -> R {
    let filetime = |v: i64| Dt::filetime(v as u64);
    let mut event = EventData::new("windows:registry:amcache");
    event.set("file_reference", file_reference(&key.name));
    set_values(reg, key, FILE_VALUES, &mut event)?;
    if let Some(sha1) = event.get("sha1").and_then(Value::as_str).and_then(|s| s.strip_prefix("0000")) {
        let sha1 = sha1.to_owned();
        event.set("sha1", sha1);
    }
    event.set("last_written_time", time(key, "17", filetime)?);
    event.set("file_creation_time", time(key, "12", filetime)?);
    event.set("file_modification_time", time(key, "11", filetime)?);
    event.set("link_time", time(key, "f", |v| Dt::posix(v))?);
    reg.emit("amcache", event);
    Ok(())
}

fn program(reg: &Reg, key: &Key) -> R {
    let mut event = EventData::new("windows:registry:amcache:programs");
    set_values(reg, key, PROGRAM_VALUES, &mut event)?;
    event.set("installation_time", time(key, "a", |v| Dt::posix(v))?);
    reg.emit("amcache", event);
    Ok(())
}

fn all_keys(reg: &Reg, key: &Key) -> R {
    let default = event("windows:registry:key_value", key).with("values", reg.values(key, &[])?);
    reg.emit("amcache", default);
    key.sub_keys().iter().try_for_each(|k| all_keys(reg, k))
}

fn parse(reg: &Reg, root: &Key) -> R {
    reg.default_event_of("amcache", root, &[])?;
    for key in root.sub_keys() {
        all_keys(reg, &key)?;
        match key.name.as_str() {
            "File" => {
                for volume in key.sub_keys() {
                    volume.sub_keys().iter().try_for_each(|k| file(reg, k))?;
                }
            }
            "InventoryApplicationFile" => key.sub_keys().iter().try_for_each(|k| application(reg, k))?,
            "Programs" => key.sub_keys().iter().try_for_each(|k| program(reg, k))?,
            _ => {}
        }
    }
    Ok(())
}
