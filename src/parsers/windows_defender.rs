//! Windows Defender scan DetectionHistory files.

use std::collections::HashMap;

use crate::bytes::{guid, utf16z, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Result};
use crate::value::{EventData, Value};

const PARSER: &str = "windefender_history";

/// Name of an attribute by set and index of the value.
fn attribute_name(set: usize, index: usize) -> Option<&'static str> {
    Some(match (set, index) {
        (0, 0) => "threat_identifier",
        (1, 1) => "threat_name",
        (1, 3) => "severity",
        (1, 4) => "category",
        (1, 7) => "threat_status",
        (2, 6) => "last_threat_status_change_time",
        (2, 12) => "host_and_user",
        (2, 14) => "process",
        (2, 18) => "initial_detection_time",
        (2, 20) => "remediation_time",
        (2, 24) => "remediation_account",
        _ => return None,
    })
}

/// Reads the names and values of the threat tracking data.
fn read_threat_tracking(data: &[u8], values: &mut HashMap<String, Value>) -> Result<()> {
    let first = data.u32(0)? as usize;
    let (mut offset, end) = if first == 1 { (data.u32(4)? as usize + 4, data.u32(12)? as usize) } else { (4, first) };
    while offset < end {
        let name = data.at(offset + 4, data.u32(offset)? as usize)?;
        offset += 4 + name.len();
        let name = utf16z(name);
        let value_type = data.u32(offset)?;
        offset += 4;
        let (value, size) = match value_type {
            3 => (data.u32(offset)?.into(), 4),
            4 => (data.u64(offset)?.into(), 8),
            5 => (data.byte(offset)?.into(), 1),
            6 => {
                let text = data.at(offset + 4, data.u32(offset)? as usize)?;
                (utf16z(text).into(), 4 + text.len())
            }
            7 => (Value::None, 5),
            _ => return Err(format!("unsupported threat tracking value type: {}", value_type).into()),
        };
        offset += size;
        values.insert(name, value);
    }
    Ok(())
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const SIGNATURE: &str = "Magic.Version:1.2";
    let mut event = EventData::new("av:defender:detection_history");
    let mut tracking = HashMap::new();
    let mut resources: Vec<(String, String)> = Vec::new();
    let mut resource_type = None;
    let (mut set, mut index) = (0, 0);
    let mut offset = 0;
    while offset < ctx.data.len() {
        let data = ctx.data.at(offset + 8, ctx.data.u32(offset)? as usize)?;
        let value: Value = match ctx.data.u32(offset + 4)? {
            0 | 5 | 6 => data.u32(0)?.into(),
            8 | 10 => data.u64(0)?.into(),
            21 => utf16z(data).into(),
            30 => guid(data).into(),
            _ => Value::Bytes(data.to_vec()),
        };
        offset += 8 + data.len().next_multiple_of(8);
        if value.as_str() == Some(SIGNATURE) {
            set = (set + 1).min(2);
            index = 0;
        }
        match (set, index) {
            (2, 1) => resource_type = Some(value.to_py_string()),
            (2, 2) => resources.push((resource_type.take().unwrap_or_default(), value.to_py_string())),
            (2, 5) => {
                if let Err(crate::engine::Error::Failure(message)) = read_threat_tracking(data, &mut tracking) {
                    ctx.warn(PARSER, message);
                    event.corrupted = true;
                }
            }
            _ => {
                if let Some(name) = attribute_name(set, index) {
                    let value = match value {
                        Value::Str(text) if text.is_empty() => Value::None,
                        Value::Int(0) | Value::UInt(0) if name.ends_with("_time") => Value::None,
                        value if name.ends_with("_time") => value.as_i64().map(|time| Dt::filetime(time as u64)).into(),
                        value => value,
                    };
                    event.set(name, value);
                }
            }
        }
        index += 1;
    }

    let locations = |is_match: &dyn Fn(&str) -> bool| {
        let resources = resources.iter().filter(|(resource_type, _)| is_match(resource_type));
        Some(resources.map(|(_, location)| location.clone()).collect::<Vec<_>>()).filter(|list| !list.is_empty())
    };
    let filename = locations(&|name| name == "file").map(|mut names| names.swap_remove(0)).unwrap_or_else(|| {
        let values = ["CONTEXT_DATA_FILENAME", "CONTEXT_DATA_PROCESS_PPID"].map(|name| tracking.get(name));
        let values: Vec<String> = values.into_iter().flatten().filter(|v| v.truthy()).map(Value::to_py_string).collect();
        values.join(",")
    });
    let recorded_time = tracking.get("ThreatTrackingStartTime").and_then(Value::as_i64).filter(|t| *t != 0);
    event
        .set("additional_filenames", locations(&|name| !name.contains("file")))
        .set("container_filenames", locations(&|name| name == "containerfile"))
        .set("filename", Some(filename).filter(|name| !name.is_empty()))
        .set("recorded_time", recorded_time.map(|time| Dt::filetime(time as u64)))
        .set("sha256", tracking.get("ThreatTrackingSha256").filter(|v| v.truthy()).cloned())
        .set("web_filenames", locations(&|name| name == "webfile"));
    ctx.emit(PARSER, event);
    Ok(())
}
