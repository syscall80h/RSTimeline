//! History of the Vim editor.

use super::Log;
use crate::datetime::Dt;
use crate::value::{EventData, Value};

pub(super) const PREAMBLE: &str =
    r"#\x20This\x20viminfo\x20file\x20was\x20generated\x20by\x20Vim\x20 [0-9.]+<eol> #\x20You\x20may\x20edit\x20it\x20if\x20 (?:you're|you\x20are)\x20careful!<eol>";

/// Returns the time in the line that follows the readable form of an item.
fn item_time(line: Option<&str>, index: usize) -> Option<Dt> {
    let time = line?.strip_prefix('|')?.split(',').nth(index)?;
    time.parse::<i64>().ok().map(Dt::posix)
}

pub(super) fn parse(log: &mut Log) {
    let mut lines = log.text.lines().peekable();
    let mut section = "";
    let mut index = 0;
    while let Some(line) = lines.next() {
        if line.starts_with('#') {
            section = line;
            index = 0;
            continue;
        }
        let history = [
            (':', "Command Line History"),
            ('?', "Search String History"),
            ('=', "Expression History"),
            ('@', "Input Line History"),
            ('@', "Debug Line History"),
        ];
        let history = history.into_iter().find(|(_, name)| section.get(2..).is_some_and(|text| text.starts_with(name)));
        let mut event = EventData::new("viminfo:history");
        let time = if let Some((prefix, name)) = history {
            let Some(value) = line.strip_prefix(prefix) else { continue };
            event.set("history_type", name).set("history_value", value).set("item_number", index);
            item_time(lines.next_if(|line| line.starts_with('|')), 2)
        } else if section == "# Registers:" {
            let Some(register) = line.strip_prefix('"').and_then(|line| line.split('\t').next()) else { continue };
            let mut content = Vec::new();
            while let Some(line) = lines.next_if(|line| line.starts_with('\t')) {
                content.push(&line[1..]);
            }
            while lines.next_if_eq(&"").is_some() {}
            let number = register.parse::<i64>().map_or_else(|_| register.into(), Value::from);
            event.set("history_type", "Register").set("history_value", content.join("\n")).set("item_number", number);
            item_time(lines.next_if(|line| line.starts_with('|')), 6)
        } else {
            let (prefix, name) = match section {
                "# File marks:" => ('\'', "File mark"),
                "# Jumplist (newest first):" => ('-', "Jumplist"),
                _ => continue,
            };
            let Some(item) = line.strip_prefix(prefix) else { continue };
            // The name is preceded by the mark, line and column.
            let mut filename = item;
            for _ in 0..3 {
                filename = filename.trim_start().split_once(char::is_whitespace).map_or("", |(_, rest)| rest);
            }
            event.set("filename", filename.trim()).set("history_type", name).set("item_number", index);
            item_time(lines.next_if(|line| line.starts_with('|')), 4)
        };
        index += 1;
        event.corrupted = time.is_none();
        log.emit(event.with("recorded_time", time));
    }
}
