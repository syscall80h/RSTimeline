//! Opera (Presto) history.

use quick_xml::events::Event;

use crate::datetime::{parse_iso8601, Dt};
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

/// Parses the typed history (typed_history.xml).
pub fn parse_typed_history(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "opera_typed_history";
    if !ctx.data.starts_with(b"<?xml") {
        return Err(Error::WrongParser);
    }
    let text = String::from_utf8_lossy(ctx.data);
    if !text.split_once('\n').is_some_and(|(_, text)| text.starts_with("<typed_history")) {
        return Err(Error::WrongParser);
    }
    let mut reader = quick_xml::Reader::from_str(&text);
    loop {
        let tag = match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(tag) | Event::Empty(tag) if tag.name().as_ref() == b"typed_history_item" => tag,
            Event::Eof => return Ok(()),
            _ => continue,
        };
        let attribute = |name: &str| {
            let attribute = tag.try_get_attribute(name).ok()??;
            attribute.unescape_value().ok().map(|value| value.into_owned())
        };
        let entry_type = attribute("type");
        let selection = match entry_type.as_deref() {
            Some("selected") => Some("Filled from autocomplete."),
            Some("text") => Some("Manually typed."),
            _ => None,
        };
        let time = attribute("last_typed").and_then(|time| parse_iso8601(&time, "s"));
        let mut event = EventData::new("opera:history:typed_entry");
        event.corrupted = time.is_none();
        event
            .set("entry_selection", selection)
            .set("entry_type", entry_type)
            .set("last_typed_time", time)
            .set("url", attribute("content"));
        ctx.emit(PARSER, event);
    }
}

/// Parses the global history (global_history.dat), that has 4 lines per page.
pub fn parse_global_history(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "opera_global";
    const MAXIMUM_LINE_SIZE: usize = 512;

    // Quickly rules out other files.
    let mut lines = ctx.data.split(|b| *b == b'\n');
    let url = lines.nth(1).ok_or(Error::WrongParser)?;
    let is_supported = ["file:", "http:", "https:", "ftp:"].iter().any(|scheme| {
        let scheme = scheme.as_bytes();
        url.get(..scheme.len()).is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    });
    if !is_supported {
        return Err(Error::WrongParser);
    }
    let text = String::from_utf8_lossy(ctx.data);
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    for (index, record) in lines.chunks_exact(4).enumerate() {
        let [title, url, time, popularity] = record else { unreachable!() };
        let time = time.parse::<i64>().ok();
        let popularity = popularity.parse::<i64>().ok();
        let is_corrupted = time.is_none() || popularity.is_none();
        if index == 0 && (is_corrupted || title.is_empty() || record.iter().any(|v| v.len() >= MAXIMUM_LINE_SIZE)) {
            return Err(Error::WrongParser);
        }
        let description = if popularity.is_some_and(|p| p < 0) { "First and Only Visit" } else { "Last Visit" };
        let mut event = EventData::new("opera:history:entry");
        event.corrupted = is_corrupted;
        event
            .set("description", description)
            .set("last_visited_time", time.filter(|t| *t != 0).map(Dt::posix))
            .set("popularity_index", popularity)
            .set("title", Some(*title).filter(|title| title != url))
            .set("url", *url);
        ctx.emit(PARSER, event);
    }
    Ok(())
}
