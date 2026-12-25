//! Application usage of Android and messages of Discord on iOS.

use quick_xml::events::Event;
use serde_json::Value as Json;

use crate::datetime::{parse_iso8601, Dt};
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

pub fn parse_app_usage(ctx: &Ctx) -> Result<()> {
    let start = &ctx.data[..ctx.data.len().min(128)];
    let second_line = start.splitn(2, |byte| *byte == b'\n').nth(1);
    if !start.starts_with(b"<?xml") || !second_line.is_some_and(|line| line.starts_with(b"<usage-history")) {
        return Err(Error::WrongParser);
    }
    let text = String::from_utf8_lossy(ctx.data);
    let mut reader = quick_xml::Reader::from_str(&text);
    let mut package = None;
    let mut depth = 0;
    loop {
        let event = reader.read_event().map_err(|error| error.to_string())?;
        match &event {
            Event::Start(element) | Event::Empty(element) => {
                let attribute = |name: &str| {
                    let mut attributes = element.attributes().flatten();
                    let attribute = attributes.find(|attribute| attribute.key.as_ref() == name.as_bytes())?;
                    Some(attribute.unescape_value().ok()?.into_owned())
                };
                if depth == 1 {
                    package = attribute("name");
                }
                if depth > 0 && element.name().as_ref() == b"comp" {
                    let time = attribute("lrt").and_then(|time| time.parse::<i64>().ok());
                    let mut data = EventData::new("android:app_usage");
                    data.set("component", attribute("name"))
                        .set("last_resume_time", time.map(Dt::java))
                        .set("package", package.clone());
                    data.corrupted = time.is_none();
                    ctx.emit("android_app_usage", data);
                }
                depth += matches!(event, Event::Start(_)) as usize;
            }
            Event::End(_) => depth -= 1,
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

pub fn parse_discord(ctx: &Ctx) -> Result<()> {
    if !ctx.data.starts_with(b"[{") {
        return Err(Error::WrongParser);
    }
    let Ok(Json::Array(messages)) = serde_json::from_slice(ctx.data) else { return Err(Error::WrongParser) };
    let required = ["attachments", "author", "channel_id", "content", "timestamp"];
    if !required.into_iter().all(|name| messages.first().is_some_and(|message| message.get(name).is_some())) {
        return Err(Error::WrongParser);
    }
    for message in &messages {
        let mut event = EventData::new("ios:discord:message");
        for (attribute, pointer) in [
            ("attachment_name", "/attachments/0/filename"),
            ("attachment_proxy_url", "/attachments/0/proxy_url"),
            ("attachment_size", "/attachments/0/size"),
            ("attachment_type", "/attachments/0/content_type"),
            ("channel_identifier", "/channel_id"),
            ("content", "/content"),
            ("user_identifier", "/author/id"),
            ("username", "/author/username"),
        ] {
            let value = message.pointer(pointer).map(Value::from).filter(Value::truthy);
            event.set(attribute, value.unwrap_or(Value::None));
        }
        if let Some(text) = message.get("timestamp").filter(|value| !value.is_null()) {
            let time = text.as_str().and_then(|text| parse_iso8601(text, "us"));
            event.corrupted = time.is_none();
            event.set("sent_time", time);
        }
        ctx.emit("discord_ios", event);
    }
    Ok(())
}
