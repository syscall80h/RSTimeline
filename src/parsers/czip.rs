//! Office Open XML documents.

use std::io::{Cursor, Read};

use quick_xml::events::{BytesStart, Event};

use crate::datetime::parse_iso8601;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

pub const PLUGINS: &[&str] = &["oxml"];

enum Kind {
    Text,
    Boolean,
    Integer,
    Time,
}

/// Name of the element, name of the attribute and type of value of a property.
const PROPERTIES: [(&str, &str, Kind); 25] = [
    ("Application", "application", Kind::Text),
    ("AppVersion", "application_version", Kind::Text),
    ("creator", "author", Kind::Text),
    ("created", "creation_time", Kind::Time),
    ("DigSig", "digital_signature", Kind::Text),
    ("TotalTime", "edit_duration", Kind::Integer),
    ("HyperlinksChanged", "hyperlinks_changed", Kind::Boolean),
    ("lastPrinted", "last_printed_time", Kind::Time),
    ("lastModifiedBy", "last_saved_by", Kind::Text),
    ("LinksUpToDate", "links_up_to_date", Kind::Boolean),
    ("modified", "modification_time", Kind::Time),
    ("Characters", "number_of_characters", Kind::Integer),
    ("CharactersWithSpaces", "number_of_characters_with_spaces", Kind::Integer),
    ("MMClips", "number_of_clips", Kind::Integer),
    ("HiddenSlides", "number_of_hidden_slides", Kind::Integer),
    ("Lines", "number_of_lines", Kind::Integer),
    ("Pages", "number_of_pages", Kind::Integer),
    ("Paragraphs", "number_of_paragraphs", Kind::Integer),
    ("Slides", "number_of_slides", Kind::Integer),
    ("Words", "number_of_words", Kind::Integer),
    ("revision", "revision_number", Kind::Integer),
    ("ScaleCrop", "scale", Kind::Boolean),
    ("DocSecurity", "security_flags", Kind::Integer),
    ("SharedDoc", "shared_doc", Kind::Text),
    ("Template", "template", Kind::Text),
];

fn read_attribute(element: &BytesStart, name: &str) -> Option<String> {
    let attribute = element.attributes().flatten().find(|attribute| attribute.key.as_ref() == name.as_bytes())?;
    Some(attribute.unescape_value().ok()?.into_owned())
}

/// Calls the handler for every element with the text that directly follows its start.
fn read_elements(
    data: &[u8],
    mut handler: impl FnMut(&BytesStart, &str),
) -> std::result::Result<(), quick_xml::Error> {
    let text = String::from_utf8_lossy(data);
    let mut reader = quick_xml::Reader::from_str(text.trim_start_matches('\u{feff}'));
    let mut current: Option<(BytesStart, String)> = None;
    loop {
        let event = reader.read_event()?;
        if let Event::Text(text) = &event {
            if let Some((_, value)) = &mut current {
                value.push_str(&text.unescape()?);
            }
            continue;
        }
        if let Some((element, text)) = current.take() {
            handler(&element, &text);
        }
        match event {
            Event::Start(element) => current = Some((element, String::new())),
            Event::Empty(element) => handler(&element, ""),
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const CHAIN: &str = "czip/oxml";
    if !ctx.app.enabled(CHAIN) {
        return Err(Error::WrongParser);
    }
    // Rules out other files without having to search for the end of the archive.
    let end = &ctx.data[ctx.data.len().saturating_sub(65535 + 22)..];
    if memchr::memmem::rfind(end, b"PK\x05\x06").is_none() {
        return Err(Error::WrongParser);
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(ctx.data)).map_err(|_| Error::WrongParser)?;
    if !["[Content_Types].xml", "_rels/.rels", "docProps/core.xml"].into_iter().all(|name| archive.index_for_name(name).is_some()) {
        return Err(Error::WrongParser);
    }
    let mut read_file = |name: &str| {
        let mut data = Vec::new();
        // Limits the size since the properties of a document are small.
        archive.by_name(name).ok()?.take(16 * 1024 * 1024).read_to_end(&mut data).ok()?;
        Some(data)
    };
    let mut paths = Vec::new();
    let relationships = read_file("_rels/.rels").ok_or("unable to read relationships".to_owned())?;
    let result = read_elements(&relationships, |element, _| {
        if read_attribute(element, "Type").is_some_and(|text| text.contains("properties")) {
            paths.extend(read_attribute(element, "Target"));
        }
    });
    if let Err(error) = result {
        ctx.warn(CHAIN, format_args!("unable to parse relationships with error: {}", error));
        return Ok(());
    }
    let mut event = EventData::new("openxml:metadata");
    for path in paths {
        let mut properties = Vec::new();
        let mut is_corrupted = false;
        let result = read_file(&path).ok_or("unable to read file".to_owned()).and_then(|data| {
            read_elements(&data, |element, text| {
                let name = element.local_name();
                let property = PROPERTIES.iter().find(|(property, ..)| property.as_bytes() == name.as_ref());
                let Some((_, attribute, kind)) = property.filter(|_| !text.is_empty()) else { return };
                let value: Value = match kind {
                    Kind::Text => text.into(),
                    Kind::Boolean => match text {
                        "false" => false.into(),
                        "true" => true.into(),
                        _ => Value::None,
                    },
                    Kind::Integer => text.trim().parse::<i64>().ok().into(),
                    Kind::Time => parse_iso8601(text, "us").into(),
                };
                is_corrupted |= matches!(value, Value::None);
                properties.push((*attribute, value));
            })
            .map_err(|error| error.to_string())
        });
        if let Err(error) = result {
            ctx.warn(CHAIN, format_args!("unable to parse properties: {} with error: {}", path, error));
            continue;
        }
        event.corrupted |= is_corrupted;
        for (attribute, value) in properties {
            event.set(attribute, value);
        }
    }
    ctx.emit(CHAIN, event);
    Ok(())
}
