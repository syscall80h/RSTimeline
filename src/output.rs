//! Serialization, sorting and writing of events.
//!
//! Every worker serializes events into its own buffer. Full buffers become
//! sorted runs that are kept in memory or spilled to disk, and are merged in
//! parallel once all files have been processed.

use crate::datetime::{write_iso8601_micros, Dt};
use crate::formatters::{sorted_registry_values, DataType};
use crate::progress::Progress;
use crate::value::{write_py_float, EventData, Value};
use anyhow::{Context, Result};
use base64::Engine;
use rayon::prelude::*;
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// One JSON object per line, for Timesketch.
    Jsonl,
    /// A single JSON object with one member per event.
    Json,
    /// Comma separated values with the default psort fields, for Timesketch.
    Csv,
}

/// One point in time of an event.
pub struct Moment<'a> {
    pub date_time: Dt,
    pub timestamp: i64,
    pub description: &'a str,
}

/// Values shared by all events of the same file.
#[derive(Default, Clone)]
pub struct StreamFields {
    pub display_name: String,
    /// Names and JSON encoded values, for example the path specification.
    pub json: Vec<(&'static str, Vec<u8>)>,
}

const NEEDS_ESCAPE: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = i < 0x20 || i >= 0x7f || i == b'"' as usize || i == b'\\' as usize;
        i += 1;
    }
    t
};

/// Appends an ASCII only JSON string, identical to Python `json.dumps`.
pub fn write_json_str(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if !NEEDS_ESCAPE[bytes[i] as usize] {
            i += 1;
            continue;
        }
        out.extend_from_slice(&bytes[start..i]);
        let c = s[i..].chars().next().unwrap();
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.extend_from_slice(&[
                        b'\\',
                        b'u',
                        HEX[(*unit >> 12) as usize],
                        HEX[(*unit >> 8 & 15) as usize],
                        HEX[(*unit >> 4 & 15) as usize],
                        HEX[(*unit & 15) as usize],
                    ]);
                }
            }
        }
        i += c.len_utf8();
        start = i;
    }
    out.extend_from_slice(&bytes[start..]);
    out.push(b'"');
}

pub fn write_json_value(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::None | Value::DateTime(_) | Value::DateTimes(_) => out.extend_from_slice(b"null"),
        Value::Bool(v) => out.extend_from_slice(if *v { b"true" } else { b"false" }),
        Value::Int(v) => out.extend_from_slice(itoa::Buffer::new().format(*v).as_bytes()),
        Value::UInt(v) => out.extend_from_slice(itoa::Buffer::new().format(*v).as_bytes()),
        Value::Float(v) => {
            let mut s = String::new();
            write_py_float(*v, &mut s);
            let s = match s.as_str() {
                "nan" => "NaN",
                "inf" => "Infinity",
                "-inf" => "-Infinity",
                s => s,
            };
            out.extend_from_slice(s.as_bytes());
        }
        Value::Str(v) => write_json_str(v, out),
        Value::Static(v) => write_json_str(v, out),
        Value::Bytes(v) => {
            out.extend_from_slice(b"{\"__encoding__\": \"base64url\", \"__type__\": \"bytes\", \"stream\": \"");
            out.extend_from_slice(base64::engine::general_purpose::URL_SAFE.encode(v).as_bytes());
            out.extend_from_slice(b"\"}");
        }
        Value::List(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                write_json_value(item, out);
            }
            out.push(b']');
        }
        Value::Map(items) => {
            let mut items: Vec<_> = items.iter().collect();
            items.sort_by_key(|(name, _)| *name);
            out.push(b'{');
            for (index, (name, item)) in items.into_iter().enumerate() {
                out.extend_from_slice(if index > 0 { b", " } else { b"" });
                write_json_str(name, out);
                out.extend_from_slice(b": ");
                write_json_value(item, out);
            }
            out.push(b'}');
        }
    }
}

fn write_registry_values(items: &[Value], out: &mut Vec<u8>) {
    out.push(b'[');
    for (i, row) in sorted_registry_values(items).iter().enumerate() {
        out.extend_from_slice(if i > 0 { b", {\"data\": " } else { b"{\"data\": " });
        write_json_value(&row[2], out);
        out.extend_from_slice(b", \"data_type\": ");
        write_json_value(&row[1], out);
        out.extend_from_slice(b", \"name\": ");
        write_json_value(&row[0], out);
        out.push(b'}');
    }
    out.push(b']');
}

#[derive(Clone, Copy)]
enum Slot {
    DateTimeValue,
    IsoDateTime,
    Timestamp,
    Description,
    Parser,
    /// The labels of the event with the name of the field, not part of the hash.
    Tag,
}

enum Field<'a> {
    Value(&'a Value),
    Registry(&'a [Value]),
    Str(&'a str),
    Json(&'a [u8]),
    Slot(Slot),
}

fn event_label(event: &EventData) -> Option<&'static str> {
    match (event.corrupted, event.recovered) {
        (true, true) => Some("\"corrupted\", \"recovered\""),
        (true, false) => Some("\"corrupted\""),
        (false, true) => Some("\"recovered\""),
        _ => None,
    }
}

/// Everything needed to serialize an event besides its times.
pub struct EventContext<'a> {
    pub event: &'a EventData,
    pub data_type: Option<&'a DataType>,
    pub parser: &'a str,
    pub message: &'a str,
    pub stream: &'a StreamFields,
    pub hostname: Option<&'a str>,
    pub username: Option<&'a str>,
}

/// Serializes the parts all moments have in common; returns the slots to fill.
fn encode_json(c: &EventContext, text: &mut Vec<u8>) -> Vec<(usize, Slot)> {
    let event = c.event;
    let mut fields: Vec<(&str, Field)> = Vec::with_capacity(event.fields.len() + 16);
    let is_registry = matches!(event.data_type, "windows:registry:key_value" | "windows:registry:service");
    let mut has_display_name = false;
    for (name, value) in &event.fields {
        match (*name, value) {
            (_, Value::DateTime(_)) => continue,
            (_, Value::DateTimes(v)) if !v.is_empty() => continue,
            ("message" | "timestamp" | "timestamp_desc" | "date_time" | "parser", _) => continue,
            ("hostname", _) if c.hostname.is_some() => continue,
            ("username", _) if c.username.is_some() => continue,
            ("display_name", v) if v.truthy() => has_display_name = true,
            ("display_name", _) => continue,
            ("values", Value::List(items)) if is_registry => {
                fields.push((name, Field::Registry(items)));
                continue;
            }
            _ => {}
        }
        fields.push((name, Field::Value(value)));
    }
    if !has_display_name {
        fields.push(("display_name", Field::Str(&c.stream.display_name)));
    }
    fields.push(("__container_type__", Field::Str("event")));
    fields.push(("__type__", Field::Str("AttributeContainer")));
    fields.push(("data_type", Field::Str(event.data_type)));
    fields.push(("parser", Field::Slot(Slot::Parser)));
    fields.push(("message", Field::Str(c.message)));
    for (name, json) in &c.stream.json {
        fields.push((name, Field::Json(json)));
    }
    for (name, value) in [("hostname", c.hostname), ("username", c.username)] {
        if let Some(value) = value {
            fields.push((name, Field::Str(value)));
        }
    }
    if event_label(event).is_some() {
        fields.push(("tag", Field::Slot(Slot::Tag)));
    }
    fields.push(("date_time", Field::Slot(Slot::DateTimeValue)));
    fields.push(("datetime", Field::Slot(Slot::IsoDateTime)));
    fields.push(("timestamp", Field::Slot(Slot::Timestamp)));
    fields.push(("timestamp_desc", Field::Slot(Slot::Description)));
    fields.sort_by(|a, b| a.0.cmp(b.0));

    let mut slots = Vec::with_capacity(4);
    text.push(b'{');
    for (i, (name, field)) in fields.iter().enumerate() {
        if let Field::Slot(Slot::Tag) = field {
            slots.push((text.len(), Slot::Tag));
            continue;
        }
        text.extend_from_slice(if i > 0 { b", \"" } else { b"\"" });
        text.extend_from_slice(name.as_bytes());
        text.extend_from_slice(b"\": ");
        match field {
            Field::Value(v) => write_json_value(v, text),
            Field::Registry(items) => write_registry_values(items, text),
            Field::Str(s) => write_json_str(s, text),
            Field::Json(b) => text.extend_from_slice(b),
            Field::Slot(slot) => slots.push((text.len(), *slot)),
        }
    }
    text.push(b'}');
    slots
}

fn write_csv_field(s: &str, last: bool, out: &mut Vec<u8>) {
    // Plaso does not escape quotes, which readers of CSV files take for the start of a quoted field.
    let is_quoted = s.contains('"');
    if is_quoted {
        out.push(b'"');
    }
    if s.len() > 1 && matches!(s.as_bytes()[0], b'=' | b'+' | b'-' | b'@') {
        out.push(b'\'');
    }
    let start = out.len();
    if is_quoted {
        out.extend_from_slice(s.replace('"', "\"\"").as_bytes());
    } else {
        out.extend_from_slice(s.as_bytes());
    }
    for b in &mut out[start..] {
        if matches!(*b, b',' | b'\r' | b'\n') {
            *b = b' ';
        }
    }
    if is_quoted {
        out.push(b'"');
    }
    if !last {
        out.push(b',');
    }
}

fn encode_csv(c: &EventContext, text: &mut Vec<u8>) -> Vec<(usize, Slot)> {
    let mut slots = vec![(0, Slot::IsoDateTime), (1, Slot::Description)];
    let source = |s: Option<&'_ String>| s.filter(|s| !s.is_empty()).map_or("N/A", String::as_str).to_owned();
    let tag = match (c.event.corrupted, c.event.recovered) {
        (true, true) => "corrupted recovered",
        (true, false) => "corrupted",
        (false, true) => "recovered",
        _ => "-",
    };
    let display_name = c.event.get("display_name").and_then(Value::as_str).filter(|s| !s.is_empty());
    text.extend_from_slice(b",,");
    write_csv_field(&source(c.data_type.map(|d| &d.source_short)), false, text);
    write_csv_field(&source(c.data_type.map(|d| &d.source_long)), false, text);
    write_csv_field(c.message, false, text);
    slots.push((text.len(), Slot::Parser));
    write_csv_field(display_name.unwrap_or(&c.stream.display_name), false, text);
    write_csv_field(tag, true, text);
    slots
}

/// Hash of all attributes that identify an event, except for its time.
fn event_hash(c: &EventContext) -> u64 {
    let mut text = String::with_capacity(512);
    text.push_str(c.event.data_type);
    for (name, value) in &c.event.fields {
        text.push_str(name);
        value.write_repr(&mut text);
    }
    let seed = xxh3_64(text.as_bytes());
    c.stream.json.iter().fold(seed, |hash, (_, json)| xxh3_64_with_seed(json, hash))
}

#[derive(Clone, Copy)]
struct Entry {
    timestamp: i64,
    hash: u64,
    offset: u32,
    length: u32,
}

#[derive(Default)]
struct Buffer {
    data: Vec<u8>,
    entries: Vec<Entry>,
    scratch: Vec<u8>,
}

enum RunData {
    Memory(Vec<u8>),
    Mapped(memmap2::Mmap),
}

struct Run {
    data: RunData,
    entries: Vec<Entry>,
}

impl Run {
    fn bytes(&self) -> &[u8] {
        match &self.data {
            RunData::Memory(v) => v,
            RunData::Mapped(m) => m,
        }
    }
}

const RUN_SIZE: usize = 64 << 20;

pub struct Sink {
    format: Format,
    buffers: Vec<Mutex<Buffer>>,
    runs: Mutex<Vec<Run>>,
    memory_used: AtomicUsize,
    memory_limit: usize,
    temporary_directory: std::path::PathBuf,
    pub events: AtomicU64,
    error: Mutex<Option<anyhow::Error>>,
}

impl Sink {
    pub fn new(format: Format, threads: usize, memory_limit: usize, temporary_directory: std::path::PathBuf) -> Self {
        Sink {
            format,
            buffers: (0..=threads).map(|_| Mutex::default()).collect(),
            runs: Mutex::default(),
            memory_used: AtomicUsize::new(0),
            memory_limit,
            temporary_directory,
            events: AtomicU64::new(0),
            error: Mutex::default(),
        }
    }

    pub fn write(&self, context: &EventContext, moments: &[Moment]) {
        let index = rayon::current_thread_index().unwrap_or(self.buffers.len() - 1);
        let mut guard = self.buffers[index].lock().unwrap();
        let buffer = &mut *guard;
        let mut text = std::mem::take(&mut buffer.scratch);
        text.clear();
        let slots = match self.format {
            Format::Csv => encode_csv(context, &mut text),
            _ => encode_json(context, &mut text),
        };
        // The parser is not part of the hash: the same event found by two
        // parsers is a duplicate, where the default plugin is less specific.
        let hash = match self.format {
            Format::Csv => event_hash(context),
            _ => xxh3_64(&text),
        };
        // The same applies to a record that was also recovered from unused space.
        let fallback = (context.parser.ends_with("_default") || context.event.recovered) as u64;
        for moment in moments {
            let start = buffer.data.len();
            let out = &mut buffer.data;
            let mut position = 0;
            for (offset, slot) in &slots {
                out.extend_from_slice(&text[position..*offset]);
                position = *offset;
                match (slot, self.format) {
                    (Slot::DateTimeValue, _) => moment.date_time.write_json(out),
                    (Slot::Timestamp, _) => {
                        out.extend_from_slice(itoa::Buffer::new().format(moment.timestamp).as_bytes())
                    }
                    (Slot::Tag, _) => {
                        let labels = event_label(context.event).unwrap_or_default();
                        out.extend_from_slice(b", \"tag\": {\"__container_type__\": \"event_tag\", ");
                        out.extend_from_slice(b"\"__type__\": \"AttributeContainer\", \"labels\": [");
                        out.extend_from_slice(labels.as_bytes());
                        out.extend_from_slice(b"]}");
                    }
                    (Slot::Parser, Format::Csv) => write_csv_field(context.parser, false, out),
                    (Slot::Parser, _) => write_json_str(context.parser, out),
                    (Slot::Description, Format::Csv) => write_csv_field(moment.description, true, out),
                    (Slot::Description, _) => write_json_str(moment.description, out),
                    (Slot::IsoDateTime, Format::Csv) => {
                        if moment.timestamp == 0 || !write_iso8601_micros(moment.timestamp, out) {
                            out.extend_from_slice(b"0000-00-00T00:00:00.000000+00:00");
                        }
                    }
                    (Slot::IsoDateTime, _) => {
                        out.push(b'"');
                        if !write_iso8601_micros(moment.timestamp, out) {
                            write_iso8601_micros(0, out);
                        }
                        out.push(b'"');
                    }
                }
            }
            out.extend_from_slice(&text[position..]);
            out.push(b'\n');
            let length = (out.len() - start) as u32;
            buffer.entries.push(Entry {
                timestamp: moment.timestamp,
                hash: xxh3_64_with_seed(moment.description.as_bytes(), hash) & !1 | fallback,
                offset: start as u32,
                length,
            });
        }
        buffer.scratch = text;
        self.events.fetch_add(moments.len() as u64, Ordering::Relaxed);
        if buffer.data.len() >= RUN_SIZE {
            let data = std::mem::take(&mut buffer.data);
            let entries = std::mem::take(&mut buffer.entries);
            drop(guard);
            self.finish_run(data, entries);
        }
    }

    fn finish_run(&self, data: Vec<u8>, mut entries: Vec<Entry>) {
        // Duplicates are ordered by their contents to always keep the same one.
        let contents = |e: &Entry| &data[e.offset as usize..][..e.length as usize];
        entries.sort_unstable_by(|a, b| {
            (a.timestamp, a.hash).cmp(&(b.timestamp, b.hash)).then_with(|| contents(a).cmp(contents(b)))
        });
        entries.dedup_by_key(|e| (e.timestamp, e.hash | 1));
        let used = self.memory_used.fetch_add(data.capacity(), Ordering::Relaxed);
        if used + data.capacity() <= self.memory_limit {
            self.runs.lock().unwrap().push(Run { data: RunData::Memory(data), entries });
            return;
        }
        self.memory_used.fetch_sub(data.capacity(), Ordering::Relaxed);
        match self.spill(&data, &mut entries) {
            Ok(map) => self.runs.lock().unwrap().push(Run { data: RunData::Mapped(map), entries }),
            Err(e) => {
                self.error.lock().unwrap().get_or_insert(e);
            }
        }
    }

    /// Writes a run to an unnamed temporary file, in sorted order.
    fn spill(&self, data: &[u8], entries: &mut [Entry]) -> Result<memmap2::Mmap> {
        let mut file = tempfile::tempfile_in(&self.temporary_directory).context("unable to create temporary file")?;
        let mut writer = std::io::BufWriter::with_capacity(1 << 20, &mut file);
        let mut offset = 0;
        for entry in entries {
            writer.write_all(&data[entry.offset as usize..][..entry.length as usize])?;
            entry.offset = offset;
            offset += entry.length;
        }
        writer.flush().context("unable to write temporary file")?;
        drop(writer);
        Ok(unsafe { memmap2::Mmap::map(&file)? })
    }

    /// Merges all runs and returns the number of events written.
    pub fn finish(self, output: &mut dyn Write, progress: &Progress) -> Result<u64> {
        let remaining: Vec<Buffer> =
            self.buffers.iter().map(|b| std::mem::take(&mut *b.lock().unwrap())).filter(|b| !b.entries.is_empty()).collect();
        remaining.into_par_iter().for_each(|b| self.finish_run(b.data, b.entries));
        if let Some(e) = self.error.into_inner().unwrap() {
            return Err(e);
        }
        let runs = self.runs.into_inner().unwrap();
        match self.format {
            Format::Csv => {
                output.write_all(b"datetime,timestamp_desc,source,source_long,message,parser,display_name,tag\n")?
            }
            Format::Json => output.write_all(b"{")?,
            Format::Jsonl => {}
        }
        let mut written = 0u64;
        let bounds = partition_bounds(&runs);
        progress.add_total(bounds.len() as u64);
        for window in bounds.chunks(rayon::current_num_threads() * 2) {
            let ordered: Vec<Vec<(u32, u32)>> = window.par_iter().map(|b| merge_range(&runs, b.0, b.1)).collect();
            let mut starts = Vec::with_capacity(ordered.len());
            for part in &ordered {
                starts.push(written);
                written += part.len() as u64;
            }
            let blocks: Vec<Vec<u8>> = ordered
                .par_iter()
                .zip(starts)
                .map(|(part, start)| render_range(&runs, part, start, self.format))
                .collect();
            for block in blocks {
                output.write_all(&block)?;
                progress.finish(1);
            }
        }
        if self.format == Format::Json {
            output.write_all(b"}")?;
        }
        output.flush()?;
        Ok(written)
    }
}

/// Splits the time range in parts of roughly equal size, as inclusive bounds.
fn partition_bounds(runs: &[Run]) -> Vec<(i64, i64)> {
    const PART_SIZE: usize = 32 << 20;
    let total: usize = runs.iter().map(|r| r.bytes().len()).sum();
    let parts = total / PART_SIZE + 1;
    let mut samples: Vec<i64> = Vec::new();
    for run in runs {
        let step = (run.entries.len() / 1024).max(1);
        samples.extend(run.entries.iter().step_by(step).map(|e| e.timestamp));
    }
    samples.sort_unstable();
    let mut cuts: Vec<i64> = (1..parts).filter_map(|i| samples.get(i * samples.len() / parts).copied()).collect();
    cuts.dedup();
    let mut bounds = Vec::with_capacity(cuts.len() + 1);
    let mut low = i64::MIN;
    for cut in cuts {
        bounds.push((low, cut));
        if cut == i64::MAX {
            return bounds;
        }
        low = cut + 1;
    }
    bounds.push((low, i64::MAX));
    bounds
}

/// Returns the run and entry numbers in a time range, ordered and unique.
fn merge_range(runs: &[Run], low: i64, high: i64) -> Vec<(u32, u32)> {
    let mut items: Vec<(i64, u64, u32, u32)> = Vec::new();
    for (r, run) in runs.iter().enumerate() {
        let start = run.entries.partition_point(|e| e.timestamp < low);
        let end = run.entries.partition_point(|e| e.timestamp <= high);
        items.extend((start..end).map(|i| (run.entries[i].timestamp, run.entries[i].hash, r as u32, i as u32)));
    }
    let contents = |item: &(i64, u64, u32, u32)| {
        let run = &runs[item.2 as usize];
        let entry = &run.entries[item.3 as usize];
        &run.bytes()[entry.offset as usize..][..entry.length as usize]
    };
    items.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| contents(a).cmp(contents(b))));
    items.dedup_by_key(|i| (i.0, i.1 | 1));
    items.into_iter().map(|i| (i.2, i.3)).collect()
}

fn render_range(runs: &[Run], items: &[(u32, u32)], start: u64, format: Format) -> Vec<u8> {
    let entry = |i: &(u32, u32)| &runs[i.0 as usize].entries[i.1 as usize];
    let size: usize = items.iter().map(|i| entry(i).length as usize + 24).sum();
    let mut out = Vec::with_capacity(size);
    for (n, item) in items.iter().enumerate() {
        if format == Format::Json {
            let number = start + n as u64;
            let _ = write!(out, "{}\"event_{}\": ", if number > 0 { ", " } else { "" }, number);
        }
        let e = entry(item);
        out.extend_from_slice(&runs[item.0 as usize].bytes()[e.offset as usize..][..e.length as usize]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_strings_match_python() {
        let mut out = Vec::new();
        write_json_str("a\"b\\\u{7f}é😀\n", &mut out);
        assert_eq!(out, b"\"a\\\"b\\\\\\u007f\\u00e9\\ud83d\\ude00\\n\"");
    }

    #[test]
    fn csv_fields_with_quotes_are_escaped() {
        let field = |text| {
            let mut out = Vec::new();
            write_csv_field(text, true, &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(field("a, b\n'c'"), "a  b 'c'");
        assert_eq!(field("!?;:)\", x"), "\"!?;:)\"\"  x\"");
        assert_eq!(field("=\"1\""), "\"'=\"\"1\"\"\"");
        assert_eq!(field("\""), "\"\"\"\"");
    }

    #[test]
    fn events_are_sorted_and_unique() {
        let sink = Sink::new(Format::Csv, 1, 0, std::env::temp_dir());
        let event = EventData::new("x");
        let stream = StreamFields::default();
        let context = EventContext {
            event: &event,
            data_type: None,
            parser: "p",
            message: "=1,2",
            stream: &stream,
            hostname: None,
            username: None,
        };
        for ts in [5i64, 3, 5, 1_000_000] {
            let moment = Moment { date_time: Dt::posix_us(ts), timestamp: ts, description: "d" };
            sink.write(&context, &[moment]);
        }
        let mut out = Vec::new();
        assert_eq!(sink.finish(&mut out, &Progress::default()).unwrap(), 3);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], "1970-01-01T00:00:00.000003+00:00,d,N/A,N/A,'=1 2,p,,-");
        assert!(lines[3].starts_with("1970-01-01T00:00:01.000000"));
    }

    #[test]
    fn recovered_duplicates_are_removed() {
        for format in [Format::Csv, Format::Jsonl] {
            let sink = Sink::new(format, 1, 0, std::env::temp_dir());
            let stream = StreamFields::default();
            // The second record only exists as a recovered one.
            for (number, recovered) in [(1, true), (1, false), (2, true)] {
                let mut event = EventData::new("x").with("record_number", number);
                event.recovered = recovered;
                let context = EventContext {
                    event: &event,
                    data_type: None,
                    parser: "p",
                    message: "m",
                    stream: &stream,
                    hostname: None,
                    username: None,
                };
                let moment = Moment { date_time: Dt::posix_us(number), timestamp: number, description: "d" };
                sink.write(&context, &[moment]);
            }
            let mut out = Vec::new();
            assert_eq!(sink.finish(&mut out, &Progress::default()).unwrap(), 2);
            let text = String::from_utf8(out).unwrap();
            let recovered: Vec<bool> = text.lines().rev().take(2).map(|line| line.contains("recovered")).collect();
            assert_eq!(recovered, [true, false]);
        }
    }
}
