//! Message formatters and time attribute mappings.
//!
//! The definitions are the YAML files shipped with Plaso, which are embedded in
//! the binary and compiled once at start up.

use crate::value::{EventData, Value};
use crate::winevt_rc::{ResourceSet, WinevtResources};
use rustc_hash::FxHashMap;
use serde::Deserialize;
use std::fmt::Write;

const FORMATTER_FILES: &[&str] = &[
    include_str!("../data/formatters/android.yaml"),
    include_str!("../data/formatters/antivirus.yaml"),
    include_str!("../data/formatters/browser.yaml"),
    include_str!("../data/formatters/bsm.yaml"),
    include_str!("../data/formatters/generic.yaml"),
    include_str!("../data/formatters/ios.yaml"),
    include_str!("../data/formatters/linux.yaml"),
    include_str!("../data/formatters/macos.yaml"),
    include_str!("../data/formatters/windows.yaml"),
];
const TIMELINER_FILE: &str = include_str!("../data/timeliner.yaml");

#[derive(Deserialize)]
#[serde(untagged)]
enum Message {
    Basic(String),
    Conditional(Vec<String>),
}

#[derive(Deserialize)]
struct BooleanHelper {
    input_attribute: String,
    output_attribute: String,
    value_if_false: Option<String>,
    value_if_true: Option<String>,
}

#[derive(Deserialize)]
struct EnumHelper {
    input_attribute: String,
    output_attribute: String,
    default_value: Option<String>,
    values: serde_yaml_ng::Mapping,
}

#[derive(Deserialize)]
struct FlagsHelper {
    input_attribute: String,
    output_attribute: String,
    values: serde_yaml_ng::Mapping,
}

#[derive(Deserialize)]
struct CustomHelper {
    identifier: String,
}

#[derive(Deserialize)]
struct Definition {
    data_type: String,
    message: Message,
    separator: Option<String>,
    short_source: String,
    source: String,
    #[serde(default)]
    boolean_helpers: Vec<BooleanHelper>,
    #[serde(default)]
    custom_helpers: Vec<CustomHelper>,
    #[serde(default)]
    enumeration_helpers: Vec<EnumHelper>,
    #[serde(default)]
    flags_helpers: Vec<FlagsHelper>,
}

#[derive(Deserialize)]
struct AttributeMapping {
    name: String,
    description: String,
}

#[derive(Deserialize)]
struct TimelinerDefinition {
    data_type: String,
    #[serde(default)]
    attribute_mappings: Vec<AttributeMapping>,
    #[serde(default)]
    place_holder_event: bool,
}

enum Helper {
    Boolean(BooleanHelper),
    Enum { input: String, output: String, default: Option<String>, ints: FxHashMap<i64, String>, strs: FxHashMap<String, String> },
    Flags { input: String, output: String, values: Vec<(i64, String)> },
    Custom(String),
}

#[derive(Clone, Copy)]
enum Spec {
    Str,
    Hex { width: usize, upper: bool },
    Octal { width: usize },
    Fixed(usize),
}

enum Token {
    Literal(String),
    Field(String, Spec),
}

struct Piece {
    /// Attributes that must be set for the piece to be used.
    conditions: Vec<String>,
    tokens: Vec<Token>,
}

/// Everything known about a data type.
#[derive(Default)]
pub struct DataType {
    helpers: Vec<Helper>,
    pieces: Vec<Piece>,
    separator: String,
    conditional: bool,
    has_formatter: bool,
    pub source_short: String,
    pub source_long: String,
    /// Attribute name and time description pairs.
    pub times: Vec<(String, String)>,
    pub place_holder: bool,
}

pub struct Formatters {
    types: FxHashMap<String, DataType>,
}

fn parse_format_string(s: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut literal = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' | '}' if chars.peek() == Some(&c) => {
                chars.next();
                literal.push(c);
            }
            '{' => {
                let field: String = chars.by_ref().take_while(|c| *c != '}').collect();
                if !literal.is_empty() {
                    tokens.push(Token::Literal(std::mem::take(&mut literal)));
                }
                let (name, spec) = match field.find(['!', ':']) {
                    Some(i) => (&field[..i], field[i..].trim_start_matches("!s").trim_start_matches(':')),
                    None => (&field[..], ""),
                };
                tokens.push(Token::Field(name.to_owned(), parse_spec(spec)));
            }
            c => literal.push(c),
        }
    }
    if !literal.is_empty() {
        tokens.push(Token::Literal(literal));
    }
    tokens
}

fn parse_spec(spec: &str) -> Spec {
    let digits = |s: &str| s.trim_start_matches('0').parse().unwrap_or(0);
    match spec.chars().last() {
        Some('x') => Spec::Hex { width: digits(&spec[..spec.len() - 1]), upper: false },
        Some('X') => Spec::Hex { width: digits(&spec[..spec.len() - 1]), upper: true },
        Some('o') => Spec::Octal { width: digits(&spec[..spec.len() - 1]) },
        Some('f') => Spec::Fixed(digits(spec.trim_matches(['.', 'f']))),
        _ => Spec::Str,
    }
}

fn yaml_str(v: &serde_yaml_ng::Value) -> String {
    match v {
        serde_yaml_ng::Value::String(s) => s.clone(),
        serde_yaml_ng::Value::Number(n) => n.to_string(),
        serde_yaml_ng::Value::Bool(b) => (if *b { "True" } else { "False" }).to_owned(),
        _ => String::new(),
    }
}

/// Event data attributes overlaid with values produced by formatter helpers.
struct Overlay<'a> {
    event: &'a EventData,
    values: Vec<(&'a str, Value)>,
}

impl<'a> Overlay<'a> {
    fn get(&self, name: &str) -> Option<&Value> {
        let found = match self.values.iter().rev().find(|v| v.0 == name) {
            Some(v) => Some(&v.1),
            None if name == "data_type" => None,
            None => self.event.get(name),
        };
        found.filter(|v| !v.is_none())
    }
    fn str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(Value::as_str).filter(|s| !s.is_empty())
    }
    fn set(&mut self, name: &'a str, value: impl Into<Value>) {
        self.values.push((name, value.into()));
    }
}

impl Formatters {
    pub fn load() -> anyhow::Result<Self> {
        let mut types: FxHashMap<String, DataType> = FxHashMap::default();
        for file in FORMATTER_FILES {
            for document in serde_yaml_ng::Deserializer::from_str(file) {
                let d = Definition::deserialize(document)?;
                let data_type = d.data_type.clone();
                types.insert(data_type, compile(d));
            }
        }
        for document in serde_yaml_ng::Deserializer::from_str(TIMELINER_FILE) {
            let d = TimelinerDefinition::deserialize(document)?;
            let entry = types.entry(d.data_type).or_default();
            entry.times = d.attribute_mappings.into_iter().map(|m| (m.name, m.description)).collect();
            entry.place_holder = d.place_holder_event;
        }
        Ok(Formatters { types })
    }

    pub fn get(&self, data_type: &str) -> Option<&DataType> {
        self.types.get(data_type)
    }
}

fn compile(d: Definition) -> DataType {
    let mut helpers: Vec<Helper> = d.boolean_helpers.into_iter().map(Helper::Boolean).collect();
    // Plaso resolves custom helpers after all other helpers have been added.
    for h in d.enumeration_helpers {
        let mut ints = FxHashMap::default();
        let mut strs = FxHashMap::default();
        for (k, v) in &h.values {
            match k.as_i64().or_else(|| k.as_f64().map(|v| v as i64)) {
                Some(i) => {
                    ints.insert(i, yaml_str(v));
                }
                None => {
                    strs.insert(yaml_str(k), yaml_str(v));
                }
            }
        }
        helpers.push(Helper::Enum {
            input: h.input_attribute,
            output: h.output_attribute,
            default: h.default_value,
            ints,
            strs,
        });
    }
    for h in d.flags_helpers {
        helpers.push(Helper::Flags {
            input: h.input_attribute,
            output: h.output_attribute,
            values: h.values.iter().filter_map(|(k, v)| Some((k.as_i64()?, yaml_str(v)))).collect(),
        });
    }
    helpers.extend(d.custom_helpers.into_iter().map(|h| Helper::Custom(h.identifier)));
    let (conditional, pieces) = match d.message {
        Message::Basic(s) => (false, vec![Piece { conditions: Vec::new(), tokens: parse_format_string(&s) }]),
        Message::Conditional(list) => {
            let make = |s: String| {
                let tokens = parse_format_string(&s);
                let names = tokens.iter().filter_map(|t| match t {
                    Token::Field(name, _) => Some(name.clone()),
                    _ => None,
                });
                Piece { conditions: names.collect(), tokens }
            };
            (true, list.into_iter().map(make).collect())
        }
    };
    DataType {
        helpers,
        pieces,
        separator: d.separator.unwrap_or_else(|| " ".to_owned()),
        conditional,
        has_formatter: true,
        source_short: d.short_source,
        source_long: d.source,
        times: Vec::new(),
        place_holder: false,
    }
}

fn write_field(value: &Value, spec: Spec, out: &mut String) {
    let int = value.as_i64();
    let _ = match (spec, int) {
        (Spec::Hex { width, upper: false }, Some(v)) => write!(out, "{:0width$x}", v),
        (Spec::Hex { width, upper: true }, Some(v)) => write!(out, "{:0width$X}", v),
        (Spec::Octal { width }, Some(v)) => write!(out, "{:0width$o}", v),
        (Spec::Fixed(digits), Some(v)) => write!(out, "{:.digits$}", v as f64),
        (Spec::Fixed(digits), None) => match value {
            Value::Float(v) => write!(out, "{:.digits$}", v),
            _ => return value.write_str(out),
        },
        _ => return value.write_str(out),
    };
}

impl DataType {
    /// Formats the message of an event into `out`.
    pub fn message(&self, event: &EventData, resources: &WinevtResources, evidence: Option<&ResourceSet>, out: &mut String) {
        if !self.has_formatter {
            return default_message(event, out);
        }
        let mut values = Overlay { event, values: Vec::new() };
        for helper in &self.helpers {
            apply_helper(helper, &mut values, resources, evidence);
        }
        let mut first = true;
        for piece in &self.pieces {
            if piece.conditions.iter().any(|name| values.get(name).is_none()) {
                continue;
            }
            if self.conditional && !first {
                push_stripped(&self.separator, out);
            }
            first = false;
            for token in &piece.tokens {
                match token {
                    Token::Literal(s) => push_stripped(s, out),
                    Token::Field(name, spec) => match values.get(name) {
                        Some(Value::Str(s)) => push_stripped(s, out),
                        Some(v) => {
                            let start = out.len();
                            write_field(v, *spec, out);
                            if memchr::memchr2(b'\r', b'\n', &out.as_bytes()[start..]).is_some() {
                                let tail = out.split_off(start);
                                push_stripped(&tail, out);
                            }
                        }
                        None => {
                            // Python raises KeyError and falls back to listing the attributes.
                            out.clear();
                            return list_attributes(event, out);
                        }
                    },
                }
            }
        }
    }
}

/// Appends a string without carriage returns and line feeds.
fn push_stripped(s: &str, out: &mut String) {
    let mut rest = s;
    while let Some(i) = memchr::memchr2(b'\r', b'\n', rest.as_bytes()) {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
    }
    out.push_str(rest);
}

fn list_attributes(event: &EventData, out: &mut String) {
    let mut text = String::new();
    for (name, value) in &event.fields {
        if matches!(value, Value::DateTime(_) | Value::DateTimes(_)) {
            continue;
        }
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(name);
        text.push_str(": ");
        value.write_str(&mut text);
    }
    push_stripped(&text, out);
}

pub fn default_message(event: &EventData, out: &mut String) {
    out.push_str("<WARNING DEFAULT FORMATTER> Attributes: ");
    let mut event = event.clone();
    event.fields.sort_by_key(|(name, _)| *name);
    list_attributes(&event, out);
}

fn apply_helper<'a>(helper: &'a Helper, values: &mut Overlay<'a>, resources: &WinevtResources, evidence: Option<&ResourceSet>) {
    match helper {
        Helper::Boolean(h) => {
            let input = values.get(&h.input_attribute).is_some_and(Value::truthy);
            let output = if input { &h.value_if_true } else { &h.value_if_false };
            values.set(&h.output_attribute, output.clone());
        }
        Helper::Enum { input, output, default, ints, strs } => {
            let Some(value) = values.get(input) else { return };
            let mapped = match value {
                Value::Str(s) => strs.get(s.as_str()),
                Value::Static(s) => strs.get(*s),
                Value::Float(v) if v.fract() == 0.0 => ints.get(&(*v as i64)),
                v => v.as_i64().and_then(|i| ints.get(&i)),
            };
            let result = match (mapped, default) {
                (Some(s), _) | (None, Some(s)) => Value::Str(s.clone()),
                (None, None) => value.clone(),
            };
            values.set(output, result);
        }
        Helper::Flags { input, output, values: flags } => {
            let Some(value) = values.get(input).and_then(Value::as_i64) else { return };
            let names: Vec<&str> = flags.iter().filter(|f| f.0 & value != 0).map(|f| f.1.as_str()).collect();
            values.set(output, names.join(", "));
        }
        Helper::Custom(identifier) => apply_custom_helper(identifier, values, resources, evidence),
    }
}

fn format_file_reference(values: &mut Overlay, name: &'static str) {
    if let Some(v) = values.get(name).and_then(Value::as_i64).filter(|v| *v != 0) {
        let v = v as u64;
        values.set(name, format!("{}-{}", v & 0xffff_ffff_ffff, v >> 48));
    }
}

fn join_list(values: &mut Overlay, name: &'static str, separator: &str) {
    if let Some(Value::List(items)) = values.get(name) {
        if !items.is_empty() {
            let text = items.iter().map(Value::to_py_string).collect::<Vec<_>>().join(separator);
            values.set(name, text);
        }
    }
}

fn apply_custom_helper(identifier: &str, values: &mut Overlay, resources: &WinevtResources, evidence: Option<&ResourceSet>) {
    match identifier {
        "chrome_history_typed_count" => {
            if let Some(count) = values.get("typed_count").and_then(Value::as_i64) {
                let text = match count {
                    0 => "(URL not typed directly)".to_owned(),
                    1 => "(URL typed 1 time)".to_owned(),
                    n if n > 1 => format!("(URL typed {} times)", n),
                    n => n.to_string(),
                };
                values.set("url_typed_string", text);
            }
        }
        "chrome_preferences_primary_url" => {
            if values.get("primary_url").and_then(Value::as_str) == Some("") {
                values.set("primary_url", "local file");
            }
        }
        "chrome_preferences_secondary_url" => {
            let primary = values.get("primary_url").map(Value::to_py_string);
            let mut secondary = values.get("secondary_url").map(Value::to_py_string);
            if secondary.as_deref() == Some("") {
                secondary = Some("local file".to_owned());
            }
            if secondary == primary || secondary.as_deref() == Some("*") {
                secondary = None;
            }
            values.set("secondary_url", secondary);
        }
        "firefox_history_typed_count" => {
            let typed = is_one(values.get("typed"));
            values.set("url_typed_string", if typed { "(URL directly typed)" } else { "(URL not typed directly)" });
        }
        "firefox_history_url_hidden" => {
            if is_one(values.get("hidden")) {
                values.set("url_hidden_string", "(URL hidden)");
            }
        }
        "msie_zone_settings" => {
            let text = match values.get("settings") {
                Some(Value::List(settings)) => crate::msie_zones::format_settings(settings),
                Some(_) => return,
                None => String::new(),
            };
            values.set("settings", text);
        }
        "msiecf_cached_path" => {
            if let Some(name) = values.str("cached_filename") {
                let path = match values.str("cache_directory_name") {
                    Some(directory) => format!("{}\\{}", directory, name),
                    None => name.to_owned(),
                };
                values.set("cached_file_path", path);
            }
        }
        "msiecf_http_headers" => {
            if let Some(headers) = values.str("http_headers") {
                let text = headers.replace("\r\n", " - ");
                values.set("http_headers", text);
            }
        }
        "ntfs_file_reference" => format_file_reference(values, "file_reference"),
        "ntfs_parent_file_reference" => format_file_reference(values, "parent_file_reference"),
        "ntfs_path_hints" => join_list(values, "path_hints", ";"),
        "shell_item_file_entry_name" => {
            let name = values.str("long_name").or(values.str("name")).map(str::to_owned);
            values.set("file_entry_name", name);
        }
        "windows_eventlog_message" => {
            let message = resources.format_event_message(values.event, evidence);
            values.set("message_string", message);
        }
        "windows_prefetch_path_hints" => join_list(values, "path_hints", "; "),
        "windows_prefetch_volumes_string" => {
            let count = values.get("number_of_volumes").and_then(Value::as_i64).unwrap_or(0);
            let list = |name| match values.get(name) {
                Some(Value::List(v)) if !v.is_empty() => Some(v),
                _ => None,
            };
            let (serials, paths) = (list("volume_serial_numbers"), list("volume_device_paths"));
            let mut text = String::new();
            for i in 0..count as usize {
                let serial = serials.and_then(|s| s.get(i)?.as_i64()).map_or("UNKNOWN".into(), |v| format!("0x{:08X}", v));
                let path = paths.and_then(|p| p.get(i)?.as_str()).unwrap_or("UNKNOWN");
                let separator = if i > 0 { ", " } else { "" };
                let _ = write!(text, "{}volume: {} [serial number: {}, device path: {}]", separator, i + 1, serial, path);
            }
            if !text.is_empty() {
                values.set("volumes_string", text);
            }
        }
        "windows_registry_values" => {
            let text = match values.get("values") {
                Some(Value::List(items)) if !items.is_empty() => format_registry_values(items),
                Some(Value::Str(_)) => return,
                _ => "(empty)".to_owned(),
            };
            values.set("values", text);
        }
        "windows_shortcut_linked_path" => {
            let path = values.str("local_path").or(values.str("network_path")).map(str::to_owned).or_else(|| {
                let relative = values.str("relative_path")?;
                Some(match values.str("working_directory") {
                    Some(directory) => format!("{}\\{}", directory, relative),
                    None => relative.to_owned(),
                })
            });
            values.set("linked_path", path.unwrap_or_else(|| "Unknown".to_owned()));
        }
        _ => {}
    }
}

fn is_one(value: Option<&Value>) -> bool {
    value.is_some_and(|v| v.as_i64() == Some(1) || v.as_str() == Some("1"))
}

/// Orders registry values by name, as Python does when sorting the tuples.
pub fn sorted_registry_values(items: &[Value]) -> Vec<&[Value]> {
    let mut rows: Vec<&[Value]> = items
        .iter()
        .filter_map(|v| match v {
            Value::List(row) if row.len() == 3 => Some(row.as_slice()),
            _ => None,
        })
        .collect();
    rows.sort_by(|a, b| {
        let key = |r: &&[Value]| (r[0].as_str().unwrap_or("").to_owned(), r[1].as_str().unwrap_or("").to_owned());
        key(a).cmp(&key(b))
    });
    rows
}

fn format_registry_values(items: &[Value]) -> String {
    let mut text = String::new();
    for row in sorted_registry_values(items) {
        if !text.is_empty() {
            text.push_str(", ");
        }
        let name = row[0].as_str().filter(|s| !s.is_empty()).unwrap_or("(default)");
        let _ = write!(text, "{}: [{}] ", name, row[1].as_str().unwrap_or(""));
        match &row[2] {
            Value::Bytes(b) if !b.is_empty() => {
                let _ = write!(text, "({} bytes)", b.len());
            }
            v if v.truthy() => v.write_str(&mut text),
            _ => text.push_str("(empty)"),
        }
    }
    text
}
