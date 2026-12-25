//! Windows Event Log message strings.
//!
//! Messages are looked up in the resources collected from the evidence first
//! and in the winevt-rc database shipped with Plaso otherwise.

use crate::value::{EventData, Value};
use rustc_hash::FxHashMap;
use std::io::Read;
use std::sync::OnceLock;

const WINEVT_RC_DATABASE: &[u8] = include_bytes!("../data/winevt-rc.db.gz");
pub const DEFAULT_PARAMETER_FILES: [&str; 2] =
    ["%SystemRoot%\\System32\\MsObjs.dll", "%SystemRoot%\\System32\\kernel32.dll"];
const DEFAULT_LCID: u32 = 1033;

#[derive(Default, Clone, Debug)]
pub struct Provider {
    pub identifier: Option<String>,
    pub log_sources: Vec<String>,
    pub event_message_files: Vec<String>,
    pub parameter_message_files: Vec<String>,
}

/// Providers and message strings of a single origin.
#[derive(Default)]
pub struct ResourceSet {
    providers: Vec<Provider>,
    provider_index: FxHashMap<String, usize>,
    /// Lower case Windows path to message file number.
    files: FxHashMap<String, u32>,
    strings: FxHashMap<(u32, u32), String>,
    /// Provider, event identifier and version to message identifier.
    templates: FxHashMap<(String, u32, Option<u32>), u32>,
    pub environment: FxHashMap<String, String>,
}

/// Expands environment variables and removes the drive of a Windows path.
pub fn expand_windows_path(path: &str, environment: &FxHashMap<String, String>) -> String {
    let mut segments: Vec<String> = Vec::new();
    for segment in path.split('\\') {
        let upper = segment.to_uppercase();
        let name = upper.strip_prefix("%%ENVIRON_").and_then(|s| s.strip_suffix("%%"));
        let name = name.or_else(|| upper.strip_prefix('%').and_then(|s| s.strip_suffix('%')));
        match name.and_then(|n| environment.get(n)) {
            Some(value) => segments.extend(value.split('\\').map(str::to_owned)),
            None => segments.push(segment.to_owned()),
        }
    }
    let first = segments[0].to_uppercase();
    let b = first.as_bytes();
    if (b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic())
        || first == "%SYSTEMDRIVE%"
        || first == "%%ENVIRON_SYSTEMDRIVE%%"
    {
        segments[0].clear();
    }
    segments.join("\\")
}

impl ResourceSet {
    /// Splits a message file path into its lower case directory and file name.
    fn system_path(&self, path: &str) -> (String, String) {
        let (directory, name) = path.rsplit_once('\\').unwrap_or(("", path));
        let directory = if directory.is_empty() { "%SystemRoot%\\System32" } else { directory };
        (expand_windows_path(directory, &self.environment).to_lowercase(), name.to_lowercase())
    }

    pub fn add_provider(&mut self, provider: Provider) {
        let index = self.providers.len();
        if let Some(identifier) = &provider.identifier {
            self.provider_index.insert(identifier.to_lowercase(), index);
        }
        for source in &provider.log_sources {
            self.provider_index.insert(source.to_lowercase(), index);
        }
        self.providers.push(provider);
    }

    /// Lower case path of a message file, without variables.
    pub fn file_path(&self, path: &str) -> String {
        let (directory, name) = self.system_path(path);
        format!("{}\\{}", directory, name)
    }

    pub fn add_file(&mut self, windows_path: &str) -> u32 {
        let id = self.files.len() as u32;
        *self.files.entry(self.file_path(windows_path)).or_insert(id)
    }

    pub fn add_string(&mut self, file: u32, message_identifier: u32, text: String) {
        self.strings.entry((file, message_identifier)).or_insert(text);
    }

    pub fn add_template(&mut self, provider: String, event: u32, version: u32, message_identifier: u32) {
        self.templates.entry((provider.clone(), event, Some(version))).or_insert(message_identifier);
        self.templates.entry((provider, event, None)).or_insert(message_identifier);
    }

    fn provider(&self, identifier: Option<&str>, source: Option<&str>) -> Option<&Provider> {
        let find = |key: Option<&str>| self.provider_index.get(&key?.to_lowercase());
        find(identifier).or_else(|| find(source)).map(|i| &self.providers[*i])
    }

    fn find_string<'a>(&self, files: impl Iterator<Item = &'a str>, message_identifier: u32) -> Option<&str> {
        for path in files {
            let (directory, name) = self.system_path(path);
            for candidate in [format!("{}\\{}", directory, name), format!("{}\\en-us\\{}.mui", directory, name)] {
                if let Some(file) = self.files.get(&candidate) {
                    if let Some(text) = self.strings.get(&(*file, message_identifier)) {
                        return Some(text);
                    }
                }
            }
        }
        None
    }

    fn message(&self, identifier: Option<&str>, source: Option<&str>, id: u32, version: Option<u32>) -> Option<&str> {
        let provider = self.provider(identifier, source)?;
        let mapped = identifier
            .filter(|_| !self.templates.is_empty())
            .and_then(|p| self.templates.get(&(p.to_owned(), id, version)));
        let id = *mapped.unwrap_or(&id);
        self.find_string(provider.event_message_files.iter().map(String::as_str), id)
    }

    fn parameter(&self, identifier: Option<&str>, source: Option<&str>, id: u32) -> Option<&str> {
        let provider = self.provider(identifier, source)?;
        if provider.parameter_message_files.is_empty() {
            let files = provider.event_message_files.iter().map(String::as_str);
            self.find_string(files.chain(DEFAULT_PARAMETER_FILES), id)
        } else {
            self.find_string(provider.parameter_message_files.iter().map(String::as_str), id)
        }
    }
}

/// Messages of the database.
#[derive(Default)]
pub struct WinevtResources {
    database: OnceLock<ResourceSet>,
}

fn load_database() -> rusqlite::Result<ResourceSet> {
    let mut set = ResourceSet::default();
    let mut data = Vec::new();
    if flate2::read::GzDecoder::new(WINEVT_RC_DATABASE).read_to_end(&mut data).is_err() {
        return Ok(set);
    }
    let db = crate::sqlite::open_bytes(&data)?;
    let list = |s: Option<String>| -> Vec<String> {
        s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    };
    let mut statement = db.prepare(
        "SELECT identifier, log_sources, event_message_files, parameter_message_files \
         FROM winevtrc_eventlog_provider ORDER BY _identifier",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        set.add_provider(Provider {
            identifier: row.get(0)?,
            log_sources: list(row.get(1)?),
            event_message_files: list(row.get(2)?),
            parameter_message_files: list(row.get(3)?),
        });
    }
    let mut file_ids = FxHashMap::default();
    let mut statement = db.prepare("SELECT _identifier, windows_path FROM winevtrc_message_file ORDER BY _identifier")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        file_ids.insert(row.get::<_, u32>(0)?, set.add_file(&row.get::<_, String>(1)?));
    }
    let mut statement = db.prepare(
        "SELECT CAST(substr(t._message_file_identifier, 23) AS INTEGER), s.message_identifier, s.text \
         FROM winevtrc_message_string s JOIN winevtrc_message_table t \
         ON t._identifier = CAST(substr(s._message_table_identifier, 24) AS INTEGER) \
         WHERE t.language_identifier = ?",
    )?;
    let mut rows = statement.query([DEFAULT_LCID])?;
    while let Some(row) = rows.next()? {
        if let Some(file) = file_ids.get(&row.get::<_, u32>(0)?) {
            set.add_string(*file, row.get::<_, i64>(1)? as u32, row.get(2)?);
        }
    }
    Ok(set)
}

/// Converts a message table string to the replacement field syntax used here.
///
/// Place holders become `{n}` and literal curly brackets are doubled.
pub fn convert_message_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let text = text.trim_end_matches('\0');
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' | '\n' => {}
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            '%' => match chars.peek().copied() {
                Some('0') => {
                    let mut rest = chars.clone();
                    rest.next();
                    if !rest.peek().is_some_and(char::is_ascii_digit) {
                        break;
                    }
                    out.push('%');
                }
                Some('b') => {
                    chars.next();
                }
                Some(s @ (' ' | '.' | '!' | '%' | 'n' | 'r' | 't')) => {
                    chars.next();
                    out.push('\\');
                    out.push(s);
                }
                Some(d @ '1'..='9') => {
                    chars.next();
                    let mut number = d as usize - '0' as usize;
                    if let Some(e) = chars.peek().and_then(|c| c.to_digit(10)) {
                        chars.next();
                        number = number * 10 + e as usize;
                    }
                    for optional in ['!', 's', '!'] {
                        if chars.peek() == Some(&optional) {
                            chars.next();
                        }
                    }
                    out.push_str(&format!("{{{}:s}}", number - 1));
                }
                _ => out.push('%'),
            },
            c => out.push(c),
        }
    }
    out
}

/// Expands a template, `None` when it refers to a missing string.
fn expand_template(template: &str, strings: &[String]) -> Option<String> {
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
        } else {
            let end = tail.find('}')?;
            let index: usize = tail.get(1..end)?.trim_end_matches(":s").parse().ok()?;
            out.push_str(strings.get(index)?);
            rest = &tail[end + 1..];
        }
    }
    out.push_str(rest);
    Some(out)
}

impl WinevtResources {
    fn database(&self) -> &ResourceSet {
        self.database.get_or_init(|| load_database().unwrap_or_default())
    }

    fn lookup<'a>(
        &'a self,
        evidence: Option<&'a ResourceSet>,
        f: impl Fn(&'a ResourceSet) -> Option<&'a str>,
    ) -> Option<&'a str> {
        evidence.filter(|set| !set.strings.is_empty()).and_then(&f).or_else(|| f(self.database()))
    }

    /// Replaces `%%n` parameters by their message string.
    fn expand_parameters(
        &self,
        evidence: Option<&ResourceSet>,
        identifier: Option<&str>,
        source: Option<&str>,
        value: &str,
    ) -> String {
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        while let Some(i) = rest.find("%%") {
            out.push_str(&rest[..i]);
            let digits = rest[i + 2..].bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 || rest.as_bytes()[i + 2] == b'0' {
                out.push('%');
                rest = &rest[i + 1..];
                continue;
            }
            let end = i + 2 + digits;
            let id: Option<u32> = rest[i + 2..end].parse().ok();
            match id.and_then(|id| self.lookup(evidence, |set| set.parameter(identifier, source, id))) {
                Some(text) => out.push_str(text),
                None => out.push_str(&rest[i..end]),
            }
            rest = &rest[end..];
        }
        out.push_str(rest);
        out
    }

    pub fn format_event_message(&self, event: &EventData, evidence: Option<&ResourceSet>) -> Option<String> {
        let text = |name| event.get(name).and_then(Value::as_str).filter(|s| !s.is_empty());
        let identifier = text("provider_identifier");
        let source = text("source_name");
        if identifier.is_none() && source.is_none() {
            return None;
        }
        let id = event.get("message_identifier")?.as_i64().filter(|v| *v != 0)? as u32;
        let version = event.get("event_version").and_then(Value::as_i64).map(|v| v as u32);
        let template = self.lookup(evidence, |set| set.message(identifier, source, id, version))?;
        let strings: Vec<String> = match event.get("strings") {
            Some(Value::List(items)) => items
                .iter()
                .map(|v| match v.as_str() {
                    Some(s) if s.contains("%%") => self.expand_parameters(evidence, identifier, source, s),
                    Some(s) => s.to_owned(),
                    None => String::new(),
                })
                .collect(),
            _ => Vec::new(),
        };
        expand_template(template, &strings)
    }
}
