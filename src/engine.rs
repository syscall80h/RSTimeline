//! File processing: parser selection, event production and time line creation.

use crate::datetime::{civil_from_days, Dt};
use crate::formatters::{DataType, Formatters};
use crate::output::{EventContext, Moment, Sink, StreamFields};
use crate::parsers::{self, Parser};
use crate::archive::ArchiveFileSystem;
use crate::progress::Progress;
use crate::system::{find_system, System};
use crate::ntfs::INDEX_MASK;
use crate::ntfs_volume::metadata_file;
use crate::value::{EventData, Value};
use crate::vfs::{Data, DerivedFileSystem, Entry, FileSystem, Kind};
use crate::winevt_rc::WinevtResources;
use chrono::{Offset, TimeZone};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Reasons why a parser gave up on a file.
#[derive(Debug)]
pub enum Error {
    /// The file is not in the format of the parser.
    WrongParser,
    /// The file is in the right format but could not be read.
    Failure(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Failure(e.to_string())
    }
}
impl From<String> for Error {
    fn from(e: String) -> Self {
        Error::Failure(e)
    }
}
impl From<crate::bytes::Truncated> for Error {
    fn from(e: crate::bytes::Truncated) -> Self {
        Error::Failure(e.to_string())
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Failure(e.to_string())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Hasher {
    Md5,
    Sha1,
    Sha256,
}

pub struct Options {
    pub hashers: Vec<Hasher>,
    pub hash_size_limit: u64,
    /// Types of the archives in the source of which the files are processed.
    pub archives: Vec<String>,
    /// Time zone of local times when the evidence does not define one.
    pub time_zone: Option<chrono_tz::Tz>,
    pub preferred_year: Option<i32>,
    pub parser_filter: ParserFilter,
    /// Use the name of the system when an event has no hostname.
    pub fallback_hostname: bool,
    /// Leave out times that are not of activity on the system.
    pub activity_only: bool,
    /// File system with copies of files, of which the times are not reported.
    pub copies: Option<Arc<dyn FileSystem>>,
    pub log: Option<Mutex<std::io::BufWriter<std::fs::File>>>,
}

/// Tests if a time is that of activity on the system, other than when something expires or was compiled.
fn is_activity(data_type: &str, description: &str) -> bool {
    !data_type.starts_with("pe_coff:") && !matches!(description, "Compile Time" | "Expiration Time" | "Link Time")
}

/// Selection of parsers and plugins by name.
#[derive(Default)]
pub struct ParserFilter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl ParserFilter {
    /// Tests a parser (`name`) or a plugin (`parser/plugin`).
    pub fn enabled(&self, name: &str) -> bool {
        let covers = |rule: &String| {
            let rule = rule.as_str();
            rule == name || name.strip_prefix(rule).is_some_and(|r| r.starts_with('/'))
        };
        if self.exclude.iter().any(covers) {
            return false;
        }
        // A parser is needed when one of its plugins is selected.
        let needed = |rule: &String| rule.strip_prefix(name).is_some_and(|r| r.starts_with('/'));
        self.include.is_empty() || self.include.iter().any(|r| covers(r) || needed(r))
    }
}

pub struct App {
    pub formatters: Formatters,
    pub resources: WinevtResources,
    pub systems: Vec<System>,
    pub options: Options,
    pub sink: Sink,
    pub registry: std::sync::OnceLock<parsers::winreg::Dispatch>,
    pub parsers: Vec<Parser>,
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub warnings: AtomicU64,
    pub progress: Arc<Progress>,
}

/// Dates seen in a log that lacks a year, or a full date, per entry.
#[derive(Clone, Debug)]
pub struct DateLess {
    /// Only the year is missing.
    pub year_only: bool,
    pub earliest: Option<(i32, i32, i32)>,
    pub last_relative: Option<(i32, i32, i32)>,
    pub latest: Option<(i32, i32, i32)>,
}

/// State kept while a single data stream is parsed.
pub struct Ctx<'a> {
    pub app: &'a App,
    pub entry: &'a Entry,
    pub data: &'a [u8],
    pub system: Option<&'a System>,
    stream: StreamFields,
    pending: Mutex<Vec<(String, EventData)>>,
    date_less: Mutex<Option<DateLess>>,
    produced: AtomicBool,
}

fn json_string(s: &str) -> String {
    let mut out = Vec::new();
    crate::output::write_json_str(s, &mut out);
    String::from_utf8(out).unwrap()
}

/// Replaces control characters, as Plaso does for paths that are displayed.
fn printable(s: &str) -> String {
    if !s.chars().any(char::is_control) {
        return s.to_owned();
    }
    s.chars().map(|c| if c.is_control() { format!("\\x{:02x}", c as u32) } else { c.to_string() }).collect()
}

/// Serializes the dfVFS path specification of an entry.
pub fn path_spec(entry: &Entry) -> String {
    let mut fields = vec![("__type__", "\"PathSpec\"".to_owned())];
    let indicator = entry.fs.type_indicator();
    let compression = match indicator {
        "BZIP2" => Some("bzip2"),
        "XZ" => Some("xz"),
        _ => None,
    };
    if let Some(method) = compression {
        fields.push(("compression_method", format!("\"{}\"", method)));
    }
    if let Some(stream) = &entry.stream {
        fields.push(("data_stream", json_string(stream)));
    }
    if let Some(identifier) = entry.inode.filter(|_| matches!(indicator, "APFS" | "FAT" | "HFS")) {
        fields.push(("identifier", identifier.to_string()));
    }
    if let Some(inode) = entry.inode.filter(|_| matches!(indicator, "EXT" | "TSK" | "XFS")) {
        fields.push(("inode", inode.to_string()));
    }
    if indicator != "GZIP" && compression.is_none() {
        fields.push(("location", json_string(&entry.path)));
    }
    if indicator == "NTFS" {
        if let Some(index) = entry.name_attribute {
            fields.push(("mft_attribute", index.to_string()));
        }
        fields.push(("mft_entry", (entry.inode.unwrap_or(0) & INDEX_MASK).to_string()));
    }
    if let Some(parent) = entry.fs.parent_path_spec() {
        fields.push(("parent", parent.to_owned()));
    }
    fields.push(("type_indicator", format!("\"{}\"", if compression.is_some() { "COMPRESSED_STREAM" } else { indicator })));
    let body: Vec<String> = fields.iter().map(|(k, v)| format!("\"{}\": {}", k, v)).collect();
    format!("{{{}}}", body.join(", "))
}

pub fn location(entry: &Entry) -> String {
    match &entry.stream {
        Some(stream) => printable(&format!("{}:{}", entry.path, stream)),
        None => printable(&entry.path),
    }
}

pub fn display_name(entry: &Entry) -> String {
    format!("{}{}:{}", entry.fs.display_prefix(), entry.fs.type_indicator(), location(entry))
}

fn hash_fields(hashers: &[Hasher], data: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    use sha2::Digest;
    let hex = |d: &[u8]| {
        let digits: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        format!("\"{}\"", digits).into_bytes()
    };
    let one = |h: &Hasher| match h {
        Hasher::Md5 => ("md5_hash", hex(&md5::Md5::digest(data))),
        Hasher::Sha1 => ("sha1_hash", hex(&sha1::Sha1::digest(data))),
        Hasher::Sha256 => ("sha256_hash", hex(&sha2::Sha256::digest(data))),
    };
    hashers.iter().map(one).collect()
}

impl<'a> Ctx<'a> {
    pub fn new(app: &'a App, entry: &'a Entry, data: &'a [u8], hashes: &[(&'static str, Vec<u8>)]) -> Self {
        let mut json = hashes.to_vec();
        if entry.kind == Kind::File {
            json.push(("pathspec", path_spec(entry).into_bytes()));
        }
        Ctx {
            app,
            entry,
            data,
            system: find_system(&app.systems, entry),
            stream: StreamFields { display_name: display_name(entry), json },
            pending: Mutex::default(),
            date_less: Mutex::default(),
            produced: AtomicBool::new(false),
        }
    }

    /// Records a problem that did not prevent the rest of the file from being read.
    pub fn warn(&self, parser: &str, message: impl std::fmt::Display) {
        self.app.warn(&self.stream.display_name, parser, message);
    }

    /// Defines how relative dates in this file must be completed.
    pub fn set_date_less(&self, helper: DateLess) {
        *self.date_less.lock().unwrap() = Some(helper);
    }

    /// Produces event data; `parser` is the parser chain such as "winreg/bam".
    pub fn emit(&self, parser: &str, event: EventData) {
        self.produced.store(true, Ordering::Relaxed);
        let relative = event.fields.iter().any(|(_, v)| match v {
            Value::DateTime(d) => d.is_delta,
            Value::DateTimes(l) => l.iter().any(|d| d.is_delta),
            _ => false,
        });
        if relative {
            self.pending.lock().unwrap().push((parser.to_owned(), event));
        } else {
            self.timeline(parser, &event, None);
        }
    }

    fn flush_pending(&self) {
        let pending = std::mem::take(&mut *self.pending.lock().unwrap());
        if pending.is_empty() {
            return;
        }
        let base = self.base_date();
        for (parser, event) in pending {
            self.timeline(&parser, &event, Some(base));
        }
    }

    fn base_date(&self) -> (i32, i32, i32) {
        if let Some(year) = self.app.options.preferred_year {
            return (year, 0, 0);
        }
        let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86400);
        let (y, m, d) = civil_from_days(days as i64);
        let today = (y as i32, m as i32, d as i32);
        let Some(helper) = self.date_less.lock().unwrap().clone() else { return (today.0, 0, 0) };
        let trim = |v: (i32, i32, i32)| if helper.year_only { (v.0, 0, 0) } else { v };
        let current = trim(today);
        let (earliest, latest) = (helper.earliest.map(trim), helper.latest.map(trim));
        let relative = helper.last_relative.map(trim).unwrap_or((0, 0, 0));
        let minus = |a: (i32, i32, i32)| (a.0 - relative.0, a.1 - relative.1, a.2 - relative.2);
        match (earliest, latest) {
            (None, None) => current,
            (Some(e), _) if (e.0 + relative.0, e.1 + relative.1, e.2 + relative.2) < current => e,
            (_, Some(l)) if l < current => minus(l),
            _ => minus(current),
        }
    }

    /// Creates the events for every time attribute of the event data.
    fn timeline(&self, parser: &str, event: &EventData, base: Option<(i32, i32, i32)>) {
        let data_type = self.app.formatters.get(event.data_type);
        let Some(definition) = data_type else { return };
        let mut moments: Vec<Moment> = Vec::with_capacity(4);
        let mut is_filtered = false;
        for (name, description) in &definition.times {
            let times: &[Dt] = match event.get(name) {
                Some(Value::DateTime(d)) => std::slice::from_ref(d),
                Some(Value::DateTimes(l)) => l,
                _ => continue,
            };
            if self.app.options.activity_only && !is_activity(event.data_type, description) {
                is_filtered = true;
                continue;
            }
            moments.extend(times.iter().map(|d| self.moment(parser, d, description, base)));
        }
        if moments.is_empty() {
            if is_filtered || !definition.place_holder {
                return;
            }
            moments.push(Moment { date_time: Dt::not_set(), timestamp: 0, description: "Not a time" });
        }
        self.write(parser, event, definition, &moments);
    }

    fn write(&self, parser: &str, event: &EventData, definition: &DataType, moments: &[Moment]) {
        let mut message = String::with_capacity(256);
        definition.message(event, &self.app.resources, self.system.map(|system| &system.resources), &mut message);
        let text = |name| event.get(name).and_then(Value::as_str).filter(|s| !s.is_empty());
        let username = text("username")
            .filter(|s| *s != "-")
            .or_else(|| text("user_sid").and_then(|sid| self.system?.users.get(sid)).map(String::as_str));
        let system = self.system.filter(|_| self.app.options.fallback_hostname);
        let hostname = text("hostname").or(system.and_then(|system| system.hostname.as_deref()));
        let context = EventContext {
            event,
            data_type: Some(definition),
            parser,
            message: &message,
            stream: &self.stream,
            hostname,
            username,
        };
        self.app.sink.write(&context, moments);
    }

    fn moment<'d>(&self, parser: &str, date_time: &Dt, description: &'d str, base: Option<(i32, i32, i32)>) -> Moment<'d> {
        let resolved = if date_time.is_delta {
            base.and_then(|b| date_time.apply_base_date(b))
        } else {
            Some(date_time.clone())
        };
        let timestamp = resolved.as_ref().and_then(Dt::micros).and_then(|v| i64::try_from(v).ok());
        let (Some(mut date_time), Some(mut timestamp)) = (resolved, timestamp) else {
            self.warn(parser, format!("unable to determine timestamp of: {:?}", date_time));
            return Moment { date_time: Dt::invalid(), timestamp: 0, description };
        };
        if date_time.is_local {
            date_time.is_local = false;
            let hint = date_time.tz_hint.as_ref().and_then(|h| h.parse::<chrono_tz::Tz>().ok());
            let system_zone = self.system.and_then(|system| system.time_zone);
            // The user can override the time zone, except that of a disk image like Plaso.
            let is_image = self.system.is_some_and(|system| system.is_image);
            let (first, second) = (system_zone, self.app.options.time_zone);
            let zone = hint.or(if is_image { first.or(second) } else { second.or(first) });
            if let Some(zone) = zone.filter(|z| *z != chrono_tz::UTC) {
                let offset = standard_offset(zone, timestamp.div_euclid(1_000_000));
                timestamp -= offset as i64 * 1_000_000;
                date_time.tz_offset = Some(offset.div_euclid(60));
            }
        }
        Moment { date_time, timestamp, description }
    }
}

/// Offset from UTC in seconds of a local time, ignoring daylight saving time
/// when the local time is ambiguous or does not exist.
fn standard_offset(zone: chrono_tz::Tz, local_seconds: i64) -> i32 {
    let Some(local) = chrono::DateTime::from_timestamp(local_seconds, 0).map(|d| d.naive_utc()) else { return 0 };
    match zone.offset_from_local_datetime(&local) {
        chrono::LocalResult::Single(o) => o.fix().local_minus_utc(),
        chrono::LocalResult::Ambiguous(a, b) => a.fix().local_minus_utc().min(b.fix().local_minus_utc()),
        chrono::LocalResult::None => {
            zone.offset_from_utc_datetime(&(local - chrono::Duration::hours(24))).fix().local_minus_utc()
        }
    }
}

/// Number of bytes to process, to determine the progress.
fn work(entry: &Entry) -> u64 {
    // The other files with the structure of a file system are not read or have a large sparse part.
    let is_read = matches!(metadata_file(entry), None | Some(Some("mft")));
    entry.size.filter(|_| entry.kind == Kind::File && is_read).unwrap_or(0)
}

fn signature_matches(data: &[u8], offset: i64, pattern: &[u8]) -> bool {
    let start = if offset < 0 { data.len() as i64 + offset } else { offset };
    start >= 0 && data.get(start as usize..).is_some_and(|d| d.starts_with(pattern))
}

impl App {
    pub fn warn(&self, display_name: &str, parser: &str, message: impl std::fmt::Display) {
        self.warnings.fetch_add(1, Ordering::Relaxed);
        if let Some(log) = &self.options.log {
            use std::io::Write;
            let _ = writeln!(log.lock().unwrap(), "[WARNING] {} [{}] {}", display_name, parser, message);
        }
    }

    pub fn enabled(&self, name: &str) -> bool {
        self.options.parser_filter.enabled(name)
    }

    fn has_file_stat(&self, entry: &Entry) -> bool {
        // Files in an archive that was collected are not part of the same file system, their times are original.
        let is_copy = self.options.copies.as_ref().is_some_and(|fs| std::ptr::addr_eq(Arc::as_ptr(fs), Arc::as_ptr(&entry.fs)));
        entry.stream.is_none() && !is_copy && self.enabled("filestat")
    }

    /// Walks directory trees and processes all entries in parallel.
    pub fn process_trees(&self, roots: Vec<Entry>) {
        rayon::scope(|scope| {
            for root in roots {
                self.progress.add_total(work(&root));
                scope.spawn(move |scope| self.spawn(scope, root, 0));
            }
        });
    }

    fn spawn<'s>(&'s self, scope: &rayon::Scope<'s>, entry: Entry, depth: usize) {
        if entry.kind == Kind::Directory && depth < 255 {
            match entry.list() {
                Ok(children) => {
                    self.progress.add_total(children.iter().map(work).sum());
                    for child in children {
                        scope.spawn(move |scope| self.spawn(scope, child, depth + 1));
                    }
                }
                Err(e) => self.warn(&display_name(&entry), "", format!("unable to read directory: {}", e)),
            }
        }
        // The root directory of a file system in another file has no metadata of its own.
        if depth > 0 || entry.fs.type_indicator() == "OS" {
            self.process_guarded(&entry);
        }
        if entry.kind == Kind::File {
            self.progress.finish_file(work(&entry));
        }
    }

    /// Keeps a defect in a single parser from aborting the whole run.
    fn process_guarded(&self, entry: &Entry) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.process(entry)));
        if result.is_err() {
            self.warn(&display_name(entry), "", "parser crashed, results of this file are incomplete");
        }
    }

    fn process(&self, entry: &Entry) {
        self.files.fetch_add(1, Ordering::Relaxed);
        if let Some(parser) = metadata_file(entry) {
            return self.process_metadata_file(entry, parser);
        }
        if entry.kind != Kind::File {
            if self.has_file_stat(entry) {
                parsers::filestat::parse(&Ctx::new(self, entry, &[], &[]));
            }
            return;
        }
        let data = match entry.read() {
            Ok(data) => data,
            Err(e) => {
                self.warn(&display_name(entry), "", format!("unable to read file: {}", e));
                Data::Owned(Vec::new())
            }
        };
        self.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        let limit = self.options.hash_size_limit;
        let hash = limit == 0 || data.len() as u64 <= limit;
        let hashers: &[Hasher] = if hash { &self.options.hashers } else { &[] };
        // Hashing is independent of parsing and dominates for large files.
        let hashes = hash_fields(hashers, &data);
        let ctx = Ctx::new(self, entry, &data, &hashes);
        if !matches!(entry.fs.type_indicator(), "BZIP2" | "XZ") && self.has_file_stat(entry) {
            parsers::filestat::parse(&ctx);
        }
        if data.is_empty() || parsers::skip_content(entry) {
            return;
        }
        if self.process_compressed(entry, &data) {
            return;
        }
        let archive_type = crate::archive::archive_type(&data);
        let is_enabled = |name: &&str| self.options.archives.iter().any(|item| item.eq_ignore_ascii_case(name));
        let is_archive = archive_type.filter(is_enabled).is_some();
        if archive_type != Some("TAR") || !is_archive {
            self.parse_content(&ctx);
            ctx.flush_pending();
        }
        drop(ctx);
        if is_archive {
            match ArchiveFileSystem::open(entry, Arc::new(data)) {
                Ok(root) => self.process_trees(vec![root]),
                Err(e) => self.warn(&display_name(entry), "", format!("unable to read archive: {}", e)),
            }
        }
    }

    /// Processes a file with the structure of a file system, most of which have only metadata of interest.
    fn process_metadata_file(&self, entry: &Entry, parser: Option<&str>) {
        if self.has_file_stat(entry) {
            let mut ctx = Ctx::new(self, entry, &[], &[]);
            ctx.stream.json.clear();
            parsers::filestat::parse(&ctx);
        }
        let Some(parser) = self.parsers.iter().find(|item| Some(item.name) == parser) else { return };
        let result = entry.read().map_err(|e| format!("unable to read file: {}", e)).and_then(|data| {
            self.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            (parser.parse)(&Ctx::new(self, entry, &data, &[])).map_err(|e| match e {
                Error::WrongParser => "unsupported data".to_owned(),
                Error::Failure(message) => message,
            })
        });
        if let Err(message) = result {
            self.warn(&display_name(entry), parser.name, message);
        }
    }

    fn parse_content(&self, ctx: &Ctx) {
        let run = |parser: &Parser| -> Option<bool> {
            match (parser.parse)(ctx) {
                Ok(()) => Some(true),
                Err(Error::WrongParser) => None,
                Err(Error::Failure(message)) => {
                    ctx.warn(parser.name, message);
                    Some(false)
                }
            }
        };
        let mut done = false;
        for parser in &self.parsers {
            if parser.signatures.iter().any(|(offset, pattern)| signature_matches(ctx.data, *offset, pattern)) {
                match run(parser) {
                    Some(true) => done = true,
                    Some(false) => return,
                    None => {}
                }
            }
        }
        if done {
            return;
        }
        for parser in self.parsers.iter().filter(|p| p.signatures.is_empty() || p.always_try) {
            if run(parser) == Some(false) {
                return;
            }
        }
    }

    /// Processes the contents of a compressed file, returns false for others.
    fn process_compressed(&self, entry: &Entry, data: &[u8]) -> bool {
        let Some((type_indicator, result)) = crate::compression::decompress_stream(data) else { return false };
        match result {
            Ok(content) => {
                self.process(&DerivedFileSystem::entry(entry, type_indicator, content));
            }
            Err(e) => self.warn(&display_name(entry), "", format!("unable to decompress: {}", e)),
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_of_activity() {
        assert!(is_activity("windows:registry:amcache", "Content Modification Time"));
        assert!(!is_activity("windows:registry:amcache", "Link Time"));
        assert!(is_activity("chrome:cookie:entry", "Last Access Time"));
        assert!(!is_activity("chrome:cookie:entry", "Expiration Time"));
        assert!(!is_activity("pe_coff:file", "Creation Time"));
    }
}
