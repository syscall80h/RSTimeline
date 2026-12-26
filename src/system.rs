//! Information about the systems in the source, collected before the files are processed.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::bytes::{guid, until_nul, utf16, Bytes, Truncated};
use crate::pe::PeFile;
use crate::plist::Plist;
use crate::presets::find_presets;
use crate::regf::{Hive, Key};
use crate::regf_log::{recover_file, Recovery};
use crate::vfs::{Data, Entry, Kind};
use crate::windows_tables::time_zone;
use crate::winevt_rc::{convert_message_string, Provider, ResourceSet};

/// Language code identifier of the messages, the same as that of the database with messages.
const ENGLISH: u32 = 1033;

/// A system of which the root directory was found in the source.
pub struct System {
    pub root: Entry,
    /// The system is stored in a disk image.
    pub is_image: bool,
    /// Name of the operating system family.
    pub family: &'static str,
    product: Option<String>,
    pub hostname: Option<String>,
    pub time_zone: Option<chrono_tz::Tz>,
    /// Security identifier to user name.
    pub users: FxHashMap<String, String>,
    pub resources: ResourceSet,
}

/// Finds files by path, ignoring case.
struct Finder {
    root: Entry,
    directories: HashMap<String, HashMap<String, Entry>>,
}

impl Finder {
    fn children(&mut self, directory: &Entry) -> &HashMap<String, Entry> {
        self.directories.entry(directory.path.clone()).or_insert_with(|| {
            let children = directory.list().unwrap_or_default();
            children.into_iter().map(|child| (child.name().to_lowercase(), child)).collect()
        })
    }

    fn find(&mut self, path: &str) -> Option<Entry> {
        let mut entry = self.root.clone();
        for name in path.split(['/', '\\']).filter(|name| !name.is_empty()) {
            entry = self.children(&entry).get(&name.to_lowercase())?.clone();
        }
        Some(entry)
    }

    fn read_text(&mut self, path: &str) -> Option<String> {
        let data = self.find(path).filter(|file| file.kind == Kind::File)?.read().ok()?;
        Some(String::from_utf8_lossy(&data).into_owned())
    }

    fn is_system_root(&mut self) -> bool {
        const FILES: [&str; 7] = [
            "Windows/System32/config",
            "WinNT/System32/config",
            "etc/hostname",
            "etc/localtime",
            "etc/passwd",
            "etc/timezone",
            "Library/Preferences/SystemConfiguration/preferences.plist",
        ];
        FILES.iter().any(|path| self.find(path).is_some())
    }
}

const MAXIMUM_DEPTH: usize = 6;
const MAXIMUM_DIRECTORIES: usize = 10_000;

/// Tests if the source is a collection of files with the `$MFT` of a volume, which has the times of the original files.
pub fn is_collection_with_mft(source: &Entry) -> bool {
    if !matches!(source.fs.type_indicator(), "OS" | "TAR" | "ZIP") {
        return false;
    }
    let mut queue = VecDeque::from([(source.clone(), 0)]);
    let mut count = 0;
    while let Some((directory, depth)) = queue.pop_front() {
        count += 1;
        if directory.kind != Kind::Directory || count > MAXIMUM_DIRECTORIES {
            continue;
        }
        let children = directory.list().unwrap_or_default();
        let is_mft = |file: &Entry| file.kind == Kind::File && file.name() == "$MFT" && file.size != Some(0);
        if children.iter().any(is_mft) {
            return true;
        }
        if depth < MAXIMUM_DEPTH {
            queue.extend(children.into_iter().map(|child| (child, depth + 1)));
        }
    }
    false
}

/// Finds the root directories of systems, such as "C" in a collection of files.
pub fn find_systems(source: &Entry) -> Vec<System> {
    let mut systems = Vec::new();
    let mut queue = VecDeque::from([(source.clone(), 0)]);
    let mut count = 0;
    while let Some((directory, depth)) = queue.pop_front() {
        count += 1;
        if directory.kind != Kind::Directory || count > MAXIMUM_DIRECTORIES {
            continue;
        }
        let mut finder = Finder { root: directory.clone(), directories: HashMap::new() };
        if finder.is_system_root() {
            systems.push(System::read(finder));
        } else if depth < MAXIMUM_DEPTH {
            let mut children: Vec<Entry> = finder.children(&directory).values().cloned().collect();
            children.sort_by(|a, b| a.path.cmp(&b.path));
            queue.extend(children.into_iter().map(|child| (child, depth + 1)));
        }
    }
    systems
}

/// Returns the system that contains a file, or the only system of the source.
pub fn find_system<'a>(systems: &'a [System], file: &Entry) -> Option<&'a System> {
    let mut entry = Some(file);
    while let Some(file) = entry {
        if let Some(system) = systems.iter().filter(|system| system.contains(file)).max_by_key(|s| s.root.path.len()) {
            return Some(system);
        }
        entry = file.fs.container();
    }
    Some(systems).filter(|systems| systems.len() == 1).map(|systems| &systems[0])
}

impl System {
    fn contains(&self, file: &Entry) -> bool {
        let is_same = Arc::as_ptr(&self.root.fs) as *const () == Arc::as_ptr(&file.fs) as *const ();
        let separator = file.fs.separator();
        let path = file.path.strip_prefix(self.root.path.trim_end_matches(separator));
        is_same && path.is_some_and(|path| path.is_empty() || path.starts_with(separator))
    }

    fn read(mut files: Finder) -> System {
        let mut system = System {
            is_image: !matches!(files.root.fs.type_indicator(), "OS" | "TAR" | "ZIP"),
            root: files.root.clone(),
            family: if files.find("System/Library").is_some() { "MacOS" } else { "Linux" },
            product: None,
            hostname: None,
            time_zone: None,
            users: FxHashMap::default(),
            resources: ResourceSet::default(),
        };
        system.read_unix(&mut files);
        system.read_macos(&mut files);
        system.read_windows(&mut files);
        system
    }

    fn read_unix(&mut self, files: &mut Finder) {
        let mut first_line = |path: &str| {
            let text = files.read_text(path)?;
            Some(text.lines().next()?.trim().to_owned()).filter(|line| !line.is_empty())
        };
        self.hostname = first_line("etc/hostname");
        let time_zone = first_line("etc/timezone").and_then(|name| name.parse().ok());
        let local_time = ["etc/localtime", "private/etc/localtime"].into_iter().find_map(|path| files.find(path));
        self.time_zone = time_zone.or_else(|| read_local_time(&local_time?)?.parse().ok());
    }

    fn read_macos(&mut self, files: &mut Finder) {
        fn find_name(plist: &Plist) -> Option<&str> {
            plist.dict().iter().find_map(|(name, value)| match value {
                Plist::Text(text) if matches!(name.as_str(), "ComputerName" | "LocalHostName") => {
                    Some(text.as_str()).filter(|text| !text.is_empty())
                }
                _ => find_name(value),
            })
        }
        let file = files.find("Library/Preferences/SystemConfiguration/preferences.plist");
        let plist = file.and_then(|file| Plist::parse(&file.read().ok()?).ok());
        if let Some(name) = plist.as_ref().and_then(find_name) {
            self.hostname = Some(name.to_owned());
        }
    }

    fn read_windows(&mut self, files: &mut Finder) {
        let directories = ["Windows", "WinNT", "WINNT35", "WTSRV"];
        let Some(system_root) = directories.into_iter().find_map(|name| files.find(name)) else { return };
        self.family = "Windows NT";
        let system_root = format!("\\{}", system_root.name());
        self.set_variable("SYSTEMROOT", system_root.clone());
        self.set_variable("WINDIR", system_root.clone());

        let mut hive = |name: &str| {
            let file = files.find(&format!("{}/System32/config/{}", system_root, name))?;
            let data = file.read().ok()?;
            Some(match recover_file(&file, &data) {
                Recovery::Recovered(data) => Data::Owned(data),
                _ => data,
            })
        };
        let mut providers = Providers::default();
        if let Some(data) = hive("SOFTWARE") {
            if let Err(error) = Hive::open(&data).and_then(|hive| Ok(self.read_software(&hive.root("")?, &mut providers))) {
                eprintln!("unable to read SOFTWARE registry file: {}", error);
            }
        }
        if let Some(data) = hive("SYSTEM") {
            if let Err(error) = Hive::open(&data).and_then(|hive| Ok(self.read_system(&hive.root("")?, &mut providers))) {
                eprintln!("unable to read SYSTEM registry file: {}", error);
            }
        }
        self.read_message_files(files, &providers.providers);
        for provider in providers.providers {
            self.resources.add_provider(provider);
        }
    }

    /// Returns the names of the presets for this system.
    pub fn presets(&self) -> Vec<&'static str> {
        find_presets(self.family, self.product.as_deref())
    }

    fn set_variable(&mut self, name: &str, value: String) {
        self.resources.environment.insert(name.to_owned(), value);
    }

    fn read_software(&mut self, root: &Key, providers: &mut Providers) {
        let version = root.find("Microsoft\\Windows NT\\CurrentVersion");
        self.product = version.and_then(|key| key.text("ProductName"));
        if let Some(profiles) = root.find("Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
            for key in profiles.sub_keys() {
                let path = key.text("ProfileImagePath").unwrap_or_default();
                let name = path.trim_end_matches('\\').rsplit('\\').next().unwrap_or("");
                if !name.is_empty() {
                    self.users.insert(key.name.clone(), name.to_owned());
                }
            }
            if let Some(path) = profiles.text("ProgramData").or_else(|| profiles.text("AllUsersProfile")) {
                self.set_variable("PROGRAMDATA", path.clone());
                self.set_variable("ALLUSERSPROFILE", path);
            }
        }
        if let Some(key) = root.find("Microsoft\\Windows\\CurrentVersion") {
            for (name, value) in [("PROGRAMFILES", "ProgramFilesDir"), ("PROGRAMFILES(X86)", "ProgramFilesDir (x86)")] {
                if let Some(path) = key.text(value) {
                    self.set_variable(name, path);
                }
            }
        }
        if let Some(publishers) = root.find("Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers") {
            for key in publishers.sub_keys() {
                if let Some(source) = key.text("") {
                    providers.add(Provider {
                        identifier: Some(key.name.to_lowercase()),
                        log_sources: vec![source.to_lowercase()],
                        event_message_files: message_files(&key, "MessageFileName"),
                        parameter_message_files: Vec::new(),
                    });
                }
            }
        }
        // The time zones by their localized name, needed to read the current time zone.
        if let Some(zones) = root.find("Microsoft\\Windows NT\\CurrentVersion\\Time Zones") {
            for key in zones.sub_keys() {
                for name in ["Std", "MUI_Std"] {
                    if let Some(name) = key.text(name) {
                        providers.time_zones.insert(name, key.name.clone());
                    }
                }
            }
        }
    }

    fn read_system(&mut self, root: &Key, providers: &mut Providers) {
        let current = root.find("Select").and_then(|key| key.integer("Current")).unwrap_or(1);
        let Some(control_set) = root.sub_key(&format!("ControlSet{:03}", current)) else { return };
        let name = control_set.find("Control\\ComputerName\\ComputerName").and_then(|key| key.text("ComputerName"));
        self.hostname = name.filter(|name| !name.is_empty()).or(self.hostname.take());
        if let Some(key) = control_set.find("Control\\TimeZoneInformation") {
            let read = |value: &str| {
                let name = key.text(value)?;
                let name = providers.time_zones.get(&name).unwrap_or(&name);
                time_zone(name).unwrap_or(name).parse().ok()
            };
            self.time_zone = read("TimeZoneKeyName").or_else(|| read("StandardName")).or(self.time_zone);
        }
        let logs = control_set.find("Services\\EventLog").map_or_else(Vec::new, |key| key.sub_keys());
        for key in logs.iter().flat_map(Key::sub_keys) {
            providers.add(Provider {
                identifier: key.text("ProviderGuid").map(|identifier| identifier.to_lowercase()),
                log_sources: vec![key.name.to_lowercase()],
                event_message_files: message_files(&key, "EventMessageFile"),
                parameter_message_files: message_files(&key, "ParameterMessageFile"),
            });
        }
    }

    /// Reads the messages from the files of the event log providers.
    fn read_message_files(&mut self, files: &mut Finder, providers: &[Provider]) {
        let mut paths: Vec<String> = providers
            .iter()
            .flat_map(|provider| provider.event_message_files.iter().chain(&provider.parameter_message_files).cloned())
            .chain(crate::winevt_rc::DEFAULT_PARAMETER_FILES.map(str::to_owned))
            .map(|path| self.resources.file_path(&path))
            .collect();
        paths.sort_unstable();
        paths.dedup();
        let mut found = Vec::new();
        for path in paths {
            let (directory, name) = path.rsplit_once('\\').unwrap_or(("", &path));
            for path in [path.clone(), format!("{}\\en-us\\{}.mui", directory, name)] {
                if let Some(file) = files.find(&path) {
                    found.push((path, file));
                }
            }
        }
        let read = |(path, file): (String, Entry)| Some((path, read_messages(&file.read().ok()?)?));
        for (path, messages) in found.into_par_iter().filter_map(read).collect::<Vec<_>>() {
            let file = self.resources.add_file(&path);
            for (identifier, text) in messages.strings {
                self.resources.add_string(file, identifier, text);
            }
            for (provider, event, version, identifier) in messages.templates {
                self.resources.add_template(provider, event, version, identifier);
            }
        }
    }
}

/// Reads the name of the time zone from a link to the file or its content.
fn read_local_time(file: &Entry) -> Option<String> {
    if let Some(target) = file.fs.link(file) {
        return Some(target.split_once("zoneinfo/")?.1.to_owned());
    }
    const TIME: i32 = 1_483_228_800;
    const HEADER_SIZE: usize = 44;
    let data = file.read().ok()?;
    if !data.starts_with(b"TZif") {
        return None;
    }
    let (times, types) = (data.u32be(32).ok()? as usize, data.u32be(36).ok()? as usize);
    let previous = (0..times).take_while(|index| data.i32be(HEADER_SIZE + index * 4).is_ok_and(|time| time <= TIME)).last();
    let type_index = previous.map_or(Ok(0), |index| data.byte(HEADER_SIZE + times * 4 + index)).ok()? as usize;
    let types_offset = HEADER_SIZE + times * 5;
    let name_offset = data.byte(types_offset + type_index * 6 + 5).ok()? as usize;
    Some(String::from_utf8_lossy(until_nul(data.tail(types_offset + types * 6 + name_offset))).into_owned())
}

/// Event log providers, where those with the same identifier or source are merged.
#[derive(Default)]
struct Providers {
    providers: Vec<Provider>,
    by_identifier: HashMap<String, usize>,
    by_source: HashMap<String, usize>,
    time_zones: HashMap<String, String>,
}

impl Providers {
    fn add(&mut self, provider: Provider) {
        let source = provider.log_sources[0].clone();
        let known = provider.identifier.as_ref().and_then(|identifier| self.by_identifier.get(identifier));
        let Some(index) = known.or_else(|| self.by_source.get(&source)).copied() else {
            let index = self.providers.len();
            self.by_source.insert(source, index);
            if let Some(identifier) = &provider.identifier {
                self.by_identifier.insert(identifier.clone(), index);
            }
            self.providers.push(provider);
            return;
        };
        fn merge(known: &mut Vec<String>, values: Vec<String>) {
            for value in values {
                if !known.contains(&value) {
                    known.push(value);
                }
            }
        }
        let known = &mut self.providers[index];
        known.identifier = known.identifier.take().or(provider.identifier);
        merge(&mut known.log_sources, provider.log_sources);
        merge(&mut known.event_message_files, provider.event_message_files);
        merge(&mut known.parameter_message_files, provider.parameter_message_files);
    }
}

/// Reads the paths of the files with messages from a registry value.
fn message_files(key: &Key, value: &str) -> Vec<String> {
    let text = key.text(value).unwrap_or_default().to_lowercase();
    let mut paths: Vec<&str> = text.split(';').map(str::trim).filter(|path| !path.is_empty()).collect();
    paths.sort_unstable();
    paths.into_iter().map(normalize_path).collect()
}

/// Replaces the different notations of the system directory.
fn normalize_path(path: &str) -> String {
    let mut segments: Vec<&str> = path.split('\\').collect();
    let first = segments[0];
    if segments.len() > 1 && (first.len() == 2 && first.ends_with(':') || first == "%systemdrive%") {
        segments[0] = "";
    }
    let (prefix, count) = match segments[..segments.len() - 1] {
        [] => ("%SystemRoot%\\System32\\", 0),
        ["system32" | "$(runtime.system32)", ..] => ("%SystemRoot%\\System32\\", 1),
        ["%systemroot%" | "%windir%" | "$(runtime.windows)", ..] => ("%SystemRoot%\\", 1),
        ["", "systemroot" | "windows" | "winnt", ..] => ("%SystemRoot%\\", 2),
        _ => ("", 0),
    };
    format!("{}{}", prefix, segments[count..].join("\\"))
}

#[derive(Default)]
struct Messages {
    strings: Vec<(u32, String)>,
    /// Provider, identifier and version of an event and the identifier of its message.
    templates: Vec<(String, u32, u32, u32)>,
}

/// Reads the messages and event definitions in the resources of an executable.
fn read_messages(data: &[u8]) -> Option<Messages> {
    const MESSAGE_TABLE: u32 = 11;
    let file = PeFile::open(data).ok()?;
    let mut messages = Messages::default();
    for resource in file.resources(None) {
        let is_template = resource.name.as_deref() == Some("WEVT_TEMPLATE");
        if resource.identifier != Some(MESSAGE_TABLE) && !is_template {
            continue;
        }
        let Some(item) = file.resources(Some(&resource)).into_iter().next() else { continue };
        for language in file.resources(Some(&item)).iter().filter(|language| language.identifier == Some(ENGLISH)) {
            let Some(data) = file.resource_data(language) else { continue };
            // The messages that precede corrupted data are used.
            let _ = if is_template { read_templates(data, &mut messages) } else { read_message_table(data, &mut messages) };
        }
    }
    Some(messages)
}

fn read_message_table(data: &[u8], messages: &mut Messages) -> Result<(), Truncated> {
    for entry in 0..data.u32(0)? as usize {
        let entry = data.at(4 + entry * 12, 12)?;
        let mut offset = entry.u32(8)? as usize;
        for identifier in entry.u32(0)?..=entry.u32(4)? {
            let size = data.u16(offset)? as usize;
            let text = data.at(offset + 4, size.saturating_sub(4))?;
            let text = if data.u16(offset + 2)? & 1 != 0 { utf16(text) } else { crate::bytes::cp1252(text) };
            messages.strings.push((identifier, convert_message_string(&text)));
            offset = (offset + size).next_multiple_of(4);
        }
    }
    Ok(())
}

fn read_templates(data: &[u8], messages: &mut Messages) -> Result<(), Truncated> {
    for provider in 0..data.u32(12)? as usize {
        let descriptor = data.at(16 + provider * 20, 20)?;
        let identifier = format!("{{{}}}", guid(&descriptor[..16]));
        let provider = data.tail(descriptor.u32(16)? as usize);
        for element in 0..provider.u32(12)? as usize {
            let element = data.tail(provider.u32(20 + element * 8)? as usize);
            if !element.starts_with(b"EVNT") {
                continue;
            }
            for definition in 0..element.u32(8)? as usize {
                let definition = element.at(16 + definition * 48, 48)?;
                let (event, version) = (definition.u16(0)? as u32, definition.byte(2)? as u32);
                messages.templates.push((identifier.clone(), event, version, definition.u32(16)?));
            }
        }
    }
    Ok(())
}
