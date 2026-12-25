//! Most recently used lists, shell bags and the programs cache.

use super::{event, Plugin, Reg, R};
use crate::bytes::{guid, utf16, utf16_len, Bytes};
use crate::parsers::shell_items::ShellItems;
use crate::regf::{Key, REG_BINARY};

macro_rules! hkcu {
    ($path:literal) => {
        concat!("HKEY_CURRENT_USER\\", $path)
    };
}
macro_rules! explorer {
    ($path:literal) => {
        concat!("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\", $path)
    };
}

pub const PLUGINS: [Plugin; 9] = [
    Plugin {
        name: "bagmru",
        paths: &[
            hkcu!("Software\\Microsoft\\Windows\\Shell\\BagMRU"),
            hkcu!("Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU"),
            hkcu!("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"),
            hkcu!("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU"),
            hkcu!("Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"),
            hkcu!("Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU"),
        ],
        parse: |reg, key| bag_mru(reg, key, &mut Vec::new()),
    },
    // Selected by the names of the values of a key.
    Plugin { name: "mrulist_string", paths: &[], parse: |reg, key| mru_list(reg, key, "mrulist_string") },
    Plugin {
        name: "mrulist_shell_item_list",
        paths: &[explorer!("DesktopStreamMRU")],
        parse: |reg, key| mru_list(reg, key, "mrulist_shell_item_list"),
    },
    Plugin { name: "mrulistex_string", paths: &[], parse: |reg, key| mru_list_ex(reg, key, "mrulistex_string") },
    Plugin {
        name: "mrulistex_shell_item_list",
        paths: &[explorer!("ComDlg32\\OpenSavePidlMRU"), explorer!("StreamMRU")],
        parse: |reg, key| {
            if key.name != "OpenSavePidlMRU" {
                return mru_list_ex(reg, key, "mrulistex_shell_item_list");
            }
            key.sub_keys().iter().try_for_each(|k| mru_list_ex(reg, k, "mrulistex_shell_item_list"))
        },
    },
    Plugin {
        name: "mrulistex_string_and_shell_item",
        paths: &[explorer!("RecentDocs")],
        parse: |reg, key| {
            mru_list_ex(reg, key, "mrulistex_string_and_shell_item")?;
            key.sub_keys().iter().try_for_each(|k| mru_list_ex(reg, k, "mrulistex_string_and_shell_item"))
        },
    },
    Plugin {
        name: "mrulistex_string_and_shell_item_list",
        paths: &[explorer!("ComDlg32\\LastVisitedPidlMRU")],
        parse: |reg, key| mru_list_ex(reg, key, "mrulistex_string_and_shell_item_list"),
    },
    Plugin {
        name: "explorer_programscache",
        paths: &[explorer!("StartPage"), explorer!("StartPage2")],
        parse: programs_cache,
    },
    Plugin {
        name: "microsoft_office_mru",
        paths: &[
            hkcu!("Software\\Microsoft\\Office\\14.0\\Access\\File MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\Access\\Place MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\Excel\\File MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\Excel\\Place MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\PowerPoint\\File MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\PowerPoint\\Place MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\Word\\File MRU"),
            hkcu!("Software\\Microsoft\\Office\\14.0\\Word\\Place MRU"),
        ],
        parse: super::plugins::office_mru,
    },
];

/// Tests a lower case path of keys whose MRU values contain shell items.
pub fn is_shell_item_key(path: &str) -> bool {
    path.ends_with("\\bagmru")
        || path.ends_with("\\explorer\\streammru")
        || path.ends_with("\\explorer\\comdlg32\\opensavepidlmru")
        || path.contains("\\bagmru\\")
        || path.contains("\\explorer\\comdlg32\\opensavepidlmru\\")
}

/// Reads a UTF-16 string that must have an end-of-string character.
/// Returns the string and the size including the end-of-string character.
fn terminated_string(data: &[u8]) -> Option<(String, usize)> {
    let size = utf16_len(data);
    (size + 2 <= data.len()).then(|| (utf16(&data[..size]), size + 2))
}

/// Describes a single value of an MRU key.
fn entry(reg: &Reg, key: &Key, name: &str, plugin: &str) -> Result<String, String> {
    let Some(value) = key.value(name) else {
        reg.warn(plugin, key, format!("missing MRU value: {}", name));
        return Ok(String::new());
    };
    let is_binary = value.kind == REG_BINARY;
    if plugin.ends_with("_string") {
        if value.is_string() {
            return Ok(value.text().unwrap_or_default());
        }
        if !is_binary {
            return Ok(String::new());
        }
        return Ok(terminated_string(value.data()?).map(|s| s.0).unwrap_or_else(|| {
            reg.warn(plugin, key, format!("unable to parse MRU value: {}", name));
            String::new()
        }));
    }
    if !is_binary {
        reg.warn(plugin, key, format!("non-binary MRU value: {}", name));
        return Ok(String::new());
    }
    let data = value.data()?;
    if data.is_empty() {
        return Ok(String::new());
    }
    let chain = format!("winreg/{}", plugin);
    let shell_items = |data: &[u8]| ShellItems::parse(reg.ctx, &chain, &key.path, data, &[]).map(|l| l.path_or_na());
    if !plugin.contains("_string_") {
        return Ok(format!("Shell item path: {}", shell_items(data)?));
    }
    let Some((path, size)) = terminated_string(data) else {
        reg.warn(plugin, key, format!("unable to parse MRU value: {}", name));
        return Ok(String::new());
    };
    let items = data.tail(size);
    if items.is_empty() {
        reg.warn(plugin, key, format!("missing shell item in MRU value: {}", name));
        return Ok(format!("Path: {}", path));
    }
    let items = shell_items(items)?;
    Ok(if plugin.ends_with("_list") {
        format!("Path: {}, Shell item path: {}", path, items)
    } else {
        format!("Path: {}, Shell item: [{}]", path, items)
    })
}

fn mru_list(reg: &Reg, key: &Key, plugin: &str) -> R {
    let Some(list) = key.value("MRUList") else { return Ok(()) };
    let data = list.data()?;
    if data.is_empty() || data.len() % 2 != 0 {
        reg.warn(plugin, key, "unable to parse MRUList value");
        return Ok(());
    }
    let mut entries = Vec::new();
    for (index, letter) in data.chunks_exact(2).enumerate() {
        let letter = u16::from_le_bytes([letter[0], letter[1]]);
        if letter == 0 {
            break;
        }
        let letter = char::from_u32(letter as u32).unwrap_or(char::REPLACEMENT_CHARACTER).to_string();
        let text = entry(reg, key, &letter, plugin)?;
        entries.push(format!("Index: {} [MRU Value {}]: {}", index + 1, letter, text));
    }
    reg.emit(plugin, event("windows:registry:mrulist", key).with("entries", entries));
    Ok(())
}

/// Reads the entry numbers of an MRUListEx value.
fn entry_numbers(reg: &Reg, key: &Key, plugin: &str) -> Result<Option<Vec<i32>>, String> {
    let Some(list) = key.value("MRUListEx") else { return Ok(None) };
    let data = list.data()?;
    if data.is_empty() || data.len() % 4 != 0 {
        reg.warn(plugin, key, "unable to parse MRUListEx value");
        return Ok(None);
    }
    Ok(Some(data.chunks_exact(4).map(|c| i32::from_le_bytes(c.try_into().unwrap())).collect()))
}

fn mru_list_ex(reg: &Reg, key: &Key, plugin: &str) -> R {
    let Some(numbers) = entry_numbers(reg, key, plugin)? else { return Ok(()) };
    let mut entries = Vec::new();
    for (index, number) in numbers.into_iter().take_while(|n| *n != -1).enumerate() {
        let text = entry(reg, key, &number.to_string(), plugin)?;
        entries.push(format!("Index: {} [MRU Value {}]: {}", index + 1, number, text));
    }
    reg.emit(plugin, event("windows:registry:mrulistex", key).with("entries", entries));
    Ok(())
}

fn bag_mru(reg: &Reg, key: &Key, parents: &mut Vec<String>) -> R {
    const NAME: &str = "bagmru";
    let Some(numbers) = entry_numbers(reg, key, NAME)? else { return Ok(()) };
    let mut entries = Vec::new();
    let mut segments: Vec<(i32, String)> = Vec::new();
    for (index, number) in numbers.into_iter().enumerate().filter(|n| n.1 != -1) {
        let mut path = None;
        let mut segment = String::new();
        match key.value(&number.to_string()) {
            Some(value) if value.kind == REG_BINARY => {
                let data = value.data()?;
                if !data.is_empty() {
                    let list = ShellItems::parse(reg.ctx, "winreg/bagmru", &key.path, data, parents)?;
                    path = list.path();
                    segment = list.segments.last().cloned().unwrap_or_else(|| "N/A".into());
                }
            }
            _ => reg.warn(NAME, key, format!("missing or non-binary MRUListEx value: {}", number)),
        }
        let path = path.as_deref().filter(|p| !p.is_empty()).unwrap_or("N/A");
        entries.push(format!("Index: {} [MRU Value {}]: Shell item path: {}", index + 1, number, path));
        match segments.iter_mut().find(|s| s.0 == number) {
            Some(existing) => existing.1 = segment,
            None => segments.push((number, segment)),
        }
    }
    let entries = (!entries.is_empty()).then(|| entries.join(" "));
    reg.emit(NAME, event("windows:registry:bagmru", key).with("entries", entries));
    for (number, segment) in segments {
        let Some(sub_key) = key.sub_key(&number.to_string()) else {
            reg.warn(NAME, key, format!("missing BagMRU sub key: {}", number));
            continue;
        };
        parents.push(segment);
        let result = bag_mru(reg, &sub_key, parents);
        parents.pop();
        result?;
    }
    Ok(())
}

fn programs_cache(reg: &Reg, key: &Key) -> R {
    const NAMES: [&str; 3] = ["ProgramsCache", "ProgramsCacheSMP", "ProgramsCacheTBP"];
    for name in NAMES {
        if let Some(value) = key.value(name) {
            programs_cache_value(reg, key, &value.name, value.data()?)?;
        }
    }
    reg.default_event_of("explorer_programscache", key, &NAMES)
}

fn programs_cache_value(reg: &Reg, key: &Key, name: &str, data: &[u8]) -> R {
    const NAME: &str = "explorer_programscache";
    if data.len() < 4 {
        return Ok(());
    }
    let version = data.u32(0)?;
    let mut known_folder = None;
    let mut offset = match version {
        1 => 8,
        9 => 6,
        12 | 19 => {
            known_folder = Some(guid(data.at(4, 16)?));
            20
        }
        _ => {
            reg.warn(NAME, key, format!("unsupported format version: {} of value: {}", version, name));
            return Ok(());
        }
    };
    let mut sentinel = 0;
    if version != 9 {
        let Ok(value) = data.byte(offset) else { return Ok(()) };
        sentinel = value;
        offset += 1;
    }
    let origin = format!("{} {}", key.path, name);
    let mut targets = Vec::new();
    while sentinel <= 1 && offset < data.len() {
        let Ok(size) = data.u32(offset) else { break };
        offset += 4;
        let list = ShellItems::parse(reg.ctx, "winreg/explorer_programscache", &origin, data.tail(offset), &[])?;
        if let Some(target) = list.path() {
            targets.push(format!("{}: {}", targets.len(), target));
        }
        offset += size as usize;
        let Ok(value) = data.byte(offset) else {
            reg.warn(NAME, key, format!("unable to parse entry footer of value: {}", name));
            return Ok(());
        };
        sentinel = value;
        offset += 1;
    }
    let event = event("windows:registry:explorer:programcache", key)
        .with("entries", (!targets.is_empty()).then(|| targets.join(" ")))
        .with("known_folder_identifier", known_folder)
        .with("value_name", name);
    reg.emit(NAME, event);
    Ok(())
}
