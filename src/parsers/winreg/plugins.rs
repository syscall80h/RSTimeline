//! Plugins for individual registry keys.

use super::amcache::parse_us_date;
use super::{event, object, Plugin, Reg, R};
use crate::bytes::{utf16, utf16z, Bytes};
use crate::datetime::Dt;
use crate::regf::{Key, Object, RegValue, REG_BINARY};
use crate::value::{EventData, Value};
use crate::windows_tables::known_folder;
use crate::winevt_rc::expand_windows_path;
use rustc_hash::FxHashMap;

macro_rules! hkcu {
    ($path:literal) => {
        concat!("HKEY_CURRENT_USER\\", $path)
    };
}
macro_rules! hklm {
    ($path:literal) => {
        concat!("HKEY_LOCAL_MACHINE\\", $path)
    };
}
macro_rules! control_set {
    ($path:literal) => {
        concat!("HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\", $path)
    };
}
macro_rules! user_assist {
    ($($guid:literal),*) => {
        &[$(concat!(
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{", $guid, "}"
        )),*]
    };
}

const fn plugin(name: &'static str, paths: &'static [&'static str], parse: fn(&Reg, &Key) -> R) -> Plugin {
    Plugin { name, paths, parse }
}

pub const PLUGINS: [Plugin; 27] = [
    plugin(
        "bam",
        &[control_set!("Services\\bam\\UserSettings"), control_set!("Services\\bam\\State\\UserSettings")],
        bam,
    ),
    plugin("ccleaner", &[hkcu!("Software\\Piriform\\CCleaner")], ccleaner),
    plugin(
        "diagnosed_applications",
        &[hklm!("SOFTWARE\\Microsoft\\RADAR\\HeapLeakDetection\\DiagnosedApplications")],
        diagnosed_applications,
    ),
    plugin("windows_boot_verify", &[control_set!("Control\\BootVerificationProgram")], boot_verify),
    plugin("windows_boot_execute", &[control_set!("Control\\Session Manager")], boot_execute),
    plugin("motherboard_info", &[control_set!("Control\\SystemInformation")], motherboard_info),
    plugin(
        "explorer_mountpoints2",
        &[hkcu!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")],
        mount_points,
    ),
    plugin(
        "msie_zone",
        &[
            hkcu!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Lockdown_Zones"),
            hkcu!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Lockdown_Zones"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones"),
        ],
        msie_zone,
    ),
    plugin("network_drives", &[hkcu!("Network")], network_drives),
    plugin("networks", &[hklm!("Software\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList")], networks),
    plugin(
        "microsoft_outlook_mru",
        &[
            hkcu!("Software\\Microsoft\\Office\\14.0\\Outlook\\Search"),
            hkcu!("Software\\Microsoft\\Office\\15.0\\Outlook\\Search"),
        ],
        outlook_mru,
    ),
    plugin(
        "windows_run",
        &[
            hkcu!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            hkcu!("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Setup"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\RunServices"),
            hklm!("Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce"),
        ],
        run,
    ),
    plugin("windows_sam_users", &[hklm!("SAM\\SAM\\Domains\\Account\\Users")], sam_users),
    // Selected by the names of the values of a key.
    plugin("windows_services", &[], services),
    plugin("windows_shutdown", &[control_set!("Control\\Windows")], shutdown),
    plugin(
        "windows_task_cache",
        &[hklm!("Software\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache")],
        task_cache,
    ),
    plugin(
        "mstsc_rdp",
        &[
            hkcu!("Software\\Microsoft\\Terminal Server Client\\Servers"),
            hkcu!("Software\\Microsoft\\Terminal Server Client\\Default\\AddIns\\RDPDR"),
        ],
        terminal_server,
    ),
    plugin(
        "mstsc_rdp_mru",
        &[
            hkcu!("Software\\Microsoft\\Terminal Server Client\\Default"),
            hkcu!("Software\\Microsoft\\Terminal Server Client\\LocalDevices"),
        ],
        terminal_server_mru,
    ),
    plugin("windows_timezone", &[control_set!("Control\\TimeZoneInformation")], time_zone),
    plugin(
        "windows_typed_urls",
        &[
            hkcu!("Software\\Microsoft\\Internet Explorer\\TypedURLs"),
            hkcu!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"),
        ],
        typed_urls,
    ),
    plugin(
        "windows_typed_urls_time",
        &[hkcu!("Software\\Microsoft\\Internet Explorer\\TypedURLsTime")],
        typed_urls_time,
    ),
    plugin("windows_usb_devices", &[control_set!("Enum\\USB")], usb),
    plugin("windows_usbstor_devices", &[control_set!("Enum\\USBSTOR")], usbstor),
    plugin(
        "userassist",
        user_assist![
            "FA99DFC7-6AC2-453A-A5E2-5E2AFF4507BD",
            "F4E57C4B-2036-45F0-A9AB-443BCFE33D9F",
            "F2A1CB5A-E3CC-4A2E-AF9D-505A7009D442",
            "CEBFF5CD-ACE2-4F4F-9178-9926F41749EA",
            "CAA59E3C-4792-41A5-9909-6A6A8D32490E",
            "B267E3AD-A825-4A09-82B9-EEC22AA3B847",
            "A3D53349-6E61-4557-8FC7-0028EDCEEBF6",
            "9E04CAB2-CC14-11DF-BB8C-A2F1DED72085",
            "75048700-EF1F-11D0-9888-006097DEACF9",
            "5E6AB780-7743-11CF-A12B-00AA004AE837",
            "0D6D4F41-2994-4BA0-8FEF-620E43CD2812",
            "BCB48336-4DDD-48FF-BB0B-D3190DACB3E2"
        ],
        user_assist,
    ),
    plugin("windows_version", &[hklm!("Software\\Microsoft\\Windows NT\\CurrentVersion")], windows_version),
    plugin("winlogon", &[hklm!("Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon")], winlogon),
    plugin(
        "winrar_mru",
        &[
            hkcu!("Software\\WinRAR\\ArcHistory"),
            hkcu!("Software\\WinRAR\\DialogEditHistory\\ArcName"),
            hkcu!("Software\\WinRAR\\DialogEditHistory\\ExtrPath"),
        ],
        winrar,
    ),
];

/// Formats an integer as Python does with the format specifier `08x`.
fn hex8(v: i64) -> String {
    if v < 0 {
        format!("-{:07x}", v.unsigned_abs())
    } else {
        format!("{:08x}", v)
    }
}

fn time(v: u64) -> Option<Dt> {
    (v != 0).then(|| Dt::filetime(v))
}

/// Joins entries, an empty list becomes nothing.
fn joined(entries: Vec<String>) -> Option<String> {
    (!entries.is_empty()).then(|| entries.join(" "))
}

/// Returns "name: value" for the string values whose name is selected.
fn string_entries(key: &Key, select: fn(&str) -> bool) -> Result<Vec<String>, String> {
    let mut entries = Vec::new();
    for value in key.values() {
        if value.name.is_empty() || !select(&value.name) || value.data()?.is_empty() {
            continue;
        }
        if let Object::Text(text) = value.object()? {
            entries.push(format!("{}: {}", value.name, text));
        }
    }
    Ok(entries)
}

fn is_url_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("url").is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn bam(reg: &Reg, key: &Key) -> R {
    for sid_key in key.sub_keys() {
        for value in sid_key.values() {
            if matches!(value.name.as_str(), "SequenceNumber" | "Version") {
                continue;
            }
            let event = EventData::new("windows:registry:bam")
                .with("path", value.name.as_str())
                .with("user_identifier", sid_key.name.as_str())
                .with("last_run_time", time(value.data()?.u64(0)?));
            reg.emit("bam", event);
        }
    }
    Ok(())
}

fn ccleaner_update(value: &RegValue) -> Option<Dt> {
    let text = value.text()?;
    let (y, mo, d, h, mi, s) = parse_us_date(&text)?;
    let afternoon = match text.get(19..22)? {
        " PM" => 12,
        " AM" | " |M" => 0,
        _ => return None,
    };
    if !(1..=12).contains(&h) {
        return None;
    }
    Some(Dt::elements(y, mo, d, h % 12 + afternoon, mi, s)?.local())
}

fn ccleaner(reg: &Reg, key: &Key) -> R {
    let mut configuration = Vec::new();
    let mut update_time = None;
    for value in key.values() {
        if value.name.is_empty() || value.data()?.is_empty() {
            continue;
        }
        if value.name == "UpdateKey" {
            update_time = ccleaner_update(&value);
            if update_time.is_none() {
                reg.warn("ccleaner", key, "unsupported UpdateKey value");
            }
        } else {
            configuration.push(format!("{}: {}", value.name, Value::from(value.object()?).to_py_string()));
        }
    }
    if let Some(time) = update_time {
        let event = EventData::new("windows:registry:ccleaner:update")
            .with("key_path", key.path.as_str())
            .with("update_time", time);
        reg.emit("ccleaner", event);
    }
    configuration.sort();
    let configuration = (!configuration.is_empty()).then_some(configuration);
    reg.emit("ccleaner", event("windows:registry:ccleaner:configuration", key).with("configuration", configuration));
    Ok(())
}

fn diagnosed_applications(reg: &Reg, key: &Key) -> R {
    for sub_key in key.sub_keys() {
        let value = sub_key.value("LastDetectionTime").ok_or("missing LastDetectionTime value")?;
        let event = event("windows:registry:diagnosed_applications", &sub_key)
            .with("last_detection_time", Dt::filetime_or_not_set(value.data()?.u64(0)?))
            .with("process_name", sub_key.name.as_str());
        reg.emit("diagnosed_applications", event);
    }
    Ok(())
}

fn boot_verify(reg: &Reg, key: &Key) -> R {
    let path = Value::from(object(key, "ImagePath")?);
    if path.truthy() {
        reg.emit("windows_boot_verify", event("windows:registry:boot_verification", key).with("image_path", path));
    }
    reg.default_event_of("windows_boot_verify", key, &["ImagePath"])
}

fn boot_execute(reg: &Reg, key: &Key) -> R {
    let value = match object(key, "BootExecute")? {
        Object::Text(text) => text,
        Object::Strings(list) => list.join(", "),
        _ => String::new(),
    };
    if !value.is_empty() {
        reg.emit("windows_boot_execute", event("windows:registry:boot_execute", key).with("value", value));
    }
    reg.default_event_of("windows_boot_execute", key, &["BootExecute"])
}

fn motherboard_info(reg: &Reg, key: &Key) -> R {
    let event = event("windows:registry:motherboard_info", key)
        .with("motherboard_manufacturer", object(key, "SystemManufacturer")?)
        .with("motherboard_model", object(key, "SystemProductName")?)
        .with("bios_release_date", object(key, "BIOSReleaseDate")?)
        .with("bios_version", object(key, "BIOSVersion")?);
    reg.emit("motherboard_info", event);
    Ok(())
}

fn mount_points(reg: &Reg, key: &Key) -> R {
    for sub_key in key.sub_keys() {
        let name = sub_key.name.as_str();
        if name.is_empty() {
            continue;
        }
        let mut event = EventData::new("windows:registry:mount_points2")
            .with("key_path", key.path.as_str())
            .with("label", object(&sub_key, "_LabelFromReg")?)
            .with("last_written_time", sub_key.written())
            .with("name", name)
            .with("server_name", "Drive");
        if name.starts_with('{') {
            event.set("source_type", "Volume");
        } else if let Some(remote) = name.strip_prefix("##") {
            let (server, share) = remote.split_once('#').unwrap_or((remote, ""));
            event.set("source_type", "Remote Drive");
            event.set("server_name", server);
            event.set("share_name", format!("\\{}", share.replace('#', "\\")));
        }
        reg.emit("explorer_mountpoints2", event);
    }
    Ok(())
}

fn msie_zone(reg: &Reg, key: &Key) -> R {
    const NAME: &str = "msie_zone";
    reg.default_event_of(NAME, key, &[])?;
    for zone in key.sub_keys() {
        let zone_name = match zone.name.as_str() {
            "0" => "0 (My Computer)",
            "1" => "1 (Local Intranet Zone)",
            "2" => "2 (Trusted sites Zone)",
            "3" => "3 (Internet Zone)",
            "4" => "4 (Restricted Sites Zone)",
            "5" => "5 (Custom)",
            name => return Err(format!("unsupported zone: {}", name)),
        };
        let mut corrupted = false;
        let mut settings: Vec<(String, Object)> = Vec::new();
        for value in zone.values() {
            if value.name.is_empty()
                || value.name == "{A8A88C49-5EB2-4990-A1A2-0876022C854F}"
                || value.name == "{AEBA21FA-782A-4A90-978D-B72164C80120}"
            {
                continue;
            }
            if value.is_string() || value.is_integer() {
                let object = value.object()?;
                settings.push((value.name, object));
            } else {
                corrupted = true;
                reg.warn(NAME, key, format!("unsupported data type of value: {}", value.name));
            }
        }
        settings.sort_by(|a, b| a.0.cmp(&b.0));
        let settings: Vec<Value> =
            settings.into_iter().map(|(name, value)| Value::List(vec![name.into(), value.into()])).collect();
        let mut event = EventData::new("windows:registry:msie_zone_settings")
            .with("key_path", format!("{}\\{}", key.path, zone_name))
            .with("last_written_time", zone.written())
            .with("settings", settings);
        event.corrupted = corrupted;
        reg.emit(NAME, event);
    }
    Ok(())
}

fn network_drives(reg: &Reg, key: &Key) -> R {
    for sub_key in key.sub_keys() {
        if sub_key.name.is_empty() {
            continue;
        }
        let mut event = EventData::new("windows:registry:network_drive")
            .with("drive_letter", sub_key.name.as_str())
            .with("key_path", key.path.as_str())
            .with("last_written_time", sub_key.written());
        if let Object::Text(path) = object(&sub_key, "RemotePath")? {
            if let Some(path) = path.strip_prefix("\\\\") {
                let (server, share) = path.split_once('\\').unwrap_or((path, ""));
                event.set("server_name", server);
                event.set("share_name", format!("\\{}", share.replace('#', "\\")));
            }
        }
        reg.emit("network_drives", event);
    }
    Ok(())
}

/// Reads a SYSTEMTIME value.
fn system_time(reg: &Reg, key: &Key, name: &str, event: &mut EventData) -> Result<Option<Dt>, String> {
    let Some(value) = key.value(name) else { return Ok(None) };
    let data = value.data()?;
    let mut fields = [0u16; 8];
    for (i, field) in fields.iter_mut().enumerate() {
        *field = data.u16(i * 2).unwrap_or(u16::MAX);
    }
    if fields == [0; 8] {
        return Ok(None);
    }
    let time = Dt::systemtime(fields);
    if time.is_none() {
        event.corrupted = true;
        reg.warn("networks", key, format!("unsupported system time in value: {}", name));
    }
    Ok(time)
}

fn networks(reg: &Reg, key: &Key) -> R {
    let Some(profiles) = key.sub_key("Profiles") else { return Ok(()) };
    let mut information: FxHashMap<String, (Option<String>, Object)> = FxHashMap::default();
    for category in key.sub_key("Signatures").iter().flat_map(Key::sub_keys) {
        for signature in category.sub_keys() {
            let Object::Text(guid) = object(&signature, "ProfileGuid")? else { continue };
            let mac = match signature.value("DefaultGatewayMac") {
                Some(value) => {
                    let octets: Vec<String> = value.data()?.iter().map(|b| format!("{:02x}", b)).collect();
                    Some(octets.join(":"))
                }
                None => None,
            };
            information.insert(guid, (mac, object(&signature, "DnsSuffix")?));
        }
    }
    for profile in profiles.sub_keys() {
        let (mac, suffix) = information.get(&profile.name).cloned().unwrap_or((None, Object::None));
        let mut event = EventData::new("windows:registry:network")
            .with("connection_type", object(&profile, "NameType")?)
            .with("default_gateway_mac_address", mac)
            .with("description", object(&profile, "Description")?)
            .with("dns_suffix", suffix)
            .with("key_path", profile.path.as_str())
            .with("ssid", object(&profile, "ProfileName")?);
        let time = system_time(reg, &profile, "DateCreated", &mut event)?;
        event.set("creation_time", time);
        let time = system_time(reg, &profile, "DateLastConnected", &mut event)?;
        event.set("last_connected_time", time);
        reg.emit("networks", event);
    }
    Ok(())
}

/// Returns the FILETIME of an Office MRU value such as
/// "[F00000000][T01CD0146EA1EADB0]*C:\\Users\\file.xlsx".
fn office_time(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("[F00000000][T")?;
    let (time, rest) = rest.split_once(']')?;
    let valid = !time.is_empty() && time.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase());
    (valid && rest.lines().next().is_some_and(|l| l.contains('*'))).then_some(time)
}

pub fn office_mru(reg: &Reg, key: &Key) -> R {
    const NAME: &str = "microsoft_office_mru";
    let mut entries = Vec::new();
    for value in key.values() {
        let name = value.name.to_ascii_lowercase();
        let number = name.strip_prefix("item ").unwrap_or("");
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) || value.data()?.is_empty() {
            continue;
        }
        let Object::Text(text) = value.object()? else { continue };
        let Some(timestamp) = office_time(&text) else { continue };
        let Ok(timestamp) = u64::from_str_radix(timestamp, 16) else {
            reg.warn(NAME, key, format!("unable to convert timestamp of value: {}", value.name));
            continue;
        };
        let event = EventData::new("windows:registry:office_mru")
            .with("key_path", key.path.as_str())
            .with("value_string", text.as_str())
            .with("last_written_time", time(timestamp));
        reg.emit(NAME, event);
        entries.push(format!("{}: {}", value.name, text));
    }
    reg.emit(NAME, event("windows:registry:office_mru_list", key).with("entries", joined(entries)));
    Ok(())
}

fn outlook_mru(reg: &Reg, key: &Key) -> R {
    let mut entries = Vec::new();
    for value in key.values().iter().filter(|v| !v.name.is_empty() && v.is_integer()) {
        if value.data()?.is_empty() {
            continue;
        }
        if let Object::Integer(v) = value.object()? {
            entries.push(format!("{}: 0x{}", value.name, hex8(v)));
        }
    }
    let event = event("windows:registry:outlook_search_mru", key).with("entries", joined(entries));
    reg.emit("microsoft_outlook_mru", event);
    Ok(())
}

fn run(reg: &Reg, key: &Key) -> R {
    let mut entries = string_entries(key, |_| true)?;
    entries.sort();
    reg.emit("windows_run", event("windows:registry:run", key).with("entries", entries));
    Ok(())
}

fn sam_users(reg: &Reg, key: &Key) -> R {
    const NAME: &str = "windows_sam_users";
    let Some(names) = key.sub_key("Names") else {
        reg.warn(NAME, key, "missing subkey: Names");
        return Ok(());
    };
    let names = names.sub_keys();
    for user in key.sub_keys() {
        if user.name == "Names" {
            continue;
        }
        let (Some(f), Some(v)) = (user.value("F"), user.value("V")) else {
            reg.warn(NAME, &user, "missing F or V value");
            continue;
        };
        let (f, v) = (f.data()?, v.data()?);
        if f.len() < 80 || v.len() < 204 {
            reg.warn(NAME, &user, "unable to parse F or V value");
            continue;
        }
        let string = |index: usize| -> Result<String, String> {
            let start = v.u32(index * 12)? as usize + 204;
            let end = start + v.u32(index * 12 + 4)? as usize;
            Ok(utf16(&v[start.min(v.len())..end.min(v.len())]))
        };
        let username = string(1)?;
        let event = EventData::new("windows:registry:sam_users")
            .with("account_rid", f.u32(48)?)
            .with("comments", string(3)?)
            .with("fullname", string(2)?)
            .with("key_path", key.path.as_str())
            .with("last_written_time", names.iter().find(|n| n.name == username).map(Key::written))
            .with("login_count", f.u16(66)?)
            .with("username", username)
            .with("last_login_time", time(f.u64(8)?))
            .with("last_password_set_time", time(f.u64(24)?));
        reg.emit(NAME, event);
    }
    Ok(())
}

fn services(reg: &Reg, key: &Key) -> R {
    let (service_type, start_type) = (object(key, "Type")?, object(key, "Start")?);
    if matches!(service_type, Object::None) || matches!(start_type, Object::None) {
        reg.warn("windows_services", key, "missing service type or start type");
        return Ok(());
    }
    let service_dll = match key.sub_key("Parameters") {
        Some(parameters) => object(&parameters, "ServiceDll")?,
        None => Object::None,
    };
    let event = event("windows:registry:service", key)
        .with("error_control", object(key, "ErrorControl")?)
        .with("image_path", object(key, "ImagePath")?)
        .with("name", key.name.as_str())
        .with("object_name", object(key, "ObjectName")?)
        .with("service_type", service_type)
        .with("service_dll", service_dll)
        .with("start_type", start_type)
        .with("values", reg.values(key, &["ErrorControl", "ImagePath", "ObjectName", "Start", "Type"])?);
    reg.emit("windows_services", event);
    Ok(())
}

fn shutdown(reg: &Reg, key: &Key) -> R {
    if let Some(value) = key.value("ShutdownTime") {
        let time = value.data()?.u64(0).ok().map(Dt::filetime_or_not_set);
        let mut event = EventData::new("windows:registry:shutdown")
            .with("key_path", key.path.as_str())
            .with("value_name", value.name.as_str());
        event.corrupted = time.is_none();
        event.set("last_shutdown_time", time);
        reg.emit("windows_shutdown", event);
    }
    reg.default_event_of("windows_shutdown", key, &["ShutdownTime"])
}

fn task_cache(reg: &Reg, key: &Key) -> R {
    const NAME: &str = "windows_task_cache";
    let (Some(tasks), Some(tree)) = (key.sub_key("Tasks"), key.sub_key("Tree")) else {
        reg.warn(NAME, key, "missing subkeys: Tasks or Tree");
        return Ok(());
    };
    fn collect(key: &Key, names: &mut FxHashMap<String, String>) {
        if let Some(value) = key.value("Id").filter(|v| v.data().is_ok_and(|d| d.len() == 78)) {
            if let Some(guid) = value.text() {
                names.insert(guid, key.name.clone());
            }
        }
        key.sub_keys().iter().for_each(|k| collect(k, names));
    }
    let mut names = FxHashMap::default();
    tree.sub_keys().iter().for_each(|k| collect(k, &mut names));
    for task in tasks.sub_keys() {
        let Some(value) = task.value("DynamicInfo") else { continue };
        let data = value.data()?;
        if data.len() != 28 && data.len() != 36 {
            reg.warn(NAME, &task, format!("unsupported DynamicInfo value data size: {}", data.len()));
            continue;
        }
        let event = event("windows:registry:task_scheduler:task_cache:entry", &task)
            .with("task_name", names.get(&task.name).unwrap_or(&task.name))
            .with("task_identifier", task.name.as_str())
            .with("last_registered_time", time(data.u64(4)?))
            .with("launch_time", time(data.u64(12)?))
            .with("unknown_time", data.u64(28).ok().and_then(time));
        reg.emit(NAME, event);
    }
    Ok(())
}

fn terminal_server(reg: &Reg, key: &Key) -> R {
    for sub_key in key.sub_keys() {
        let username = sub_key.text("UsernameHint").unwrap_or_else(|| "N/A".into());
        reg.emit("mstsc_rdp", event("windows:registry:mstsc:connection", &sub_key).with("username", username));
    }
    reg.default_event_of("mstsc_rdp", key, &[])
}

fn terminal_server_mru(reg: &Reg, key: &Key) -> R {
    let entries = string_entries(key, |_| true)?;
    reg.emit("mstsc_rdp_mru", event("windows:registry:mstsc:mru", key).with("entries", joined(entries)));
    Ok(())
}

fn time_zone(reg: &Reg, key: &Key) -> R {
    let mut configuration = Vec::new();
    for name in [
        "ActiveTimeBias",
        "Bias",
        "DaylightBias",
        "DaylightName",
        "DynamicDaylightTimeDisabled",
        "StandardBias",
        "StandardName",
        "TimeZoneKeyName",
    ] {
        let Some(value) = key.value(name) else { continue };
        let object = Value::from(value.object()?);
        if !object.is_none() {
            configuration.push(format!("{}: {}", value.name, object.to_py_string()));
        }
    }
    configuration.sort();
    let event = event("windows:registry:timezone", key).with("configuration", joined(configuration));
    reg.emit("windows_timezone", event);
    Ok(())
}

fn typed_urls(reg: &Reg, key: &Key) -> R {
    let entries = string_entries(key, is_url_name)?;
    let entries = (!entries.is_empty()).then_some(entries);
    reg.emit("windows_typed_urls", event("windows:registry:typedurls", key).with("entries", entries));
    Ok(())
}

fn typed_urls_time(reg: &Reg, key: &Key) -> R {
    const NAME: &str = "windows_typed_urls_time";
    for value in key.values() {
        if !is_url_name(&value.name) || value.kind != REG_BINARY || value.data()?.is_empty() {
            continue;
        }
        let Ok(timestamp) = value.data()?.u64(0) else {
            reg.warn(NAME, key, format!("unable to parse value: {}", value.name));
            continue;
        };
        let event = EventData::new("windows:registry:typedurlstime")
            .with("entry", value.name.as_str())
            .with("key_path", key.path.as_str())
            .with("last_visited_time", Dt::filetime_or_not_set(timestamp));
        reg.emit(NAME, event);
    }
    reg.default_event_of(NAME, key, &[])
}

fn usb(reg: &Reg, key: &Key) -> R {
    for device in key.sub_keys() {
        let mut parts = device.name.split('&');
        let (vendor, product) = (parts.next(), parts.next());
        for instance in device.sub_keys() {
            let event = EventData::new("windows:registry:usb")
                .with("key_path", key.path.as_str())
                .with("subkey_name", device.name.as_str())
                .with("vendor", vendor.filter(|_| product.is_some()))
                .with("product", product)
                .with("last_written_time", instance.written())
                .with("serial", instance.name.as_str());
            reg.emit("windows_usb_devices", event);
        }
    }
    Ok(())
}

fn usbstor_device(reg: &Reg, device: &Key) -> R {
    let mut parts = device.name.split('&');
    let (device_type, vendor) = (parts.next(), parts.next());
    let (product, revision) = (parts.next(), parts.next());
    for instance in device.sub_keys() {
        let mut properties: FxHashMap<String, Value> = FxHashMap::default();
        for set in instance.sub_key("Properties").iter().flat_map(Key::sub_keys) {
            for property in set.sub_keys() {
                for value in property.sub_keys() {
                    let data = |name: &str| -> Result<Vec<u8>, String> {
                        Ok(value.value(name).ok_or("missing property value")?.data()?.to_vec())
                    };
                    let bytes = data("Data")?;
                    let object = match data("Type")?.u32(0)? {
                        7 => bytes.u32(0)?.into(),
                        16 => Dt::filetime(bytes.u64(0)?).into(),
                        18 => utf16z(&bytes).into(),
                        kind => return Err(format!("unsupported property value type: {}", kind)),
                    };
                    properties.insert(format!("{}:{}", set.name, property.name).to_lowercase(), object);
                }
            }
        }
        let mut property = |id: &str| properties.remove(id).unwrap_or(Value::None);
        let event = EventData::new("windows:registry:usbstor:instance")
            .with("device_display_name", object(&instance, "FriendlyName")?)
            .with("device_last_arrival_time", property("{83da6326-97a6-4088-9453-a1923f573b29}:00000066"))
            .with("device_last_removal_time", property("{83da6326-97a6-4088-9453-a1923f573b29}:00000067"))
            .with("device_type", device_type)
            .with("driver_first_installation_time", property("{83da6326-97a6-4088-9453-a1923f573b29}:00000064"))
            .with("driver_last_installation_time", property("{83da6326-97a6-4088-9453-a1923f573b29}:00000065"))
            .with("firmware_time", property("{540b947e-8b40-45bc-a8a2-6a0b894cbda2}:00000011"))
            .with("key_path", instance.path.as_str())
            .with("product", product)
            .with("revision", revision)
            .with("vendor", vendor);
        reg.emit("windows_usbstor_devices", event);
    }
    Ok(())
}

fn usbstor(reg: &Reg, key: &Key) -> R {
    for device in key.sub_keys() {
        if let Err(e) = usbstor_device(reg, &device) {
            reg.warn("windows_usbstor_devices", &device, e);
        }
    }
    reg.default_event_of("windows_usbstor_devices", key, &[])
}

fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => (c as u8 + 13) as char,
            'n'..='z' | 'N'..='Z' => (c as u8 - 13) as char,
            _ => c,
        })
        .collect()
}

fn user_assist(reg: &Reg, key: &Key) -> R {
    const NAME: &str = "userassist";
    let version = object(key, "Version")?;
    let Object::Integer(version @ (3 | 5)) = version else {
        reg.warn(NAME, key, "missing or unsupported Version value");
        return Ok(());
    };
    let Some(count_key) = key.sub_key("Count") else {
        reg.warn(NAME, key, "missing Count subkey");
        return Ok(());
    };
    let mut index = 0;
    for value in count_key.values() {
        let mut name = rot13(&value.name);
        if version == 5 {
            let segments: Vec<&str> = name.split('\\').map(|s| known_folder(s).unwrap_or(s)).collect();
            name = segments.join("\\");
            if name.contains('%') {
                // Like Plaso, only the variables of a system in a disk image are known.
                let system = reg.ctx.system.filter(|system| system.is_image);
                let environment = system.map(|system| system.resources.environment.clone()).unwrap_or_default();
                name = expand_windows_path(&name, &environment);
            }
        }
        if name == "UEME_CTLSESSION" {
            continue;
        }
        let data = value.data()?;
        if value.kind != REG_BINARY || data.len() != if version == 3 { 16 } else { 72 } {
            reg.warn(NAME, &count_key, format!("unsupported value: {}", name));
            continue;
        }
        let mut executions = data.u32(4)?;
        let mut event = EventData::new("windows:registry:userassist")
            .with("key_path", count_key.path.as_str())
            .with("value_name", name);
        let timestamp = if version == 3 {
            if executions > 5 {
                executions -= 5;
            }
            data.u64(8)?
        } else {
            index += 1;
            event.set("application_focus_count", data.u32(8)?);
            event.set("application_focus_duration", data.u32(12)?);
            event.set("entry_index", index);
            data.u64(60)?
        };
        event.set("number_of_executions", executions);
        event.set("last_execution_time", time(timestamp));
        reg.emit(NAME, event);
    }
    Ok(())
}

fn windows_version(reg: &Reg, key: &Key) -> R {
    if let Some(value) = key.value("InstallDate") {
        let time = match value.object()? {
            Object::Integer(v) if v != 0 => Some(Dt::posix(v)),
            _ => None,
        };
        let event = EventData::new("windows:registry:installation")
            .with("build_number", object(key, "CurrentBuildNumber")?)
            .with("key_path", key.path.as_str())
            .with("owner", object(key, "RegisteredOwner")?)
            .with("product_name", object(key, "ProductName")?)
            .with("service_pack", object(key, "CSDVersion")?)
            .with("version", object(key, "CurrentVersion")?)
            .with("installation_time", time);
        reg.emit("windows_version", event);
    }
    reg.default_event_of("windows_version", key, &["InstallDate"])
}

fn winlogon(reg: &Reg, key: &Key) -> R {
    const APPLICATIONS: [&str; 8] =
        ["AppSetup", "GinaDLL", "Shell", "System", "UIHost", "Userinit", "VmApplet", "taskman"];
    const TRIGGERS: [&str; 10] = [
        "Lock",
        "Logoff",
        "Logon",
        "Shutdown",
        "SmartCardLogonNotify",
        "StartScreenSaver",
        "StartShell",
        "Startup",
        "StopScreenSaver",
        "Unlock",
    ];
    for application in APPLICATIONS {
        if let Some(value) = key.value(application) {
            let event = event("windows:registry:winlogon", key)
                .with("application", application)
                .with("command", value.object()?)
                .with("trigger", "Logon");
            reg.emit("winlogon", event);
        }
    }
    for package in key.sub_key("Notify").iter().flat_map(Key::sub_keys) {
        for trigger in TRIGGERS {
            if let Some(value) = package.value(trigger) {
                let event = event("windows:registry:winlogon", &package)
                    .with("application", package.name.as_str())
                    .with("command", object(&package, "DllName")?)
                    .with("handler", value.object()?)
                    .with("trigger", trigger);
                reg.emit("winlogon", event);
            }
        }
    }
    Ok(())
}

fn winrar(reg: &Reg, key: &Key) -> R {
    let entries = string_entries(key, |n| n.bytes().all(|b| b.is_ascii_digit()))?;
    reg.emit("winrar_mru", event("windows:registry:winrar:history", key).with("entries", joined(entries)));
    Ok(())
}
