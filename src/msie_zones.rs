//! Descriptions of Internet Explorer zone settings.

use crate::value::Value;
use std::fmt::Write;

const CONTROL_VALUES_1A00: &[(i64, &str)] = &[
    (0, "0x00000000 (Automatic logon with current user name and password)"),
    (65536, "0x00010000 (Prompt for user name and password)"),
    (131072, "0x00020000 (Automatic logon only in Intranet zone)"),
    (196608, "0x00030000 (Anonymous logon)"),
];
const CONTROL_VALUES_1C00: &[(i64, &str)] = &[
    (0, "0x00000000 (Disable Java)"),
    (65536, "0x00010000 (High safety)"),
    (131072, "0x00020000 (Medium safety)"),
    (196608, "0x00030000 (Low safety)"),
    (8388608, "0x00800000 (Custom)"),
];
const CONTROL_VALUES_PERMISSIONS: &[(i64, &str)] = &[
    (0, "0 (Allow)"),
    (1, "1 (Prompt User)"),
    (3, "3 (Not Allowed)"),
    (65536, "0x00010000 (Administrator approved)"),
];
const CONTROL_VALUES_SAFETY: &[(i64, &str)] = &[
    (65536, "0x00010000 (High safety)"),
    (131072, "0x00020000 (Medium safety)"),
    (196608, "0x00030000 (Low safety)"),
];
const FEATURE_CONTROLS: &[(&str, &str)] = &[
    ("1001", "Download signed ActiveX controls"),
    ("1004", "Download unsigned ActiveX controls"),
    ("1200", "Run ActiveX controls and plug-ins"),
    ("1201", "Initialize and script ActiveX controls not marked as safe"),
    ("1206", "Allow scripting of IE Web browser control"),
    ("1207", "Reserved"),
    ("1208", "Allow previously unused ActiveX controls to run without prompt"),
    ("1209", "Allow Scriptlets"),
    ("120A", "Override Per-Site (domain-based) ActiveX restrictions"),
    ("120B", "Override Per-Site (domain-based) ActiveX restrictions"),
    ("1400", "Active scripting"),
    ("1402", "Scripting of Java applets"),
    ("1405", "Script ActiveX controls marked as safe for scripting"),
    ("1406", "Access data sources across domains"),
    ("1407", "Allow Programmatic clipboard access"),
    ("1408", "Reserved"),
    ("1601", "Submit non-encrypted form data"),
    ("1604", "Font download"),
    ("1605", "Run Java"),
    ("1606", "Userdata persistence"),
    ("1607", "Navigate sub-frames across different domains"),
    ("1608", "Allow META REFRESH"),
    ("1609", "Display mixed content"),
    ("160A", "Include local directory path when uploading files to a server"),
    ("1800", "Installation of desktop items"),
    ("1802", "Drag and drop or copy and paste files"),
    ("1803", "File Download"),
    ("1804", "Launching programs and files in an IFRAME"),
    ("1805", "Launching programs and files in webview"),
    ("1806", "Launching applications and unsafe files"),
    ("1807", "Reserved"),
    ("1808", "Reserved"),
    ("1809", "Use Pop-up Blocker"),
    ("180A", "Reserved"),
    ("180B", "Reserved"),
    ("180C", "Reserved"),
    ("180D", "Reserved"),
    ("1A00", "User Authentication: Logon"),
    ("1A02", "Allow persistent cookies that are stored on your computer"),
    ("1A03", "Allow per-session cookies (not stored)"),
    ("1A04", "Don't prompt for client cert selection when no certs exists"),
    ("1A05", "Allow 3rd party persistent cookies"),
    ("1A06", "Allow 3rd party session cookies"),
    ("1A10", "Privacy Settings"),
    ("1C00", "Java permissions"),
    ("1E05", "Software channel permissions"),
    ("1F00", "Reserved"),
    ("2000", "Binary and script behaviors"),
    ("2001", ".NET: Run components signed with Authenticode"),
    ("2004", ".NET: Run components not signed with Authenticode"),
    ("2100", "Open files based on content, not file extension"),
    ("2101", "Web sites in less privileged zone can navigate into this zone"),
    ("2102", "Allow script initiated windows without size/position constraints"),
    ("2103", "Allow status bar updates via script"),
    ("2104", "Allow websites to open windows without address or status bars"),
    ("2105", "Allow websites to prompt for information using scripted windows"),
    ("2200", "Automatic prompting for file downloads"),
    ("2201", "Automatic prompting for ActiveX controls"),
    ("2300", "Allow web pages to use restricted protocols for active content"),
    ("2301", "Use Phishing Filter"),
    ("2400", ".NET: XAML browser applications"),
    ("2401", ".NET: XPS documents"),
    ("2402", ".NET: Loose XAML"),
    ("2500", "Turn on Protected Mode"),
    ("2600", "Enable .NET Framework setup"),
];
const PERMISSION_SETTINGS: &[&str] = &[
    "1001", "1004", "1200", "1201", "1400", "1402", "1405", "1406", "1407", "1601",
    "1604", "1606", "1607", "1608", "1609", "1800", "1802", "1803", "1804", "1809",
    "1A04", "2000", "2001", "2004", "2100", "2101", "2102", "2200", "2201", "2300",
];

fn lookup<K: PartialEq + ?Sized>(table: &[(&K, &'static str)], key: &K) -> Option<&'static str> {
    table.iter().find(|e| e.0 == key).map(|e| e.1)
}

/// Formats a list of setting name and value pairs.
pub fn format_settings(settings: &[Value]) -> String {
    let mut text = String::new();
    for setting in settings {
        let Value::List(pair) = setting else { continue };
        let [name, value] = pair.as_slice() else { continue };
        let Some(key) = name.as_str() else { continue };
        let table = match key {
            "1A00" => CONTROL_VALUES_1A00,
            "1C00" => CONTROL_VALUES_1C00,
            "1E05" => CONTROL_VALUES_SAFETY,
            k if PERMISSION_SETTINGS.contains(&k) => CONTROL_VALUES_PERMISSIONS,
            _ => &[],
        };
        let mapped = value.as_i64().and_then(|v| table.iter().find(|e| e.0 == v)).map(|e| e.1);
        let value = mapped.map_or_else(|| value.to_py_string(), str::to_owned);
        if !text.is_empty() {
            text.push_str(", ");
        }
        let known = lookup(FEATURE_CONTROLS, key);
        let description = if key.len() == 4 && key != "Icon" { known.or(Some("UNKNOWN")) } else { known };
        let _ = match description {
            Some(description) => write!(text, "[{}] {}: {}", key, description, value),
            None => write!(text, "[{}]: {}", key, value),
        };
    }
    text
}
