//! Logs of macOS, iOS and Android.

use std::sync::LazyLock;

use regex::Regex;

use super::{Encoding, Log, Match, Pattern, Plugin};

pub(super) static PLUGINS: [Plugin; 9] = [
    Plugin {
        name: "android_logcat",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[LOGCAT_BEGINNING, LOGCAT_THREAD, LOGCAT_TIME],
        parse: parse_logcat,
    },
    Plugin {
        name: "mac_appfirewall_log",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[r"[A-Za-z]{3} [0-9]{1,2} <hms> [!-~]+ [!-~&&[^:\[<]]+\[[0-9]{1,5}\] <Error>:\x20Logging:\x20creating\x20/var/log/appfirewall\.log<eol>"],
        parse: parse_application_firewall,
    },
    Plugin {
        name: "mac_securityd",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[SECURITYD],
        parse: parse_securityd,
    },
    Plugin {
        name: "mac_wifi",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[WIFI, WIFI_TURNED_OVER],
        parse: parse_wifi,
    },
    Plugin {
        name: "santa",
        encoding: Encoding::Utf8,
        literals: &["I santad:"],
        verify: &[concat!(
            r"(?:[A-Za-z]{3} [0-9]{1,2} [0-9:]{8} [!-~]+ newsyslog\[[0-9]+\]: logfile\x20turned\x20over.*\n)? ",
            r"\[ [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{12}Z \] I\x20santad: ",
            r"action= (?:DISKAPPEAR|DISKDISAPPEAR|EXEC|DELETE|LINK|RENAME|WRITE|EXIT)\|",
        )],
        parse: parse_santa,
    },
    Plugin {
        name: "ios_lockdownd",
        encoding: Encoding::Windows1252,
        literals: &[],
        verify: &[LOCKDOWND],
        parse: |log| {
            static LINE: Pattern = Pattern::new(LOCKDOWND);
            log.records(&LINE, |log, line| {
                let time = log.time(line)?;
                let message = joined_body(line, " ");
                log.emit(line.event("ios:lockdownd_log:entry").with("message_body", message).with("written_time", time));
                Some(())
            });
        },
    },
    Plugin {
        name: "ios_logd",
        encoding: Encoding::Windows1252,
        literals: &[],
        verify: &[LOGD],
        parse: |log| {
            static LINE: Pattern = Pattern::new(LOGD);
            log.lines(&[&LINE], |log, _, line| {
                let time = log.time(line)?;
                log.emit(line.event("ios:sysdiagnose:logd:line").with("written_time", time));
                Some(())
            });
        },
    },
    Plugin {
        name: "ios_sysdiag_log",
        encoding: Encoding::Windows1252,
        literals: &[],
        verify: &[SYSDIAG],
        parse: |log| {
            static LINE: Pattern = Pattern::new(SYSDIAG);
            log.records(&LINE, |log, line| {
                let time = log.time(line)?;
                let mut message = line.get("_body")?.to_owned();
                if !line.rest.is_empty() {
                    message = format!("{} {}", message, line.rest.replace('\n', " ").trim());
                }
                log.emit(line.event("ios:sysdiag_log:entry").with("message_body", message).with("written_time", time));
                Some(())
            });
        },
    },
    Plugin {
        name: "macos_launchd_log",
        encoding: Encoding::Windows1252,
        literals: &[],
        verify: &[LAUNCHD],
        parse: |log| {
            static LINE: Pattern = Pattern::new(LAUNCHD);
            log.lines(&[&LINE], |log, _, line| {
                let time = log.time(line)?;
                log.emit(line.event("macos:launchd_log:entry").with("written_time", time));
                Some(())
            });
        },
    },
];

/// Combines the body of a record with the lines that follow it.
///
/// The line endings are replaced if the separator is a space.
pub(super) fn joined_body(line: &Match, separator: &str) -> String {
    let body = line.get("_body").unwrap_or("").trim();
    match separator {
        _ if line.rest.is_empty() => body.to_owned(),
        " " => format!("{} {}", body, line.rest.replace('\n', " ").trim()),
        _ => [body, line.rest.trim()].join(separator),
    }
}

const LOCKDOWND: &str = r"(?P<M>[0-9]{2}) / (?P<D>[0-9]{2}) / (?P<Y>[0-9]{2}) <hms> [.,] (?P<f>[0-9]{6}) pid= (?P<process_identifier.i>[0-9]+)(?P<_body>.*)<eol>";
const LOGD: &str = r"<ymd> <hms> (?P<z>[+-][0-9]{4}) (?P<logger>[A-Za-z_]+\[[0-9]+\]) :\x20(?P<message_body>.*)<eol>";
const SYSDIAG: &str = concat!(
    r"[A-Za-z]{3} (?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms> (?P<Y>[0-9]{4}) \[ (?P<process_identifier.i>[0-9]+) \] ",
    r"< (?P<severity>[A-Za-z0-9]+) > \( [A-Za-z0-9]+ \) (?P<originating_call>(?:[+-]\[[^\]\n]+\])?[^:\n]*):\x20(?P<_body>.*)<eol>",
);
const LAUNCHD: &str = r"<ymd>\x20<hms>\.(?P<f>[0-9]{6})\x20(?:\((?P<process_name>[^)\n]+)\)\x20)?<(?P<severity>[^>\n]+)>:\x20(?P<message_body>.*)<eol>";

const LOGCAT_BEGINNING: &str = r"---------\x20beginning\x20of\x20 (?:events|kernel|main|radio|system)<eol>";
const LOGCAT_THREAD: &str = concat!(
    r"(?:(?P<Y>[0-9]{4})-)?(?P<M>[0-9]{2})-(?P<D>[0-9]{2}) <hms>\.(?P<f>[0-9]{6}|[0-9]{3})(?: (?P<z>[+-][0-9]{4}))?\s+",
    r"(?:(?P<user_identifier.i>[0-9]+)\s+)?(?P<pid.i>[0-9]+)\s+(?P<thread_identifier.i>[0-9]+) ",
    r"(?P<priority>[VDIWEFS])(?: (?P<component_tag.s>[\x20-~&&[^:]]+))?:\x20(?P<message_body>.*)<eol>",
);
const LOGCAT_TIME: &str = concat!(
    r"(?:(?P<Y>[0-9]{4})-)?(?P<M>[0-9]{2})-(?P<D>[0-9]{2}) <hms>\.(?P<f>[0-9]{6}|[0-9]{3})(?: (?P<z>[+-][0-9]{4}))? ",
    r"(?P<priority>[VDIWEFS]) / (?P<component_tag.s>[\x20-~&&[^(]]+)\( (?:(?P<user_identifier.i>[0-9]+) : )?(?P<pid.i>[0-9]+) \) :\x20(?P<message_body>.*)<eol>",
);

fn parse_logcat(log: &mut Log) {
    static BEGINNING: Pattern = Pattern::new(LOGCAT_BEGINNING);
    static THREAD: Pattern = Pattern::new(LOGCAT_THREAD);
    static TIME: Pattern = Pattern::new(LOGCAT_TIME);
    log.lines(&[&BEGINNING, &THREAD, &TIME], |log, index, line| {
        if index > 0 {
            let time = log.time(line)?;
            let time = if line.compiled.time[7].and_then(|zone| line.group(zone)).is_some() { time } else { time.local() };
            log.emit(line.event("android:logcat").with("file_offset", line.offset).with("recorded_time", time));
        }
        Some(())
    });
}

fn parse_application_firewall(log: &mut Log) {
    static LINE: Pattern = Pattern::new(concat!(
        r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms> (?P<hostname>[!-~]+) (?P<agent>[!-~&&[^:\[<]]+\[[0-9]{1,5}\]) ",
        r"<(?P<status>[^>\n]+)>:(?P<process_name.s>[^:\n]+):\x20(?P<action>.*)<eol>",
    ));
    static REPEATED: Pattern = Pattern::new(r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms> ---.*---<eol>");
    let mut last = None;
    log.lines(&[&LINE, &REPEATED], |log, index, line| {
        let time = log.time(line)?;
        if index == 0 {
            last = Some(line.event("macos:appfirewall_log:entry"));
        }
        log.emit(last.clone()?.with("added_time", time));
        Some(())
    });
}

const SECURITYD: &str = concat!(
    r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms>(?P<sender.s>[^\[\n]+)\[ (?P<sender_pid.i>[0-9]{1,5}) \] <(?P<level>[^>\n]+)> ",
    r"\[(?P<facility>[^{\n]+)\{(?P<security_api>[^}\n]+)? \}(?P<caller.s>[^\]:\n]+)? \]:(?P<message_body.s>.*)<eol>",
);

fn parse_securityd(log: &mut Log) {
    static LINE: Pattern = Pattern::new(SECURITYD);
    static REPEATED: Pattern = Pattern::new(
        r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms> ---\x20last\x20message\x20repeated (?P<_count>[0-9]+) time\x20---<eol>",
    );
    let mut last = None;
    log.lines(&[&LINE, &REPEATED], |log, index, line| {
        let time = log.time(line)?;
        if index == 0 {
            last = Some(line.event("macos:securityd_log:entry"));
        }
        let mut event = last.clone()?;
        if let Some(count) = line.get("_count") {
            let message = event.get("message_body").and_then(|message| message.as_str()).unwrap_or("");
            let message = format!("Repeated {} times: {}", count, message);
            event.set("message_body", message);
        }
        log.emit(event.with("added_time", time));
        Some(())
    });
}

const WIFI: &str = concat!(
    r"[A-Za-z]{3} (?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms>\.(?P<f>[0-9]{3})",
    r"(?: < (?P<agent>airportd[^>\n]+) > (?P<function>airportdProcessDLILEvent|_doAutoJoin|_processSystemPSKAssoc) :)?",
    r"(?P<text.s>.*)<eol>",
);
const WIFI_TURNED_OVER: &str =
    r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms> (?P<text>[!-~]+ [!-~]+ logfile\x20turned\x20over)<eol>";

/// Describes what the known functions of airportd did.
fn wifi_action(function: &str, text: &str) -> String {
    static CONNECTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Already\sassociated\sto\s.(.*).\.\sBailing").unwrap());
    static PARAMETERS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\[ssid=(.*?), bssid=(.*?), security=(.*?), rssi=").unwrap());
    let known = |text: &str| if text.is_empty() { "Unknown".to_owned() } else { text.to_owned() };
    match function {
        "airportdProcessDLILEvent" => {
            format!("Interface {} turn up.", text.split_whitespace().next().unwrap_or(""))
        }
        "_doAutoJoin" => {
            let ssid = CONNECTED.captures(text).map(|found| found[1].to_owned());
            format!("Wi-Fi connected to SSID: {}", ssid.as_deref().unwrap_or("Unknown"))
        }
        _ => match PARAMETERS.captures(text) {
            Some(found) => format!(
                "New wifi configured. BSSID: {}, SSID: {}, Security: {}.",
                known(&found[2]),
                known(&found[1]),
                known(&found[3])
            ),
            None => text.to_owned(),
        },
    }
}

fn parse_wifi(log: &mut Log) {
    static LINE: Pattern = Pattern::new(WIFI);
    static TURNED_OVER: Pattern = Pattern::new(WIFI_TURNED_OVER);
    log.lines(&[&LINE, &TURNED_OVER], |log, _, line| {
        let time = log.time(line)?;
        let action = line.get("function").map(|function| wifi_action(function, line.get("text").unwrap_or("").trim()));
        log.emit(line.event("macos:wifi_log:entry").with("action", action).with("added_time", time));
        Some(())
    });
}

fn parse_santa(log: &mut Log) {
    static LINE: Pattern =
        Pattern::new(r"\[ <ymd>T<hms>\.(?P<f>[0-9]{3})Z \] I\x20santad: action= (?P<action>[A-Z]+)(?P<_values>\|.*)<eol>");
    static OTHER: Pattern = Pattern::new(r"(?:\[ [0-9TZ:.\-]+ \] \*\*\* LOG|[A-Za-z]{3} [0-9]{1,2} [0-9:]{8} ).*<eol>");
    const EXECUTION: [(&str, &str); 17] = [
        ("cert_cn", "certificate_common_name"),
        ("cert_sha256", "certificate_hash"),
        ("decision", "decision"),
        ("gid", "gid"),
        ("group", "group"),
        ("explain", "long_reason"),
        ("mode", "mode"),
        ("quarantine_url", "quarantine_url"),
        ("pid", "pid"),
        ("pidversion", "pid_version"),
        ("ppid", "ppid"),
        ("args", "process_arguments"),
        ("sha256", "process_hash"),
        ("path", "process_path"),
        ("reason", "reason"),
        ("uid", "uid"),
        ("user", "username"),
    ];
    const FILE_SYSTEM: [(&str, &str); 11] = [
        ("newpath", "file_new_path"),
        ("path", "file_path"),
        ("gid", "gid"),
        ("group", "group"),
        ("pid", "pid"),
        ("pidversion", "pid_version"),
        ("ppid", "ppid"),
        ("process", "process"),
        ("processpath", "process_path"),
        ("uid", "uid"),
        ("user", "username"),
    ];
    const EXIT: [(&str, &str); 5] =
        [("pid", "pid"), ("pidversion", "pid_version"), ("ppid", "ppid"), ("uid", "uid"), ("gid", "gid")];
    const MOUNT: [(&str, &str); 8] = [
        ("bsdname", "bsd_name"),
        ("bus", "bus"),
        ("dmgpath", "dmg_path"),
        ("fs", "fs"),
        ("model", "model"),
        ("mount", "mount"),
        ("serial", "serial"),
        ("volume", "volume"),
    ];
    log.lines(&[&LINE, &OTHER], |log, index, line| {
        if index == 1 {
            return Some(());
        }
        let time = log.time(line)?;
        let (data_type, time_name, attributes): (_, _, &[_]) = match line.get("action")? {
            "EXEC" => ("santa:execution", "last_run_time", &EXECUTION),
            "EXIT" => ("santa:process_exit", "exit_time", &EXIT),
            "DELETE" | "LINK" | "RENAME" | "WRITE" => ("santa:file_system_event", "last_written_time", &FILE_SYSTEM),
            "DISKAPPEAR" | "DISKDISAPPEAR" => ("santa:diskmount", "last_written_time", &MOUNT),
            _ => return None,
        };
        let mut event = line.event(data_type).with(time_name, time);
        let mut values: Vec<(&str, String)> = Vec::new();
        for part in line.get("_values")?.split('|').skip(1) {
            let is_name = |name: &str| name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
            match (part.split_once('=').filter(|(name, _)| is_name(name)), values.last_mut()) {
                (Some((name, value)), _) => values.push((name, value.to_owned())),
                // The previous value contains the separator.
                (None, Some((_, value))) => {
                    value.push('|');
                    value.push_str(part);
                }
                (None, None) => return None,
            }
        }
        for (name, value) in values.into_iter().filter(|(_, value)| !value.is_empty()) {
            if name == "appearance" {
                event.set("appearance_time", crate::datetime::parse_iso8601(value.trim_end_matches('Z'), "ms"));
            } else if let Some((_, attribute)) = attributes.iter().find(|(key, _)| *key == name) {
                event.set(attribute, value);
            }
        }
        log.emit(event);
        Some(())
    });
}
