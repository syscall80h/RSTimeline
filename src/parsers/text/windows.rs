//! Logs of Windows.

use std::sync::LazyLock;

use regex::Regex;

use super::{Encoding, Log, Pattern, Plugin};
use crate::datetime::{Dt, Sub};
use crate::value::{EventData, Value};

pub(super) static PLUGINS: [Plugin; 7] = [
    Plugin {
        name: "powershell_transcript",
        encoding: Encoding::Utf8,
        literals: &["Windows PowerShell"],
        verify: &[r"\*{22}<eol>.*Windows\x20PowerShell.*\n"],
        parse: parse_powershell_transcript,
    },
    Plugin {
        name: "sccm",
        encoding: Encoding::Utf8,
        literals: &["<![LOG["],
        verify: &[concat!(
            r#"(?s:.*?)<!\[LOG\[(?s:.*?)\]LOG\]!>< time=" [0-9]{1,2} : [0-9]{2} : [0-9]{2} \. [0-9]{3,7} (?:[+-] [0-9]{2,3} )?"#,
            r#"" date=" [0-9]{1,2} - [0-9]{1,2} - [0-9]{4} " component=" [A-Za-z0-9]"#,
        )],
        parse: parse_sccm,
    },
    Plugin {
        name: "skydrive_log_v1",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[SKYDRIVE1],
        parse: parse_skydrive1,
    },
    Plugin {
        name: "skydrive_log_v2",
        encoding: Encoding::Utf8,
        literals: &["Logging started."],
        verify: &[SKYDRIVE2_HEADER],
        parse: parse_skydrive2,
    },
    Plugin {
        name: "setupapi",
        encoding: Encoding::Windows1252,
        literals: &["[Device Install Log]"],
        verify: &[r"\[Device\x20Install\x20Log\]<eol>"],
        parse: parse_setupapi,
    },
    Plugin {
        name: "winfirewall",
        encoding: Encoding::Windows1252,
        literals: &["#Software: Microsoft Windows Firewall"],
        verify: &[r"(?:#(?:Fields|Time\x20Format|Version):\x20.*<eol> )*#Software:\x20Microsoft\x20Windows\x20Firewall<eol>"],
        parse: |log| {
            const COLUMNS: [(&str, &str); 17] = [
                ("action", "action"),
                ("date", "date"),
                ("dst-ip", "destination_ip"),
                ("dst-port", "destination_port.i"),
                ("icmpcode", "icmp_code.i"),
                ("icmptype", "icmp_type.i"),
                ("info", "information"),
                ("path", "path"),
                ("protocol", "protocol"),
                ("size", "packet_size.i"),
                ("src-ip", "source_ip"),
                ("src-port", "source_port.i"),
                ("tcpack", "tcp_ack.i"),
                ("tcpflags", "tcp_flags"),
                ("tcpsyn", "tcp_sequence_number.i"),
                ("tcpwin", "tcp_window_size.i"),
                ("time", "time"),
            ];
            let default = "date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path";
            parse_columns(log, "windows:firewall_log:entry", &COLUMNS, default, true);
        },
    },
    Plugin {
        name: "sophos_av",
        encoding: Encoding::Utf16,
        literals: &[],
        verify: &[SOPHOS],
        parse: |log| {
            static LINE: Pattern = Pattern::new(SOPHOS);
            log.lines(&[&LINE], |log, _, line| {
                let time = log.time(line)?.local();
                log.emit(line.event("sophos:av:log").with("added_time", time));
                Some(())
            });
        },
    },
];

/// Parses a log of which the columns are defined by comment lines.
///
/// The names of the attributes of integer columns end with ".i". The values "-" can be ignored.
pub(super) fn parse_columns(
    log: &mut Log,
    data_type: &'static str,
    columns: &[(&'static str, &'static str)],
    default: &str,
    ignore_dash: bool,
) {
    // Attribute name, and if the value is an integer.
    let read_columns = |names: &str| {
        let names = names.split_ascii_whitespace().map(|name| columns.iter().find(|(column, _)| *column == name));
        let names = names.map(|column| column.map_or("", |(_, attribute)| attribute));
        names.map(|name| name.strip_suffix(".i").map_or((name, false), |name| (name, true))).collect::<Vec<_>>()
    };
    let numbers = |text: &str, separator: char| {
        let mut values = text.split(separator).map(|part| part.parse::<u32>().ok());
        Some([values.next()??, values.next()??, values.next()??])
    };
    let mut attributes = read_columns(default);
    let mut date = None;
    let mut is_local = false;
    for line in log.text.lines() {
        if let Some(comment) = line.trim_start().strip_prefix('#') {
            if let Some(names) = comment.strip_prefix("Fields:").filter(|names| !names.trim().is_empty()) {
                attributes = read_columns(names);
            } else if let Some(text) = comment.strip_prefix("Date:") {
                date = text.split_ascii_whitespace().next().and_then(|text| numbers(text, '-')).or(date);
            } else if let Some(format) = comment.strip_prefix("Time Format:") {
                is_local = format.trim().eq_ignore_ascii_case("local");
            }
            continue;
        }
        let mut values = line.split_ascii_whitespace();
        let mut event = EventData::new(data_type);
        let mut time = None;
        let mut is_supported = true;
        let mut line_date = date;
        for (name, is_integer) in &attributes {
            let Some(text) = values.next() else {
                is_supported = false;
                break;
            };
            let value = match *name {
                "date" => {
                    line_date = numbers(text, '-');
                    continue;
                }
                "time" => {
                    time = numbers(text, ':');
                    continue;
                }
                "" => continue,
                _ if ignore_dash && text == "-" => continue,
                _ if *is_integer && text != "-" => {
                    let number = text.parse::<i64>().ok();
                    is_supported &= number.is_some();
                    Value::from(number)
                }
                _ => text.into(),
            };
            event.set(name, value);
        }
        let time = line_date.zip(time).and_then(|([year, month, day], [hours, minutes, seconds])| {
            Dt::elements(year as i32, month, day, hours, minutes, seconds)
        });
        match time.filter(|_| is_supported && values.next().is_none()) {
            Some(time) => log.emit(event.with("last_written_time", if is_local { time.local() } else { time })),
            None if line.trim_matches(['\0', ' ']).is_empty() => {}
            None => log.warn(format_args!("unable to parse log line: {}", line)),
        }
    }
}

const SOPHOS: &str =
    r"(?P<Y>[0-9]{4}) (?P<M>[0-9]{2}) (?P<D>[0-9]{2}) (?P<h>[0-9]{2}) (?P<m>[0-9]{2}) (?P<s>[0-9]{2})(?P<text.s>.*)<eol>";

fn parse_powershell_transcript(log: &mut Log) {
    const SEPARATOR: &str = "**********************";
    const HEADER: [&str; 14] = [
        "username",
        "runas_user",
        "configuration_name",
        "machine",
        "host_application",
        "process_identifier",
        "version",
        "edition",
        "compatible_versions",
        "build_version",
        "clr_version",
        "ws_man_stack_version",
        "remoting_protocol_version",
        "serialization_version",
    ];
    let parse_time = |text: &str| {
        static TIME: Pattern = Pattern::new(r"^(?P<_time>[0-9]{14})");
        let digits = TIME.get().regex.find(text)?.as_str();
        let part = |start: usize, end: usize| digits[start..end].parse::<u32>().ok();
        let time = Dt::elements(part(0, 4)? as i32, part(4, 6)?, part(6, 8)?, part(8, 10)?, part(10, 12)?, part(12, 14)?)?;
        Some(time.local())
    };
    let mut lines = log.text.lines().map(str::trim);
    let value = |line: Option<&str>| line.and_then(|line| line.split_once(':')).map(|(_, value)| value.trim().to_owned());
    // The first lines are a separator and the title.
    let mut event = EventData::new("powershell:transcript_log:entry");
    let time = value(lines.nth(2));
    event.set("start_time", time.and_then(|time| parse_time(&time)));
    // The names in the header depend on the language of the system.
    for name in HEADER {
        event.set(name, value(lines.next()).filter(|value| !value.is_empty()));
    }
    if event.get("start_time").is_none() || lines.next() != Some(SEPARATOR) {
        log.warn("unsupported header");
        return;
    }
    let mut commands: Vec<&str> = Vec::new();
    let mut is_command = true;
    for line in lines.filter(|line| !line.is_empty()) {
        if line.starts_with(SEPARATOR) {
            if is_command {
                log.emit(event.clone().with("commands", commands.join("; ")));
                commands.clear();
            }
            is_command = !is_command;
        } else if is_command {
            commands.push(line);
        } else if let Some(time) = line.rsplit_once(':').and_then(|(_, time)| parse_time(time.trim())) {
            event.set("start_time", time);
        }
    }
}

fn parse_sccm(log: &mut Log) {
    static ENTRY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?s)<!\[LOG\[\s*(.*?)\]LOG\]!><\s*",
            r#"time="\s*(\d{1,2})\s*:\s*(\d\d)\s*:\s*(\d\d)\s*\.\s*(\d{3,7})\s*(?:([+-])\s*(\d{2,3})\s*)?"#,
            r#"" date="\s*(\d{1,2})\s*-\s*(\d{1,2})\s*-\s*(\d{4})\s*" component="\s*([A-Za-z0-9]+)"#,
        ))
        .unwrap()
    });
    for entry in ENTRY.captures_iter(log.text) {
        let number = |index: usize| entry.get(index)?.as_str().parse::<u32>().ok();
        let parse_time = || {
            let fraction = &entry[5];
            let sub = match fraction.len() {
                3 => Sub::Milli(fraction.parse().ok()?),
                size => Sub::Micro(fraction[..size.min(6)].parse().ok()?),
            };
            let (year, month, day) = (number(10)? as i32, number(8)?, number(9)?);
            let time = Dt::elements_sub(year, month, day, number(2)?, number(3)?, number(4)?, sub)?;
            let sign = if entry.get(6).is_some_and(|sign| sign.as_str() == "-") { -1 } else { 1 };
            Some(match number(7) {
                Some(offset) => time.offset(sign * offset as i32),
                None => time,
            })
        };
        let Some(time) = parse_time() else {
            log.warn(format_args!("invalid time in entry at offset: {}", entry.get(0).unwrap().start()));
            continue;
        };
        let event = EventData::new("sccm_log:entry");
        log.emit(event.with("component", &entry[11]).with("text", &entry[1]).with("written_time", time));
    }
}

fn parse_setupapi(log: &mut Log) {
    let parse_time = |text: &str| Some(crate::datetime::parse_iso8601(&text.replace('/', "-"), "ms")?.local());
    let mut event: Option<EventData> = None;
    for line in log.text.lines() {
        if let Some(entry_type) = line.strip_prefix(">>>  [").and_then(|line| line.strip_suffix(']')) {
            event = Some(EventData::new("windows:setupapi:log:line").with("entry_type", entry_type));
            continue;
        }
        let Some(section) = event.as_mut() else { continue };
        if let Some(time) = line.strip_prefix(">>>  Section start ") {
            section.set("start_time", parse_time(time));
        } else if let Some(time) = line.strip_prefix("<<<  Section end ") {
            section.set("end_time", parse_time(time));
        } else if let Some(status) = line.strip_prefix("<<<  [Exit status: ").and_then(|line| line.strip_suffix(']')) {
            section.set("exit_status", status);
            log.emit(event.take().unwrap());
        }
    }
}

const SKYDRIVE1: &str = concat!(
    r"(?P<M>[0-9]{2})-(?P<D>[0-9]{2})-(?P<Y>[0-9]{4}) <hms>[.,](?P<f>[0-9]{3}) (?P<source_code>[^:\n]+:[0-9]+![!-~]+) ",
    r"\((?P<log_level>[^)\n]*)\) :(?P<detail.s>.*)<eol>",
);

fn parse_skydrive1(log: &mut Log) {
    static LINE: Pattern = Pattern::new(SKYDRIVE1);
    static OTHER: Pattern = Pattern::new(r"\S.*<eol>");
    // Time of the previous line, used for a line without a time that follows it.
    let mut last_time = None;
    log.lines(&[&LINE, &OTHER], |log, index, line| {
        if index == 0 {
            let time = log.time(line)?;
            last_time = Some(time.clone());
            log.emit(line.event("skydrive:log:entry").with("added_time", time));
        } else {
            let text = line.group(0)?.trim_end_matches('\n');
            let detail = text.strip_prefix("->").unwrap_or(text);
            log.emit(EventData::new("skydrive:log:entry").with("added_time", last_time.take()?).with("detail", detail));
        }
        Some(())
    });
}

const SKYDRIVE2_HEADER: &str = concat!(
    r"###### Logging\x20started\. Version= (?P<_version>[0-9.]+) StartSystemTime: (?P<Y>[0-9]{4})-(?P<M>[0-9]{2})-(?P<D>[0-9]{2})-",
    r"(?P<h>[0-9]{2})(?P<m>[0-9]{2})(?P<s>[0-9]{2})\.(?P<f>[0-9]{3}) StartLocalTime:(?P<_detail>.*)<eol>",
);

fn parse_skydrive2(log: &mut Log) {
    static HEADER: Pattern = Pattern::new(SKYDRIVE2_HEADER);
    static START: Pattern =
        Pattern::new(r"(?m:^)(?:######|[0-9]{2}-[0-9]{2}-[0-9]{2} , [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} ,)(?P<_line>.*)<eol>");
    static LINE: Pattern = Pattern::new(concat!(
        r"^(?P<M>[0-9]{2})-(?P<D>[0-9]{2})-(?P<Y>[0-9]{2}) , <hms>\.(?P<f>[0-9]{3}) , [0-9A-Fa-f]+ , [0-9A-Fa-f]+ , [0-9A-Fa-f]+ ,",
        r"(?P<module>[^,\n]+),(?P<source_code>[^,\n]+), [0-9A-Fa-f]+ , [0-9A-Fa-f]+ ,(?P<log_level>[^,\n]+),(?P<_body>.*)<eol>",
    ));
    log.records(&START, |log, record| {
        let text = record.group(0)?;
        for (index, pattern) in [&HEADER, &LINE].into_iter().enumerate() {
            let compiled = pattern.get();
            let mut locations = compiled.regex.capture_locations();
            if compiled.regex.captures_read(&mut locations, text).is_none() {
                continue;
            }
            let line = super::Match { text, compiled, locations: &locations, offset: record.offset, rest: record.rest };
            let time = log.time(&line)?;
            let detail = match index {
                0 => format!(
                    "Logging started. Version= {} StartLocalTime: {}",
                    line.get("_version")?,
                    line.get("_detail")?
                ),
                _ => super::apple::joined_body(&line, " "),
            };
            log.emit(line.event("skydrive:log:entry").with("added_time", time).with("detail", detail));
            return Some(());
        }
        None
    });
}
