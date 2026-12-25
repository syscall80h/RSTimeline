//! Logs of Linux, ESXi and command shells.

use super::{Encoding, Log, Pattern, Plugin};
use crate::datetime::{Dt, Sub};
use crate::value::EventData;

pub(super) static PLUGINS: [Plugin; 9] = [
    Plugin {
        name: "apt_history",
        encoding: Encoding::Utf8,
        literals: &["Start-Date: "],
        verify: &[APT_START],
        parse: parse_apt_history,
    },
    Plugin {
        name: "bash_history",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[r"(?:.*\n)? #[1-9][0-9]{8,9}\n"],
        parse: parse_bash_history,
    },
    Plugin {
        name: "cri_log",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[CRI],
        parse: parse_cri,
    },
    Plugin {
        name: "dpkg",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[DPKG],
        parse: |log| {
            static LINE: Pattern = Pattern::new(DPKG);
            log.lines(&[&LINE], |log, _, line| {
                let time = log.time(line)?.local();
                let message = line.get("_message")?.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
                let event = EventData::new("linux:dpkg_log:entry");
                log.emit(event.with("added_time", time).with("message_body", message));
                Some(())
            });
        },
    },
    Plugin {
        name: "esxi_log",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[ESXI],
        parse: parse_esxi,
    },
    Plugin {
        name: "popularity_contest",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[POPULARITY_CONTEST_HEADER],
        parse: parse_popularity_contest,
    },
    Plugin {
        name: "zsh_extended_history",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[r":\x20[0-9]+:[0-9]+;\S"],
        parse: |log| {
            static LINE: Pattern = Pattern::new(
                r": (?P<_time>[0-9]+) : (?P<elapsed_seconds.i>[0-9]+) ;(?P<_body>.*)<eol>",
            );
            log.records(&LINE, |log, line| {
                let time = Dt::posix(line.get("_time")?.parse::<i64>().ok()?);
                let mut command = line.get("_body")?.to_owned();
                if !line.rest.is_empty() {
                    command = format!("{} {}", command, line.rest.replace('\n', " ").trim());
                }
                log.emit(line.event("shell:zsh:history").with("command", command).with("last_written_time", time));
                Some(())
            });
        },
    },
    Plugin {
        name: "selinux",
        encoding: Encoding::Windows1252,
        literals: &["type="],
        verify: &[audit::LINE],
        parse: audit::parse,
    },
    Plugin {
        name: "vsftpd",
        encoding: Encoding::Windows1252,
        literals: &[],
        verify: &[VSFTPD],
        parse: |log| {
            static LINE: Pattern = Pattern::new(VSFTPD);
            log.lines(&[&LINE], |log, _, line| {
                let time = log.time(line)?.local();
                log.emit(line.event("vsftpd:log").with("added_time", time));
                Some(())
            });
        },
    },
];

const DPKG: &str = concat!(
    r"<ymd>\x20<hms>\x20 (?P<_message>startup (?:archives|packages) (?:unpack|install|configure|triggers-only|remove|purge)",
    r"|status [!-~]+\s+[!-~]+\s+[!-~]+",
    r"|(?:install|upgrade|configure|trigproc|disappear|remove|purge) [!-~]+\s+[!-~]+\s+[!-~]+",
    r"|conffile [!-~]+\s+(?:install|keep))<eol>",
);
const VSFTPD: &str = r"[A-Za-z]{3} (?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms> (?P<Y>[0-9]{4})(?P<text.s>.*)<eol>";

const APT_START: &str = r"Start-Date: <ymd>\x20\x20<hms><eol>";

fn parse_apt_history(log: &mut Log) {
    static START: Pattern = Pattern::new(APT_START);
    static BODY: Pattern = Pattern::new(
        r"(?P<_name>Commandline|Downgrade|Error|Install|Purge|Remove|Requested-By|Upgrade):(?P<_value>.*)<eol>",
    );
    static END: Pattern = Pattern::new(r"End-Date: <ymd>\x20\x20<hms><eol>");
    let mut event: Option<EventData> = None;
    log.lines(&[&START, &BODY, &END], |log, index, line| {
        match index {
            0 => {
                let time = log.time(line).map(Dt::local);
                event = Some(EventData::new("linux:apt_history_log:entry").with("start_time", time));
            }
            1 => {
                let (event, value) = (event.as_mut()?, line.get("_value")?.trim());
                match line.get("_name")? {
                    "Commandline" => event.set("command_line", value),
                    "Error" => event.set("error", value),
                    "Requested-By" => event.set("requester", value),
                    name => event.set("command", name).set("packages", value),
                };
            }
            _ => {
                let time = log.time(line).map(Dt::local);
                log.emit(event.take()?.with("end_time", time));
            }
        }
        Some(())
    });
}

fn parse_bash_history(log: &mut Log) {
    static LINE: Pattern = Pattern::new(r"#(?P<_time>[1-9][0-9]{8,9})\n");
    let command = |text: &str| text.replace('\n', " ").trim().to_owned();
    let head = log.records(&LINE, |log, line| {
        let time = Dt::posix(line.get("_time")?.parse::<i64>().ok()?);
        let event = EventData::new("bash:history:entry");
        log.emit(event.with("command", command(line.rest)).with("written_time", time));
        Some(())
    });
    if !head.is_empty() {
        log.emit(EventData::new("bash:history:entry").with("command", command(head)));
    }
}

const CRI: &str =
    r"<ymd>T<hms>\.(?P<_fraction>[0-9]{1,9})Z (?P<stream>stderr|stdout) (?P<flags>[PF])(?P<message_body>.*)<eol>";

fn parse_cri(log: &mut Log) {
    static LINE: Pattern = Pattern::new(CRI);
    log.lines(&[&LINE], |log, _, line| {
        let nanoseconds = format!("{:0<9}", line.get("_fraction")?).parse().ok()?;
        let time = log.time(line)?.with_sub(Sub::Nano(nanoseconds)).offset(0);
        log.emit(line.event("cri:container:log:entry").with("written_time", time));
        Some(())
    });
}

/// Matches the different types of lines: legacy hostd, remote syslog, userworld and kernel, and shell.
const ESXI: &str = concat!(
    r"(?im:^(?:\[<ymd>\x20<hms>(?:\.(?P<_fraction1>[0-9]+))?\x20'(?P<_component1>[^']+)'\x20(?P<_process>[0-9]+)\x20(?P<_severity1>\w+)\]\s*",
    r"|(?:<(?P<syslog_priority>[0-9]+)>)?(?P<_time>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(?:\.[0-9]+)?)Z\x20",
    r"(?:(?P<hostname>\S+)\x20\w+:\x20)?(?:(?P<_severity2>\w+(?:\([0-9]+\))?)\x20)?",
    r"(?P<_component2>auth|esxcli|hostd|rhttpproxy|shell|syslog|vmauthd|vmkernel|vobd|vpxa)(?:\[(?P<process_identifier>[0-9]+)\])?[\x20:]\s*",
    r")(?P<_message>.*)$)<eol>",
);

fn parse_esxi(log: &mut Log) {
    static LINE: Pattern = Pattern::new(ESXI);
    log.records(&LINE, |log, line| {
        let time = match line.get("_time") {
            Some(time) => crate::datetime::parse_iso8601(time, "us")?.offset(0),
            None => {
                let microseconds = format!("{:0<6}", line.get("_fraction1").unwrap_or(""))[..6].parse().ok()?;
                log.time(line)?.with_sub(Sub::Micro(microseconds)).local()
            }
        };
        let mut message = line.get("_message")?.to_owned();
        if !line.rest.is_empty() {
            message = format!("{}\n{}", message, line.rest.trim());
        }
        let mut event = line.event("vmware:esxi:log:entry");
        if let Some(process) = line.get("_process") {
            event.set("process_identifier", process);
        }
        event
            .set("component", line.get("_component1").or(line.get("_component2")))
            .set("message_body", message)
            .set("severity", line.get("_severity1").or(line.get("_severity2")))
            .set("written_time", time);
        log.emit(event);
        Some(())
    });
}

const POPULARITY_CONTEST_HEADER: &str = r"POPULARITY-CONTEST- (?P<session.i>[0-9]+) TIME: (?P<_time>[0-9]+) ID: (?P<host_identifier>[A-Za-z0-9]{32})(?P<details.s>.*)<eol>";

fn parse_popularity_contest(log: &mut Log) {
    static HEADER: Pattern = Pattern::new(POPULARITY_CONTEST_HEADER);
    static FOOTER: Pattern = Pattern::new(r"END-POPULARITY-CONTEST- [0-9]+ TIME: (?P<_time>[0-9]+)<eol>");
    static LINE: Pattern = Pattern::new(
        r"(?P<_access>[0-9]+)\s+(?P<_change>[0-9]+)\s+(?P<package>[!-~]+) (?P<_mru>\S+)?(?: <(?P<record_tag>[^>\n]*)>)?<eol>",
    );
    let time = |text: Option<&str>| text?.parse::<i64>().ok().filter(|time| *time != 0).map(Dt::posix);
    let mut session: Option<EventData> = None;
    log.lines(&[&FOOTER, &HEADER, &LINE], |log, index, line| {
        match index {
            0 => log.emit(session.clone()?.with("end_time", time(line.get("_time")))),
            1 => {
                let event = line.event("linux:popularity_contest_log:session");
                session = Some(event.with("start_time", time(line.get("_time"))));
            }
            _ => {
                // Packages without files only have a tag.
                let mru = line.get("_mru").filter(|mru| !(mru.starts_with('<') && mru.ends_with('>')));
                if mru.is_some() {
                    let event = line.event("linux:popularity_contest_log:entry");
                    log.emit(
                        event
                            .with("access_time", time(line.get("_access")))
                            .with("change_time", time(line.get("_change")))
                            .with("mru", mru),
                    );
                }
            }
        }
        Some(())
    });
}

/// Audit log.
mod audit {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::sync::LazyLock;

    use regex::Regex;

    use super::super::{Log, Pattern};
    use crate::datetime::Dt;

    pub const LINE: &str = concat!(
        r"type= (?P<audit_type>UNKNOWN\[[0-9]+\]|[A-Z_]+) msg=audit\( (?P<_seconds>[0-9]+) \. (?P<_milliseconds>[0-9]+) : ",
        r"(?P<audit_serial.i>[0-9]+) \):(?P<_body>.*)<eol>",
    );

    #[derive(Default)]
    struct Values<'a> {
        values: HashMap<&'a str, &'a str>,
        /// A value that was read is not valid.
        is_corrupted: Cell<bool>,
    }

    fn read_values(mut text: &str) -> Values<'_> {
        static VALUE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"^\s*([A-Za-z0-9_-]+)\s*=\s*(?:("[^"\n]*"|'[^'\n]*')|([!-~]+))"#).unwrap());
        static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[!-~]+").unwrap());
        let mut values = Values::default();
        while let Some(found) = VALUE.captures(text) {
            let mut value = found.get(2).or(found.get(3)).unwrap();
            // The longest of the quoted value and the word is used.
            let start = value.start();
            let word = WORD.find(&text[start..]).map_or(0, |word| word.end());
            let end = value.end().max(start + word);
            values.values.insert(found.get(1).unwrap().as_str(), &text[start..end]);
            value = found.get(0).unwrap();
            text = &text[value.end().max(end)..];
        }
        values
    }

    /// Reads the values including those of the message of a user space application.
    fn read_nested_values(text: &str) -> Values<'_> {
        let mut values = read_values(text);
        if let Some(message) = values.values.get("msg").and_then(|message| message.strip_prefix('\'')) {
            let mut end = message.len().saturating_sub(1);
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            values.values.extend(read_values(&message[..end]).values);
        }
        values
    }

    /// Returns the value and if it is quoted.
    fn value<'a>(values: &Values<'a>, name: &str) -> Option<(&'a str, bool)> {
        let value = *values.values.get(name)?;
        let quoted = value.strip_prefix('"').map(|value| &value[..value.len().saturating_sub(1)]);
        let text = quoted.unwrap_or(value);
        Some((text, quoted.is_some())).filter(|(text, _)| !matches!(*text, "" | "?" | "(null)" | "(none)"))
    }

    fn text<'a>(values: &Values<'a>, name: &str) -> Option<&'a str> {
        value(values, name).map(|(text, _)| text)
    }

    /// Returns a value that is hexadecimal encoded if it contains special characters.
    fn encoded_text(values: &Values, name: &str) -> Option<String> {
        let (text, is_quoted) = value(values, name)?;
        if is_quoted || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(text.to_owned());
        }
        if text.len() % 2 != 0 {
            values.is_corrupted.set(true);
            return Some(text.to_owned());
        }
        let digits = text.as_bytes().chunks(2).map(|pair| std::str::from_utf8(pair).unwrap());
        let data: Vec<u8> = digits.filter_map(|digits| u8::from_str_radix(digits, 16).ok()).collect();
        if std::str::from_utf8(&data).is_err() {
            values.is_corrupted.set(true);
        }
        Some(crate::bytes::utf8_backslash(&data))
    }

    fn identifier<'a>(values: &Values<'a>, name: &str) -> Option<&'a str> {
        text(values, name).filter(|value| *value != "4294967295")
    }

    fn result(values: &Values, name: &str) -> Option<bool> {
        match identifier(values, name)?.to_lowercase().as_str() {
            "1" | "success" | "yes" => Some(true),
            "0" | "failed" | "no" => Some(false),
            _ => {
                values.is_corrupted.set(true);
                None
            }
        }
    }

    fn integer(values: &Values, name: &str, radix: u32) -> Option<i64> {
        let text = text(values, name)?;
        let number = i64::from_str_radix(text.strip_prefix("0o").filter(|_| radix == 8).unwrap_or(text), radix).ok();
        if number.is_none() {
            values.is_corrupted.set(true);
        }
        number
    }

    pub fn parse(log: &mut Log) {
        static PATTERN: Pattern = Pattern::new(LINE);
        static DECISION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^avc:\s*(denied|granted)\s*\{\s*([A-Za-z0-9_]+(?:\s+[A-Za-z0-9_]+)*)\s*\}\s*for(.*)$").unwrap()
        });
        log.lines(&[&PATTERN], |log, _, line| {
            let seconds: i64 = line.get("_seconds")?.parse().ok()?;
            let milliseconds: i64 = line.get("_milliseconds")?.parse().ok()?;
            let (body, enriched) = line.get("_body")?.trim().split_once('\x1d').unwrap_or((line.get("_body")?.trim(), ""));
            let body = body.trim();
            let decision = DECISION.captures(body);
            let content = decision.as_ref().map_or(body, |found| found.get(3).unwrap().as_str());
            let top_values = read_values(content);
            let values = read_nested_values(content);

            let mut event = line.event("selinux:line");
            event
                .set("last_written_time", Dt::posix_ms(seconds * 1000 + milliseconds))
                .set("message_body", Some(body).filter(|body| !body.is_empty()));
            if !values.values.is_empty() {
                let number_of_arguments = integer(&values, "argc", 10).and_then(|count| usize::try_from(count).ok());
                let arguments = number_of_arguments.map(|count| {
                    let arguments = (0..count.min(values.values.len())).filter_map(|i| encoded_text(&values, &format!("a{}", i)));
                    arguments.collect::<Vec<_>>().join(" ")
                });
                let keys = encoded_text(&values, "key");
                let keys = keys.map(|keys| keys.split('\x01').map(str::to_owned).collect::<Vec<_>>());
                event
                    .set("account", encoded_text(&values, "acct"))
                    .set("architecture", text(&values, "arch"))
                    .set("audit_login_identifier", identifier(&values, "auid"))
                    .set("audit_rule_keys", keys)
                    .set("audit_session_identifier", identifier(&values, "ses"))
                    .set("executable", encoded_text(&values, "exe"))
                    .set("exit_code", integer(&values, "exit", 10))
                    .set("file_mode", integer(&values, "mode", 8))
                    .set("file_path", encoded_text(&values, "name").or_else(|| encoded_text(&values, "path")))
                    .set("group_identifier", text(&top_values, "gid"))
                    .set("name_type", text(&values, "nametype"))
                    .set("operation", text(&values, "op"))
                    .set("operation_result", result(&values, "res"))
                    .set("owner_group_identifier", text(&values, "ogid"))
                    .set("owner_user_identifier", text(&values, "ouid"))
                    .set("parent_process_identifier", text(&top_values, "ppid"))
                    .set("permissive_mode", result(&values, "permissive"))
                    .set("pid", text(&top_values, "pid"))
                    .set("process_arguments", arguments.filter(|arguments| !arguments.is_empty()))
                    .set("process_name", encoded_text(&values, "comm"))
                    .set("process_title", encoded_text(&values, "proctitle").map(|title| title.replace('\0', " ")))
                    .set("remote_address", text(&values, "addr"))
                    .set("remote_hostname", text(&values, "hostname"))
                    .set("security_context", text(&top_values, "subj").or_else(|| text(&values, "scontext")))
                    .set("success", result(&values, "success"))
                    .set("system_call", text(&top_values, "syscall"))
                    .set("target_object_class", text(&values, "tclass"))
                    .set("target_security_context", text(&values, "tcontext"))
                    .set("terminal", text(&values, "terminal"))
                    .set("user_identifier", text(&top_values, "uid"))
                    .set("working_directory", encoded_text(&values, "cwd"));
            }
            if let Some(found) = decision {
                let permissions: Vec<String> = found[2].split_whitespace().map(str::to_owned).collect();
                event.set("access_granted", &found[1] == "granted").set("access_permissions", permissions);
            }
            event.corrupted = values.is_corrupted.get();
            // The names that were resolved by the system of the log are preferred.
            let enriched = read_values(enriched);
            for (attribute, name) in [("system_call", "SYSCALL"), ("architecture", "ARCH")] {
                if let Some(text) = text(&enriched, name) {
                    event.set(attribute, text);
                }
            }
            log.emit(event);
            Some(())
        });
    }
}
