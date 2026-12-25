//! Syslog.

use super::{Encoding, Log, Match, Pattern, Plugin};
use crate::value::{EventData, Value};

pub(super) static PLUGINS: [Plugin; 2] = [
    Plugin {
        name: "syslog",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[CHROMEOS, RSYSLOG, PROTOCOL_23],
        parse: |log| {
            static LINES: [Pattern; 3] = [Pattern::new(CHROMEOS), Pattern::new(RSYSLOG), Pattern::new(PROTOCOL_23)];
            parse(log, &[&LINES[0], &LINES[1], &LINES[2]]);
        },
    },
    Plugin {
        name: "syslog_traditional",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[concat!(
            r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\x20(?:\x20[1-9]|[1-9][0-9])\x20",
            r"[0-9]{2}:[0-9]{2}:[0-9]{2}\x20\S+\x20.*\n",
        )],
        parse: |log| {
            static LINES: [Pattern; 2] = [Pattern::new(KERNEL), Pattern::new(TRADITIONAL)];
            parse(log, &[&LINES[0], &LINES[1]]);
        },
    },
];

macro_rules! rfc3339 {
    () => {
        r"<ymd>T<hms>\.(?P<f>[0-9]{6})(?P<z>[+-][0-9]{2}(?::[0-9]{2})?)"
    };
}

const CHROMEOS: &str = concat!(
    rfc3339!(),
    r" (?P<severity>EMERG|ALERT|CRIT|ERR|WARNING|NOTICE|INFO|DEBUG) (?P<reporter>[!-~&&[^:\[<]]+) :?(?: \[ (?P<pid.i>[0-9]+) \])? :?[ \t]*(?P<_body>.*)",
);
const RSYSLOG: &str = concat!(
    rfc3339!(),
    r" (?P<hostname>[!-~]+)\s+(?P<reporter>[!-~&&[^:\[<]]+)(?: \[ (?P<pid.i>[0-9]+) \])?(?: < [!-~&&[^:>]]+ >)? :?[ \t]*(?P<_body>.*)",
);
/// Template RSYSLOG_SyslogProtocol23Format.
const PROTOCOL_23: &str = concat!(
    r"< (?P<_priority>[0-9]{1,3}) > [0-9] ",
    rfc3339!(),
    r" (?P<hostname>[!-~]+)\s+(?P<reporter>[!-~&&[^:\[<]]+)\s+(?:-|(?P<pid.i>[0-9]+)) (?P<message_identifier>[!-~]+)\s+(?P<_structured_data>[!-~]+)[ \t]*(?P<_body>.*)",
);
const KERNEL: &str =
    r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms>(?: \. [0-9]+)? (?P<reporter>kernel) :[ \t]*(?P<_body>.*)";
const TRADITIONAL: &str = concat!(
    r"(?P<M>[A-Za-z]{3}) (?P<D>[0-9]{1,2}) <hms>(?: \. [0-9]+)? (?P<hostname>[!-~]+)\s+(?P<reporter>[!-~&&[^:\[<]]+)",
    r"(?: \[ (?P<pid.i>[0-9]+) \])?(?: < [!-~&&[^:>]]+ >)? :?[ \t]*(?P<_body>.*)",
);

const SEVERITIES: [&str; 8] = ["EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG"];
pub const FACILITIES: [&str; 24] = [
    "kernel message",
    "user-level message",
    "mail system",
    "system daemons",
    "security/authorization messages",
    "messages generated internally by syslogd",
    "line printer subsystem",
    "network news subsystem",
    "UUCP subsystem",
    "clock daemon",
    "security/authorization messages",
    "FTP daemon",
    "NTP subsystem",
    "log audit",
    "log alert",
    "clock daemon",
    "local use 0",
    "local use 1",
    "local use 2",
    "local use 3",
    "local use 4",
    "local use 5",
    "local use 6",
    "local use 7",
];

/// Parses the lines, of which the message can consist of multiple lines.
fn parse(log: &mut Log, patterns: &[&Pattern]) {
    static BOUNDARY: Pattern = Pattern::new(concat!(
        r"^(?:\w{3}\s+[0-9]{1,2}\s[0-9]{2}:[0-9]{2}:[0-9]{2}",
        r"|(?:<[0-9]{1,3}>1\s)?[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{6}[+-][0-9]{2}:[0-9]{2}\s)",
    ));
    // Long commands of sudo are split.
    let mut command: Option<EventData> = None;
    log.lines(patterns, |log, _, line| {
        let start = line.offset + line.locations.get(0)?.1 - line.get("_body")?.len();
        let message = log.extend(start, &BOUNDARY);
        let reporter = line.get("reporter")?;
        if reporter == "sudo" {
            static CONTINUED: Pattern =
                Pattern::new(r"^ (?P<username>[!-~&&[^:]]+) : \(command\x20continued\) (?P<command_line>.*)\z");
            let text = |event: &EventData, name| event.get(name).and_then(Value::as_str).unwrap_or("").to_owned();
            if let Some((part, command)) = capture(&CONTINUED, message, "").zip(command.as_mut()) {
                if text(&part, "username") == text(command, "username") {
                    let line = format!("{} {}", text(command, "command_line"), text(&part, "command_line"));
                    command.set("command_line", line);
                    return Some(());
                }
            }
        }
        let mut time = log.time(line)?;
        if line.compiled.time[0].is_none() {
            time = time.local();
        }
        let mut event = parse_message(reporter, message).unwrap_or_else(|| EventData::new("syslog:line"));
        for (name, value) in line.event("syslog:line").fields {
            event.set(name, value);
        }
        if let Some(priority) = line.get("_priority").and_then(|priority| priority.parse::<usize>().ok()) {
            event.set("facility", FACILITIES.get(priority >> 3).copied()).set("severity", SEVERITIES[priority & 7]);
        }
        event.set("last_written_time", time).set("message_body", message);
        if let Some(command) = command.take() {
            log.emit(command);
        }
        if event.data_type == "syslog:sudo:command" {
            command = Some(event);
        } else {
            log.emit(event);
        }
        Some(())
    });
    if let Some(command) = command {
        log.emit(command);
    }
}

/// Creates an event if the expression matches the message.
fn capture(pattern: &Pattern, message: &str, data_type: &'static str) -> Option<EventData> {
    let compiled = pattern.get();
    let mut locations = compiled.regex.capture_locations();
    compiled.regex.captures_read(&mut locations, message)?;
    Some(Match { text: message, compiled, locations: &locations, offset: 0, rest: "" }.event(data_type))
}

fn parse_message(reporter: &str, message: &str) -> Option<EventData> {
    match reporter {
        "CRON" | "CROND" | "cron" | "crond" | "crontab" => {
            static TASK_END: Pattern =
                Pattern::new(r"^ \( (?P<username>[^)]+)\) CMDEND \( (?P<command>(?s:.*?))\)\s*\z");
            static TASK_RUN: Pattern = Pattern::new(r"^ \( (?P<username>[^)]+)\) CMD \( (?P<command>(?s:.*?))\)\s*\z");
            static ENTRY: Pattern = Pattern::new(
                r"^ \((?P<username>[^)]+)\)\x20(?P<event_type>.+?)\x20\((?P<detail>.*)\)(?::\x20.+)?\n?\z",
            );
            let event = capture(&TASK_END, message, "syslog:cron:task_end")
                .or_else(|| capture(&TASK_RUN, message, "syslog:cron:task_run"));
            event.or_else(|| {
                let mut event = capture(&ENTRY, message, "syslog:cron:entry")?;
                event.fields.retain(|(name, value)| *name != "username" || value.as_str() != Some("CRON"));
                Some(event)
            })
        }
        "anacron" => {
            static JOB: Pattern = Pattern::new(concat!(
                r"^ Job\x20`(?P<job_identifier>[^']+)'\x20(?:started|terminated",
                r"(?:\x20\(exit\x20status:\x20(?P<exit_status.i>[0-9]+)\)|\x20due\x20to\x20signal\x20[0-9]+|\x20abnormally)?",
                r"(?:\x20\(produced\x20output\))?)\n?\z",
            ));
            if message.trim_end().ends_with(" started") {
                return capture(&JOB, message, "syslog:anacron:job_start");
            }
            let mut event = capture(&JOB, message, "syslog:anacron:job_end")?;
            let is_failed = message.contains("' terminated due to signal") || message.contains("' terminated abnormally");
            if event.get("exit_status").is_none() && !is_failed {
                event.set("exit_status", 0);
            }
            Some(event)
        }
        "run-parts" => {
            static START: Pattern =
                Pattern::new(r"^ \( (?P<directory>[^)]+)\) starting\b (?P<script_name>.+)\s*\z");
            static END: Pattern = Pattern::new(r"^ \( (?P<directory>[^)]+)\) finished\b (?P<script_name>.+)\s*\z");
            capture(&START, message, "syslog:run_parts:script_start")
                .or_else(|| capture(&END, message, "syslog:run_parts:script_end"))
        }
        "sshd" | "sshd-session" => parse_ssh_message(message),
        "sudo" => {
            static COMMAND: Pattern = Pattern::new(concat!(
                r"^ (?P<username>[!-~&&[^:]]+) :(?: TTY= (?P<terminal>[^;]+?)\x20;)? PWD= (?P<working_directory>[^;]+?)\x20; ",
                r"USER= (?P<account>[^;]+?)\x20;(?: GROUP= (?P<group_name>[^;]+?)\x20;)? COMMAND= (?P<command_line>.*)\s*\z",
            ));
            capture(&COMMAND, message, "syslog:sudo:command")
        }
        _ => None,
    }
}

macro_rules! address {
    () => {
        r"(?P<ip_address><ip>(?:%[A-Za-z0-9_.\-]+)?) port (?P<port>[0-9]{1,5})"
    };
}

fn parse_ssh_message(message: &str) -> Option<EventData> {
    static CLOSED: Pattern = Pattern::new(concat!(
        r"^ (?:Connection\x20closed\x20by|Connection\x20reset\x20by|Disconnected\x20from|Timeout,\x20client\x20not\x20responding\x20from)",
        r"(?: (?:(?:authenticating |invalid )?user)\s+(?P<username.s>.*?))? ",
        address!(),
        r"(?: \[preauth\])?\s*\z",
    ));
    static READ_ERROR: Pattern =
        Pattern::new(concat!(r"^ Read\x20error\x20from\x20remote\x20host ", address!(), r" : .+\s*\z"));
    static TIMEOUT: Pattern = Pattern::new(
        r"^ Timeout\x20before\x20authentication\x20for\x20connection\x20from (?P<ip_address><ip>) to <ip> ,\x20pid\x20= [0-9]+\s*\z",
    );
    static FAILED: Pattern = Pattern::new(concat!(
        r"^ Failed (?P<authentication_method>password|publickey)\b for (?:invalid\x20user )?(?P<username.s>.*?)from ",
        address!(),
        r"(?: (?P<protocol>ssh2))?\s*\z",
    ));
    static INVALID_USER: Pattern =
        Pattern::new(concat!(r"^ Invalid\x20user (?P<username.s>.*?)from ", address!(), r"\s*\z"));
    static LOGIN: Pattern = Pattern::new(concat!(
        r"^ Accepted (?P<authentication_method>password|publickey)\b for (?P<username.s>.*?)from ",
        address!(),
        r" (?P<protocol>ssh2)(?: : (?P<fingerprint>[A-Za-z0-9\-]+\x20(?:[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})+|[A-Za-z0-9]+:[A-Za-z0-9+/=]+)))?\s*\z",
    ));
    static OPENED: Pattern = Pattern::new(concat!(r"^ Connection\x20from ", address!(), r"\s*\z"));
    static DISCONNECT: Pattern = Pattern::new(concat!(
        r"^ (?:error: )?Received\x20disconnect\x20from ",
        address!(),
        r" : (?P<disconnect_reason_code.i>[0-9]+) : (?P<disconnect_reason>.*?)(?: \[preauth\])?\s*\z",
    ));
    if let Some(mut event) = capture(&CLOSED, message, "syslog:ssh:closed_connection") {
        if event.get("username").is_some() {
            let user = message.split_once(" by ").or(message.split_once(" from ")).map_or("", |(_, user)| user.trim_start());
            event.set("is_authenticated", user.starts_with("user")).set("is_invalid_user", user.starts_with("invalid"));
        }
        return Some(event);
    }
    if let Some(mut event) = capture(&FAILED, message, "syslog:ssh:failed_connection") {
        let user = message.split_once(" for ").map_or("", |(_, user)| user.trim_start());
        event.set("is_invalid_user", user.starts_with("invalid user"));
        return Some(event);
    }
    [
        (&READ_ERROR, "syslog:ssh:closed_connection"),
        (&TIMEOUT, "syslog:ssh:closed_connection"),
        (&INVALID_USER, "syslog:ssh:invalid_user"),
        (&LOGIN, "syslog:ssh:login"),
        (&OPENED, "syslog:ssh:opened_connection"),
        (&DISCONNECT, "syslog:ssh:received_disconnect"),
    ]
    .into_iter()
    .find_map(|(pattern, data_type)| capture(pattern, message, data_type))
}
