//! Access logs of web servers and load balancers.

use super::windows::parse_columns;
use super::{Encoding, Log, Match, Pattern, Plugin};
use crate::datetime::{parse_iso8601, Dt};
use crate::value::Value;

pub(super) static PLUGINS: [Plugin; 8] = [
    Plugin {
        name: "apache_error",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[APACHE_ERROR],
        parse: |log| {
            static LINE: Pattern = Pattern::new(APACHE_ERROR);
            log.lines(&[&LINE], |log, _, line| {
                let time = log.time(line)?.local();
                log.emit(line.event("apache:error_log:entry").with("recorded_time", time));
                Some(())
            });
        },
    },
    Plugin {
        name: "aws_elb_access",
        encoding: Encoding::Utf8,
        literals: &[],
        verify: &[ELB_APPLICATION, ELB_CLASSIC, ELB_NETWORK],
        parse: parse_elb,
    },
    Plugin {
        name: "bitbucket_access",
        encoding: Encoding::Utf8,
        literals: &[" | grpc | ", " | http | ", " | https | ", " | ssh | "],
        verify: &[BITBUCKET_GRPC, BITBUCKET_HTTP],
        parse: parse_bitbucket,
    },
    Plugin {
        name: "winhttp_api_error",
        encoding: Encoding::Utf8,
        literals: &["#Software: Microsoft HTTP API "],
        verify: &[r"(?:#(?:Date|Fields|Version):\x20.*<eol> )*#Software:\x20Microsoft\x20HTTP\x20API\x20.*<eol>"],
        parse: |log| {
            const COLUMNS: [(&str, &str); 18] = [
                ("c-ip", "source_ip"),
                ("c-port", "source_port.i"),
                ("cs-method", "http_method"),
                ("cs-uri", "requested_uri"),
                ("cs-version", "protocol_version"),
                ("date", "date"),
                ("extended-fault-code", "extended_fault_code"),
                ("fault-code", "fault_code"),
                ("s-ip", "destination_ip"),
                ("s-port", "destination_port.i"),
                ("s-queuename", "queue_name"),
                ("s-reason", "reason"),
                ("s-siteid", "site_identifier.i"),
                ("sc-status", "http_status.i"),
                ("streamid", "stream_identifier"),
                ("streamid_ex", "extended_stream_identifier"),
                ("time", "time"),
                ("transport", "transport"),
            ];
            let default = "date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename";
            parse_columns(log, "windows:httperr_log:entry", &COLUMNS, default, true);
        },
    },
    Plugin {
        name: "winiis",
        encoding: Encoding::Utf8,
        literals: &["#Software: Microsoft Internet Information Services "],
        verify: &[r"(?:#(?:Date|Fields|Version):\x20.*<eol> )*#Software:\x20Microsoft\x20Internet\x20Information\x20Services\x20[0-9]+.[0-9]+<eol>"],
        parse: |log| {
            const COLUMNS: [(&str, &str); 23] = [
                ("c-ip", "source_ip"),
                ("cs(Cookie)", "cs_cookie"),
                ("cs(Referer)", "cs_referrer"),
                ("cs(Referrer)", "cs_referrer"),
                ("cs(User-Agent)", "user_agent"),
                ("cs-bytes", "received_bytes.i"),
                ("cs-host", "cs_host"),
                ("cs-method", "http_method"),
                ("cs-uri-query", "cs_uri_query"),
                ("cs-uri-stem", "requested_uri_stem"),
                ("cs-username", "cs_username"),
                ("cs-version", "protocol_version"),
                ("date", "date"),
                ("s-computername", "s_computername"),
                ("s-ip", "dest_ip"),
                ("s-port", "dest_port.i"),
                ("s-sitename", "s_sitename"),
                ("sc-bytes", "sent_bytes.i"),
                ("sc-status", "http_status.i"),
                ("sc-substatus", "sc_substatus.i"),
                ("sc-win32-status", "sc_win32_status.i"),
                ("time", "time"),
                ("time-taken", "time_taken.i"),
            ];
            let default = "date time s-sitename s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status";
            parse_columns(log, "iis:log:line", &COLUMNS, default, false);
        },
    },
    Plugin {
        name: "apache_access",
        encoding: Encoding::Windows1252,
        literals: &[
            "\"CONNECT ", "\"DELETE ", "\"GET ", "\"HEAD ", " HTTP/", "\"OPTIONS ", "\"PATCH ", "\"POST ", "\"PUT ", "\"TRACE ",
        ],
        verify: &[
            concat!(
                r"(?:[A-Za-z0-9\-.]+ : [0-9]+ )?<ip> [A-Za-z0-9\-]+ [A-Za-z0-9@.\-]+ \[[^\]\n]*\] ",
                r#"" (?:(?:CONNECT|DELETE|GET|HEAD|OPTIONS|PATCH|POST|PUT|TRACE)\s+\S* HTTP/[0-9.]+|-) " [0-9]+ (?:-|[0-9])"#,
            ),
        ],
        parse: parse_apache_access,
    },
    Plugin {
        name: "confluence_access",
        encoding: Encoding::Windows1252,
        literals: &HTTP_METHODS,
        verify: &[ATLASSIAN_ACCESS],
        parse: |log| parse_atlassian_access(log, "confluence:access"),
    },
    Plugin {
        name: "jira_access",
        encoding: Encoding::Windows1252,
        literals: &HTTP_METHODS,
        verify: &[ATLASSIAN_ACCESS],
        parse: |log| parse_atlassian_access(log, "jira:access"),
    },
];

const HTTP_METHODS: [&str; 10] = [
    " CONNECT ", " DELETE ", " GET ", " HEAD ", " HTTP/", " OPTIONS ", " PATCH ", " POST ", " PUT ", " TRACE ",
];

const APACHE_ERROR: &str = concat!(
    r"\[ [A-Za-z]{3} (?P<M>[A-Za-z]{3}) (?P<D>[0-9]{2}) <hms>\.(?P<f>[0-9]{6}) (?P<Y>[0-9]{4}) \] ",
    r"\[ (?P<module>[A-Za-z0-9_]+)? : (?P<level>emerg|alert|crit|error|warn|notice|info|debug|trace[1-8]) \] ",
    r"\[pid (?P<process_identifier.i>[0-9]+)(?: :tid (?P<thread_identifier.i>[0-9]+))? \]",
    r"(?: \[client (?P<client_address>[!-~&&[^\]]]+) \])?(?P<message_body.s>.*)<eol>",
);

fn parse_apache_access(log: &mut Log) {
    static LINE: Pattern = Pattern::new(concat!(
        r"(?:(?P<server_name>[A-Za-z0-9\-.]+) : (?P<port_number.i>[0-9]+) )?(?P<ip_address><ip>) ",
        r"(?P<remote_name.d>[A-Za-z0-9]+|-) (?P<username.d>[A-Za-z0-9@.]+|-) ",
        r"\[ (?P<D>[0-9]{2}) / (?P<M>[A-Za-z]{3}) / (?P<Y>[0-9]{4}) : <hms> (?P<z>[+-][0-9]{4}) \] ",
        r#"" (?:(?P<_request>[A-Za-z0-9!#$%&'*+\-.^_`|~]+ \S* HTTP/[0-9.]+)|-) " "#,
        r#"(?P<http_response_code.i>[0-9]+) (?P<http_response_bytes.n>-|[0-9]+)"#,
        r#"(?: "(?P<http_request_referer.d>(?:[^"\\\n]|\\.)*)" "(?P<http_request_user_agent>(?:[^"\\\n]|\\.)*)")?<eol>"#,
    ));
    const WEBDAV_METHODS: [&str; 7] = ["COPY", "LOCK", "MKCOL", "MOVE", "PROPFIND", "PROPPATCH", "UNLOCK"];
    log.lines(&[&LINE], |log, _, line| {
        let time = log.time(line)?;
        let request: Option<Vec<&str>> = line.get("_request").map(|request| request.split_whitespace().collect());
        let event = line.event("apache:access_log:entry");
        log.emit(
            event
                .with("http_request", request.as_ref().map(|request| request.join(" ")))
                .with("is_webdav", request.map(|request| WEBDAV_METHODS.contains(&request[0])))
                .with("recorded_time", time),
        );
        Some(())
    });
}

const ATLASSIAN_ACCESS: &str = concat!(
    r"\[ (?P<D>[0-9]{2}) / (?P<M>[A-Za-z]{3}) / (?P<Y>[0-9]{4}) : <hms> (?P<z>[+-][0-9]{4}) \] ",
    r"(?:(?P<forwarded_for><ip>)\s+)?(?P<username>[A-Za-z0-9@.]+|-)\s+(?P<thread_name>[A-Za-z0-9\-]+)\s+",
    r"(?P<remote_name><ip>|[A-Za-z0-9\-.]+)\s+(?P<http_request_method>CONNECT|DELETE|GET|HEAD|OPTIONS|PATCH|POST|PUT|TRACE)\s+",
    r"(?P<http_request_uri>[A-Za-z0-9/\-_.?=%&:+<>#~\[\]]+)\s+(?P<http_version>[A-Za-z0-9/.]+)\s+(?P<http_response_code.i>[0-9]+)\s+",
    r"(?P<process_duration.i>[0-9]+) ms (?P<http_response_bytes.n>-|[0-9]+)\s+",
    r"(?P<http_request_referer>[A-Za-z0-9/\-_.?=%&:+<>#~\[\]]+)(?P<http_request_user_agent.s>.*)<eol>",
);

fn parse_atlassian_access(log: &mut Log, data_type: &'static str) {
    static LINE: Pattern = Pattern::new(ATLASSIAN_ACCESS);
    log.lines(&[&LINE], |log, _, line| {
        let time = log.time(line)?;
        log.emit(line.event(data_type).with("recorded_time", time));
        Some(())
    });
}

const BITBUCKET_GRPC: &str = concat!(
    r"(?P<remote_address>[A-Za-z0-9.:,]+) \| (?P<protocol>grpc) \| (?P<request_identifier.d>[A-Za-z0-9@*\-_]+) \| ",
    r"(?P<mesh_execution_identifier.d>[A-Za-z0-9@*\-_]+) \| (?P<username.d>[A-Za-z0-9\-_./]+) \| <ymd> <hms> , (?P<f>[0-9]{3}) \| ",
    r#"" (?P<http_request_uri>[^"]*)" \| - \| (?P<http_response_code.nd>-|[0-9]+) \| (?P<http_response_bytes_read.nd>-|[0-9]+) \| "#,
    r"(?P<http_response_bytes_written.nd>-|[0-9]+) \| (?:-|[0-9]+) \| (?:-|[0-9]+) \| (?:-|[0-9]+) \| ",
    r"(?P<session_identifier.d>[A-Za-z0-9\-_]+) \|<eol>",
);
const BITBUCKET_HTTP: &str = concat!(
    r"(?P<remote_address>[A-Za-z0-9.:,]+) \| (?P<protocol>[A-Za-z0-9]+) \| (?P<request_identifier.d>[A-Za-z0-9@*\-_]+) \| ",
    r"(?P<username.d>[A-Za-z0-9\-_./]+) \| <ymd> <hms> , (?P<f>[0-9]{3}) \| ",
    r#"" (?P<_request>[^"]*)" \| "[^"]*" " (?P<http_request_user_agent.s>[^"]*)" \| (?P<http_response_code.nd>-|[0-9]+) \| "#,
    r"(?P<http_response_bytes_read.nd>-|[0-9]+) \| (?P<http_response_bytes_written.nd>-|[0-9]+) \| (?P<labels.sd>[^|]*)\| ",
    r"(?P<request_time.nd>-|[0-9]+) \| (?P<session_identifier.d>[A-Za-z0-9\-_]+) \|<eol>",
);

fn parse_bitbucket(log: &mut Log) {
    static GRPC: Pattern = Pattern::new(BITBUCKET_GRPC);
    static HTTP: Pattern = Pattern::new(BITBUCKET_HTTP);
    const METHODS: [&str; 9] = ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"];
    log.lines(&[&GRPC, &HTTP], |log, _, line| {
        let time = log.time(line)?.local();
        let mut event = line.event("atlassian:bitbucket:access").with("recorded_time", time);
        if let Some(request) = line.get("_request") {
            let values: Vec<&str> = request.split_whitespace().collect();
            match values.as_slice() {
                [method, uri, version] if METHODS.contains(method) => {
                    event.set("http_request_method", *method).set("http_request_uri", *uri).set("http_version", *version);
                }
                ["SSH", "-", uri, path @ ..] if !path.is_empty() => {
                    let path = path.join(" ");
                    let path = path.trim_matches('\'');
                    event.set("http_request_method", "SSH").set("http_request_uri", *uri).set("ssh_repository_path", path);
                }
                _ => {
                    event.set("http_request_uri", request);
                }
            }
        }
        log.emit(event);
        Some(())
    });
}

macro_rules! elb_addresses {
    () => {
        concat!(
            r#"(?:(?P<source_ip_address><ip>) : (?P<source_port.n>[0-9]+|"-"|-)|"-"|-)\s+"#,
            r#"(?:(?P<destination_ip_address><ip>) : (?P<destination_port.n>[0-9]+|"-"|-)|"-"|-)\s+"#,
        )
    };
}

macro_rules! elb_request {
    () => {
        concat!(
            r"(?P<request_processing_duration>[0-9.]+|-1)\s+(?P<destination_processing_duration>[0-9.]+|-1)\s+",
            r#"(?P<response_processing_duration>[0-9.]+|-1)\s+(?P<elb_status_code.nd>[0-9]+|"-"|-)\s+"#,
            r#"(?P<destination_status_code.nd>[0-9]+|"-"|-)\s+(?P<received_bytes.n>-?[0-9]+|"-"|-)\s+(?P<sent_bytes.n>-?[0-9]+|"-"|-)\s+"#,
            r#""(?P<request>(?:[^"\\\n]|""|\\.)*)" "(?P<user_agent.d>(?:[^"\\\n]|""|\\.)*)" "#,
            r"(?P<ssl_cipher.d>[!-~]+)\s+(?P<ssl_protocol.d>[!-~]+)",
        )
    };
}

const ELB_APPLICATION: &str = concat!(
    r"(?P<request_type>[!-~]+)\s+(?P<response_time.t>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{6}Z) (?P<resource_identifier>[!-~]+)\s+",
    elb_addresses!(),
    elb_request!(),
    r#"\s+(?P<destination_group_arn>[!-~]+) "(?P<trace_identifier>[^"\n]*)" "(?P<domain_name>[^"\n]*)" "(?P<chosen_cert_arn>[^"\n]*)" "#,
    r#"(?P<matched_rule_priority.n>-?[0-9]+|"-"|-)\s+(?P<request_time.t>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{6}Z) "#,
    r#""(?P<actions_executed>[^"\n]*)" "(?P<redirect_url.d>[^"\n]*)" "(?P<error_reason.d>[^"\n]*)" "(?P<_destination_list>[^"\n]*)" "#,
    r#""(?P<destination_status_code_list>[^"\n]*)" "(?P<classification.d>[^"\n]*)" "(?P<classification_reason.d>[^"\n]*)"<eol>"#,
);
const ELB_CLASSIC: &str = concat!(
    r"(?P<response_time.t>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{6}Z) (?P<resource_identifier>[!-~]+)\s+",
    elb_addresses!(),
    elb_request!(),
    "<eol>",
);
const ELB_NETWORK: &str = concat!(
    r"(?P<request_type>[!-~]+)\s+(?P<version>[!-~]+)\s+(?P<_time>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}) (?P<resource_identifier>[!-~]+)\s+",
    r"(?P<listener>[!-~]+)\s+",
    elb_addresses!(),
    r#"(?P<connection_duration.n>[0-9]+|"-"|-)\s+(?P<handshake_duration.n>[0-9]+|"-"|-)\s+(?P<received_bytes.n>[0-9]+|"-"|-)\s+"#,
    r#"(?P<sent_bytes.n>[0-9]+|"-"|-)\s+(?P<incoming_tls_alert.d>[!-~]+)\s+(?P<chosen_cert_arn>[!-~]+)\s+(?P<chosen_cert_serial.d>[!-~]+)\s+"#,
    r"(?P<tls_cipher>[!-~]+)\s+(?P<tls_protocol_version>[!-~]+)\s+(?P<tls_named_group.d>[!-~]+)\s+(?P<domain_name>[!-~]+)\s+",
    r"(?P<alpn_front_end_protocol>[!-~]+)\s+(?P<alpn_back_end_protocol>[!-~]+)\s+",
    r#"(?:"(?P<alpn_client_preference_list>[^"\n]*)"|-)<eol>"#,
);

fn parse_elb(log: &mut Log) {
    static APPLICATION: Pattern = Pattern::new(ELB_APPLICATION);
    static CLASSIC: Pattern = Pattern::new(ELB_CLASSIC);
    static NETWORK: Pattern = Pattern::new(ELB_NETWORK);
    log.lines(&[&APPLICATION, &CLASSIC, &NETWORK], |log, _, line: &Match| {
        let mut event = line.event("aws:elb:access");
        if let Some(time) = line.get("_time") {
            event.set("response_time", parse_iso8601(time, "s").map(Dt::local));
        }
        if let Some(list) = line.get("_destination_list") {
            let list: Vec<String> = list.split_whitespace().map(str::to_owned).collect();
            event.set("destination_list", if list.is_empty() { Value::from("") } else { list.into() });
        }
        log.emit(event);
        Some(())
    });
}
