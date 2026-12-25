//! Contents of well-known browser cookies.

use crate::bytes::Bytes;
use crate::datetime::Dt;
use crate::engine::Ctx;
use crate::value::{EventData, Value};

/// Decodes %xx escapes.
pub fn unquote(text: &str) -> String {
    let data = text.as_bytes();
    let mut out = Vec::with_capacity(data.len());
    let mut index = 0;
    while index < data.len() {
        let escaped = data.at(index, 3).ok().filter(|d| d[0] == b'%');
        let escaped = escaped.and_then(|d| std::str::from_utf8(&d[1..]).ok());
        match escaped.and_then(|digits| u8::from_str_radix(digits, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                index += 3;
            }
            None => {
                out.push(data[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses the cookies of Google Analytics; `chain` is the parser of the browser.
pub fn parse(ctx: &Ctx, chain: &str, name: &str, data: &str, url: &str) {
    let (plugin, data_type, fields) = match name {
        "__utma" => ("google_analytics_utma", "cookie:google:analytics:utma", data.split('.').collect()),
        "__utmb" => ("google_analytics_utmb", "cookie:google:analytics:utmb", data.split('.').collect()),
        "__utmt" => ("google_analytics_utmt", "cookie:google:analytics:utmt", data.split('.').collect()),
        "__utmz" => ("google_analytics_utmz", "cookie:google:analytics:utmz", data.splitn(5, '.').collect::<Vec<_>>()),
        _ => return,
    };
    let chain = format!("{}/{}", chain, plugin);
    let integer = |text: &str| text.trim().parse::<i64>().ok();
    let seconds = |text: &str| integer(text).map(Dt::posix);
    let short_time = |text: &str| integer(text).map(|t| Dt::posix_us(t.div_euclid(10)));

    let mut event = EventData::new(data_type).with("cookie_name", name).with("url", url);
    match (name, fields.as_slice()) {
        ("__utma", [time]) => {
            event.set("visited_times", short_time(time).map(|t| vec![t]));
        }
        ("__utma", [domain_hash, visitor, first, previous, last, sessions]) => {
            let times: Vec<Dt> = [first, previous, last].into_iter().filter_map(|t| seconds(t)).collect();
            event
                .set("domain_hash", *domain_hash)
                .set("visitor_identifier", *visitor)
                .set("visited_times", (!times.is_empty()).then_some(times))
                .set("sessions", integer(sessions));
        }
        ("__utmb", [domain_hash, pages, kind, time]) => {
            let time = match *kind {
                "8" | "9" => integer(time).map(Dt::posix_ms),
                _ => seconds(time),
            };
            event
                .set("domain_hash", *domain_hash)
                .set("pages_viewed", integer(pages))
                .set("last_visited_time", time);
        }
        ("__utmb" | "__utmt", [time]) => {
            event.set("last_visited_time", short_time(time));
        }
        ("__utmz", [time]) => {
            event.set("last_visited_time", short_time(time)).set("cookie_values", Value::List(Vec::new()));
        }
        ("__utmz", [domain_hash, time, sessions, sources, variables]) => {
            let mut values: Vec<(&str, String)> = Vec::new();
            for variable in variables.split('|') {
                let (key, value) = variable.split_once('=').unwrap_or((variable, ""));
                values.retain(|(name, _)| *name != key);
                values.push((key, unquote(value)));
            }
            values.sort();
            let values = values.into_iter().map(|(key, value)| Value::List(vec![key.into(), value.into()])).collect();
            event
                .set("domain_hash", *domain_hash)
                .set("last_visited_time", seconds(time))
                .set("sessions", integer(sessions))
                .set("sources", integer(sources))
                .set("cookie_values", Value::List(values));
        }
        _ => {
            ctx.warn(&chain, format!("unsupported number of fields: {} in cookie: {}", fields.len(), data));
            return;
        }
    }
    ctx.emit(&chain, event);
}
