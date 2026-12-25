//! Functions of the SQLite plugins for values that cannot be mapped directly.

use base64::Engine;
use serde_json::Value as Json;

use super::cookies;
use super::sqlite::{Database, Row};

use crate::datetime::{parse_iso8601, Dt, Kind};
use crate::engine::{Error, Result};
use crate::plist::Plist;
use crate::value::{json_to_py_string, EventData, Value};

/// Completes and produces the event of a row.
pub type Hook = fn(&Database, &Row, EventData) -> Result<()>;

pub fn hook(name: &str) -> Hook {
    match name {
        "android_airtag" => android_airtag,
        "android_webview_cookie" => android_webview_cookie,
        "chrome_cookie" => chrome_cookie,
        "chrome_visit" => chrome_visit,
        "end_time" => end_time,
        "firefox_bookmark_folder" => firefox_bookmark_folder,
        "firefox_cookie" => firefox_cookie,
        "firefox_download" => firefox_download,
        "firefox_visit" => firefox_visit,
        "google_drive_cloud_entry" => google_drive_cloud_entry,
        "google_drive_local_entry" => google_drive_local_entry,
        "imessage" => imessage,
        "instagram_message" => instagram_message,
        "instagram_thread" => instagram_thread,
        "ios_health_sample" => ios_health_sample,
        "ios_health_source_device" => ios_health_source_device,
        "mac_document_version" => mac_document_version,
        "mac_knowledgec" => mac_knowledgec,
        "mac_note" => mac_note,
        "mac_notification" => mac_notification,
        "mackeeper" => mackeeper,
        "skype_call" => skype_call,
        "skype_chat" => skype_chat,
        "skype_file_transfer" => skype_file_transfer,
        "skype_sms" => skype_sms,
        "tango_contact" => tango_contact,
        "windows_event_transcript" => windows_event_transcript,
        "windows_notification" => windows_notification,
        "windows_timeline_generic" => windows_timeline_generic,
        "windows_timeline_user_engaged" => windows_timeline_user_engaged,
        _ => panic!("unsupported hook: {}", name),
    }
}

fn parse_json(data: &[u8]) -> Result<Json> {
    serde_json::from_slice(data).map_err(|e| Error::Failure(e.to_string()))
}

fn non_empty(text: &str) -> Option<&str> {
    Some(text).filter(|t| !t.is_empty())
}

fn android_airtag(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    for (name, column) in [("first_discovery_time", "firstDiscovery"), ("last_seen_time", "lastSeen")] {
        if row.get(column).is_none() {
            continue;
        }
        let time = parse_iso8601(row.text(column), "ms");
        event.corrupted |= time.is_none();
        event.set(name, time);
    }
    database.emit(event);
    Ok(())
}

fn end_time(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    if let (Some(date), Some(duration)) = (row.integer("date"), row.integer("duration")) {
        event.set("end_time", Dt::java(date + duration * 1000));
    }
    database.emit(event);
    Ok(())
}

/// Completes the event of a cookie and parses its contents.
fn cookie(database: &Database, row: &Row, mut event: EventData, host: &str, is_secure: bool) {
    let host = host.strip_prefix('.').unwrap_or(host);
    let url = format!("{}://{}{}", if is_secure { "https" } else { "http" }, host, row.text("path"));
    event
        .set("cookie_name", row.get("name").clone())
        .set("data", row.get("value").clone())
        .set("hostname", host)
        .set("path", row.get("path").clone())
        .set("secure", is_secure)
        .set("url", &url);
    database.emit(event);
    if let Some(data) = row.get("value").as_str() {
        cookies::parse(database.ctx, &database.chain, row.text("name"), data, &url);
    }
}

fn android_webview_cookie(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let expiration_time = row.integer("expires").filter(|t| *t != 0);
    event.set("expiration_time", expiration_time.map_or_else(|| Dt::semantic("Infinity"), Dt::java));
    cookie(database, row, event, row.text("domain"), row.integer("secure") != Some(0));
    Ok(())
}

fn chrome_cookie(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    event
        .set("httponly", row.get("httponly").truthy())
        .set("persistent", row.get("persistent").truthy());
    cookie(database, row, event, row.text("host_key"), row.get("secure").truthy());
    Ok(())
}

fn firefox_cookie(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    event.set("httponly", row.get("isHttpOnly").truthy());
    cookie(database, row, event, row.text("host"), row.get("isSecure").truthy());
    Ok(())
}

fn chrome_visit(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let urls = database.lookup(
        "SELECT visits.id AS id, urls.url, urls.title FROM visits, urls WHERE urls.id = visits.url",
    );
    let from_visit = row.integer("from_visit").filter(|id| *id != 0).and_then(|id| urls.get(&id.to_string()));
    let from_visit = match from_visit.map(Vec::as_slice) {
        Some([url, title]) if url.truthy() => format!("{} ({})", url.to_py_string(), title.to_py_string()),
        _ => String::new(),
    };
    let visit_source = row.integer("visit_id").filter(|id| *id != 0).and_then(|id| {
        let sources = database.lookup("SELECT id, source FROM visit_source");
        sources.get(&id.to_string()).map(|source| source[0].clone())
    });
    event
        .set("from_visit", from_visit)
        .set("page_transition_type", row.integer("transition").map(|t| t & 0xff))
        .set("url_hidden", row.get("hidden").truthy())
        .set("visit_source", visit_source);
    database.emit(event);
    Ok(())
}

fn firefox_download(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let content = parse_json(row.bytes("content"))?;
    let size = content.get("fileSize").map_or(Value::Int(0), Value::from);
    event
        .set("deleted", content.get("deleted").map(Value::from))
        .set("download_state", content.get("state").map(Value::from))
        .set("end_time", content.get("endTime").and_then(Json::as_i64).map(Dt::posix_ms))
        .set("received_bytes", size.clone())
        .set("total_bytes", size);
    database.emit(event);
    Ok(())
}

fn reverse_hostname(name: &str) -> String {
    if name.chars().count() <= 1 {
        return name.to_owned();
    }
    name.strip_suffix('.').unwrap_or(name).chars().rev().collect()
}

fn firefox_visit(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    if let Some(id) = row.integer("from_visit") {
        let urls = database.lookup(
            "SELECT h.id AS id, p.url, p.rev_host FROM moz_places p, moz_historyvisits h WHERE p.id = h.place_id",
        );
        let from_visit = match urls.get(&id.to_string()).map(Vec::as_slice) {
            Some([url, host]) if url.truthy() => {
                format!("{} ({})", url.to_py_string(), reverse_hostname(host.as_str().unwrap_or("")))
            }
            _ => String::new(),
        };
        event.set("from_visit", from_visit);
    }
    event.set("hostname", reverse_hostname(row.text("rev_host")));
    database.emit(event);
    Ok(())
}

fn firefox_bookmark_folder(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    event.set("title", non_empty(row.text("title")).unwrap_or("N/A"));
    database.emit(event);
    Ok(())
}

/// Follows the parents of an entry and returns the names, starting with the entry itself.
fn path_segments(database: &Database, sql: &str, id: &str) -> Vec<String> {
    let entries = database.lookup(sql);
    let mut segments = Vec::new();
    let mut id = id.to_owned();
    // The number of segments is limited since a corrupted database can contain a loop.
    while let Some([parent, name]) = entries.get(&id).map(Vec::as_slice) {
        if !name.truthy() || segments.len() > entries.len() {
            break;
        }
        segments.push(name.to_py_string());
        id = parent.to_py_string();
    }
    segments.reverse();
    segments
}

fn google_drive_cloud_entry(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let sql = "SELECT cloud_entry.resource_id, cloud_relations.parent_resource_id AS parent, cloud_entry.filename \
               FROM cloud_entry, cloud_relations WHERE cloud_entry.doc_type = 0 AND \
               cloud_entry.resource_id = cloud_relations.child_resource_id";
    let mut segments = match row.text("parent_resource_id") {
        "folder:root" => Vec::new(),
        id => path_segments(database, sql, id),
    };
    segments.push(row.text("filename").to_owned());
    event
        .set("path", format!("/{}", segments.join("/")))
        .set("shared", row.get("shared").truthy());
    database.emit(event);
    Ok(())
}

fn google_drive_local_entry(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let sql = "SELECT local_relations.child_inode_number, local_relations.parent_inode_number, \
               local_entry.filename FROM local_relations, local_entry WHERE \
               local_relations.child_inode_number = local_entry.inode_number";
    let segments = path_segments(database, sql, &row.get("inode_number").to_py_string());
    event.set("path", format!("%local_sync_root%/{}", segments.join("/")));
    database.emit(event);
    Ok(())
}

fn imessage(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let properties =
        database.lookup("SELECT key, value FROM _SqliteDatabaseProperties WHERE key = '_ClientVersion'");
    let version = properties.get("_ClientVersion").map(|values| match &values[0] {
        Value::Str(text) => text.trim().parse::<i64>().ok().into(),
        value => value.clone(),
    });
    // Newer versions use nanoseconds instead of seconds.
    let time = |column| {
        row.integer(column).map(|time| match time {
            -1_000_000_000..=1_000_000_000 => Dt::int(Kind::Cocoa, time),
            _ => Dt::cocoa(time as f64 / 1e9).precision("1ns"),
        })
    };
    event
        .set("client_version", version)
        .set("creation_time", time("date"))
        .set("read_time", time("date_read"));
    database.emit(event);
    Ok(())
}

fn decode_archive(data: &[u8]) -> Result<Plist> {
    if !data.starts_with(b"bplist") {
        return Err(Error::Failure("not a binary plist".into()));
    }
    Ok(Plist::parse(data)?.decode_keyed_archive()?)
}

fn plist_id(value: Option<&Plist>) -> Option<String> {
    match value? {
        Plist::Text(text) => Some(text.clone()),
        Plist::Int(value) => Some(value.to_string()),
        _ => None,
    }
}

fn instagram_thread(database: &Database, row: &Row, _: EventData) -> Result<()> {
    if row.bytes("metadata").is_empty() {
        return Ok(());
    }
    let metadata = decode_archive(row.bytes("metadata"))?;
    let users = metadata.get("NSArray<IGUser *>*users").map_or(&[][..], Plist::array);
    for user in metadata.get("IGUser*inviter").into_iter().chain(users) {
        if let Some(id) = plist_id(user.get("pk")) {
            let name = user.text("fullName").and_then(non_empty).map(str::to_owned);
            database.usernames.borrow_mut().insert(id, name);
        }
    }
    Ok(())
}

fn instagram_message(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let archive = decode_archive(row.bytes("archive"))?;
    let content = archive.get("IGDirectPublishedMessageContent*content").unwrap_or(&Plist::Null);
    let metadata = archive.get("IGDirectPublishedMessageMetadata*metadata").unwrap_or(&Plist::Null);
    let activity = content.get("IGDirectThreadActivityAnnouncement*threadActivity").unwrap_or(&Plist::Null);
    let photo = content
        .get("IGDirectPublishedMessageMedia*media")
        .and_then(|media| media.get("IGDirectPublishedMessagePermanentMedia*permanentMedia"))
        .and_then(|media| media.get("IGPhoto*photo"))
        .unwrap_or(&Plist::Null);
    let sender = plist_id(metadata.get("NSString*senderPk"));
    let username = sender.as_ref().and_then(|id| database.usernames.borrow().get(id).cloned().flatten());
    let sent_time = match metadata.get("NSDate*serverTimestamp") {
        Some(Plist::Time(time)) => Some(time.clone()),
        _ => None,
    };
    event
        .set("message_body", content.text("NSString*string"))
        .set("sender_identifier", sender)
        .set("sent_time", sent_time)
        .set("shared_media_identifier", plist_id(photo.get("kIGPhotoMediaID")))
        .set("shared_media_url", photo.get("imageVersions").and_then(|v| v.array().first()?.text("url")))
        .set("username", username)
        .set("video_chat_call_identifier", activity.text("NSString*videoCallId"))
        .set("video_chat_title", activity.text("NSString*voipTitle"));
    database.emit(event);
    Ok(())
}

fn ios_health_sample(database: &Database, row: &Row, _: EventData) -> Result<()> {
    let value = |name| row.get(name).clone();
    // Metadata of the sample by key.
    let metadata = |key: &str| {
        let rows = database.lookup(
            "SELECT metadata_values.object_id || ' ' || metadata_keys.key, metadata_values.value_type, \
             metadata_values.string_value, metadata_values.numerical_value FROM metadata_values \
             JOIN metadata_keys ON metadata_keys.ROWID = metadata_values.key_id",
        );
        let key = format!("{} {}", value("sample_data_identifier").to_py_string(), key);
        rows.get(&key).map(|values| if values[0].as_i64() == Some(0) { values[1].clone() } else { values[2].clone() })
    };
    let duration = || Some(row.float("end_date")? - row.float("start_date")?);
    let quantity = value("quantity");
    let sample_type = row.integer("sample_type").unwrap_or(0);
    if quantity.is_none() && matches!(sample_type, 2 | 3 | 7 | 118) {
        return Ok(());
    }
    let mut event = match sample_type {
        2 => EventData::new("ios:health:height").with("height", quantity),
        3 => EventData::new("ios:health:weight").with("weight", quantity),
        5 if row.integer("object_type") != Some(2) => EventData::new("ios:health:heart_rate")
            .with("added_time", row.cocoa_time("creation_date"))
            .with("bpm", (row.float("quantity").unwrap_or(0.0) * 60.0) as i64)
            .with("context", metadata("_HKPrivateHeartRateContext"))
            .with("device_name", non_empty(row.text("device_name")).filter(|n| *n != "__NONE__"))
            .with("hardware", value("device_hardware"))
            .with("manufacturer", value("device_manufacturer"))
            .with("software_version", value("software_version"))
            .with("source_name", value("source_name"))
            .with("source_options", value("source_options"))
            .with("time_zone", value("tz_name")),
        7 => EventData::new("ios:health:steps")
            .with("device", value("origin_product_type"))
            .with("duration", duration())
            .with("number_of_steps", quantity),
        63 => EventData::new("ios:health:all_watch_sleep")
            .with("duration", duration())
            .with("sleep_state_code", value("category_value")),
        70 => EventData::new("ios:health:wrist_temperature")
            .with("algorithm_version", metadata("HKAlgorithmVersion"))
            .with("added_time", row.cocoa_time("creation_date"))
            .with("device_hardware", value("device_hardware"))
            .with("device_manufacturer", value("device_manufacturer"))
            .with("device_model", value("device_model"))
            .with("device_name", value("device_name"))
            .with("software_version", value("software_version"))
            .with("source_name", value("source_name"))
            .with("surface_temperature", metadata("_HKPrivateMetadataKeySkinSurfaceTemperature"))
            .with("wrist_temperature", quantity),
        118 => EventData::new("ios:health:resting_heart_rate")
            .with("added_time", row.cocoa_time("creation_date"))
            .with("hardware", value("source_product_type"))
            .with("resting_heart_rate", row.integer("quantity"))
            .with("source_name", value("source_name")),
        173 if metadata("_HKPrivateMetadataKeyHeadphoneAudioDataIsTransient").is_none() => {
            EventData::new("ios:health:headphone_audio_levels")
                .with("bundle_identifier", metadata("_HKPrivateMediaSourceBundleIdentifier"))
                .with("decibels", quantity)
                .with("device_local_identifier", value("device_local_identifier"))
                .with("device_manufacturer", value("device_manufacturer"))
                .with("device_model", value("device_model"))
                .with("device_name", value("device_name"))
        }
        _ => return Ok(()),
    };
    event.set("start_time", row.cocoa_time("start_date"));
    if !matches!(sample_type, 2 | 3) {
        event.set("end_time", row.cocoa_time("end_date"));
    }
    database.emit(event);
    Ok(())
}

fn ios_health_source_device(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    for (name, column) in [("device_name", "name"), ("local_identifier", "localIdentifier")] {
        if row.text(column) == "__NONE__" {
            event.set(name, Value::None);
        }
    }
    database.emit(event);
    Ok(())
}

fn mac_document_version(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let version_path = row.text("version_path");
    let user = version_path.split('/').nth(1).unwrap_or("");
    let is_user = !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit());
    event
        .set("path", row.text("path").rsplit_once('/').map_or("", |p| p.0))
        .set("user_sid", if is_user { user } else { "" })
        .set("version_path", format!("/.DocumentRevisions-V100/{}", version_path));
    database.emit(event);
    Ok(())
}

fn mac_knowledgec(database: &Database, row: &Row, _: EventData) -> Result<()> {
    const KNOWN_ACTIONS: [&str; 8] = [
        "com.apple.spotlightviewer.events",
        "/activity/level",
        "/device/batteryPercentage",
        "/device/isPluggedIn",
        "/display/isBacklit",
        "/event/tombstone",
        "/portrait/entity",
        "/portrait/topic",
    ];
    let action = row.text("action");
    let mut event = if action.starts_with("/safari/") {
        EventData::new("macos:knowledgec:safari")
            .with("url", row.get("zvaluestring").clone())
            .with("title", row.get("title").clone())
    } else if action.starts_with("/app/") {
        EventData::new("macos:knowledgec:application").with("bundle_identifier", row.get("zvaluestring").clone())
    } else {
        if !KNOWN_ACTIONS.contains(&action) {
            database.warn(format!("unsupported action type: {}", action));
        }
        return Ok(());
    };
    let is_set = |name: &&str| row.get(name).truthy();
    event
        .set("creation_time", row.cocoa_time("entry_creation"))
        .set("start_time", Some("start").filter(is_set).and_then(|name| row.cocoa_time(name)))
        .set("end_time", Some("end").filter(is_set).and_then(|name| row.cocoa_time(name)));
    if let (Some(start), Some(end)) =
        (Some("start").filter(is_set).and_then(|n| row.float(n)), Some("end").filter(is_set).and_then(|n| row.float(n)))
    {
        event.set(
            "duration",
            match (row.get("start"), row.get("end")) {
                (Value::Int(start), Value::Int(end)) => Value::Int(end - start),
                _ => (end - start).into(),
            },
        );
    }
    database.emit(event);
    Ok(())
}

/// Extracts the text between the tags of an HTML document.
fn html_text(html: &str) -> String {
    let mut lines = Vec::new();
    let mut rest = html;
    while !rest.is_empty() {
        let end = if rest.starts_with('<') { 0 } else { rest.find('<').unwrap_or(rest.len()) };
        if end > 0 {
            lines.push(crate::text::unescape_html(&rest[..end]).trim().to_owned());
        }
        rest = &rest[end..];
        let close = if rest.starts_with("<!--") { "-->" } else { ">" };
        rest = rest.find(close).map_or("", |position| &rest[position + close.len()..]);
    }
    lines.join(" ")
}

fn mac_note(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    event.set("text", html_text(row.text("zhtmlstring")));
    database.emit(event);
    Ok(())
}

fn mac_notification(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    match Plist::parse(row.bytes("dataBlob")) {
        Ok(list) if list.get("req").is_some() => {
            let request = list.get("req").unwrap();
            event
                .set("message_body", request.text("body"))
                .set("subtitle", request.text("subt"))
                .set("title", request.text("titl"));
        }
        _ => {
            database.warn("unable to read plist from database");
            event.corrupted = true;
        }
    }
    database.emit(event);
    Ok(())
}

fn dictionary_to_strings(data: &serde_json::Map<String, Json>) -> Vec<String> {
    data.iter()
        .filter(|(key, _)| !["body", "datetime", "type", "room", "rooms", "id"].contains(&key.as_str()))
        .map(|(key, value)| format!("{} = {}", key, json_to_py_string(value)))
        .collect()
}

/// Extracts the JSON data from a jQuery call.
fn extract_jquery(text: &str) -> serde_json::Map<String, Json> {
    let data = if let Some((_, rest)) = text.split_once('[') {
        rest.split(']').next().unwrap_or("").to_owned()
    } else if text.starts_with("//") {
        format!("{{{}", text.split_once('{').map_or("", |p| p.1))
    } else if text.contains("({") {
        let rest = text.split_once('(').map_or("", |p| p.1);
        rest.rsplit_once(')').map_or("", |p| p.0).to_owned()
    } else {
        String::new()
    };
    serde_json::from_str(&data).unwrap_or_default()
}

fn mackeeper_chat(event: &mut EventData, data: &serde_json::Map<String, Json>) {
    let text = match data.get("body") {
        Some(body) => {
            let body = body.as_str().unwrap_or("").replace('\n', " ");
            match body.split_once('{') {
                Some((title, _)) if body.starts_with("//") => {
                    let details = dictionary_to_strings(&extract_jquery(&body));
                    let title: String = title.chars().skip(2).take(1).collect();
                    format!("{} <{}>", title, Value::from(details).to_py_string())
                }
                _ => body,
            }
        }
        None => "No text.".to_owned(),
    };
    let is_set = |value: &&Json| Value::from(*value).truthy();
    let room = data.get("rooms").filter(is_set).or(data.get("room")).filter(is_set);
    let user = data.get("user").filter(is_set).map(Value::from);
    let user_id = user.as_ref().and_then(|u| u.as_i64().or_else(|| u.as_str()?.trim().parse().ok()));
    event
        .set("record_identifier", data.get("id").map(Value::from))
        .set("room", room.map(Value::from))
        .set("text", text)
        .set("user_sid", user_id)
        .set("username", user.filter(|_| user_id.is_none()));
}

fn mackeeper(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let url = row.text("request_key");
    let mut description = "MacKeeper Entry".to_owned();
    if url.ends_with("plist") {
        description = "Configuration Definition".to_owned();
        event.set("text", "Plist content added to cache.");
    } else if url.starts_with("http://event.zeobit.com") {
        description = "MacKeeper Event".to_owned();
        event.set("text", url.split_once('?').map_or("", |p| p.1).replace('&', " "));
    } else if url.starts_with("http://account.zeobit.com") {
        description = "Account Activity".to_owned();
        let activity = url.split_once('#').map_or("", |p| p.1);
        event.set(
            "text",
            match activity {
                "" => "Unknown activity.".to_owned(),
                _ => format!("Action started: {}", activity),
            },
        );
    } else if url.starts_with("http://support.") && url.contains("chat") {
        let data = extract_jquery(&String::from_utf8_lossy(row.bytes("data")));
        mackeeper_chat(&mut event, &data);
        description = match data.get("type").and_then(Json::as_str) {
            Some("comment") => "Chat Comment",
            Some("outgoing") => "Chat Outgoing Message",
            Some("incoming") => "Chat Incoming Message",
            _ => {
                let text = dictionary_to_strings(&data).join(";");
                event.set("text", non_empty(&text).unwrap_or("No additional data."));
                "Chat Entry"
            }
        }
        .to_owned();
    }
    let added_time = match row.get("time_string") {
        Value::Int(time) => Some(Dt::java(*time)),
        Value::Str(text) => {
            let time = parse_iso8601(text, "s");
            event.corrupted = time.is_none();
            time
        }
        _ => None,
    };
    event.set("added_time", added_time).set("description", description).set("url", url);
    database.emit(event);
    Ok(())
}

fn skype_call(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let (source, destination) = match non_empty(row.text("guid")) {
        None => ("Unknown [no GUID]".to_owned(), "Unknown [no GUID]".to_owned()),
        Some(guid) => {
            let mut parts = guid.split('-');
            match (parts.next(), parts.next()) {
                (Some(source), Some(destination)) => (source.to_owned(), destination.to_owned()),
                _ => (format!("Unknown [{}]", guid), format!("Unknown [{}]", guid)),
            }
        }
    };
    let duration = row.integer("call_duration").filter(|d| *d != 0);
    let end_time = duration.zip(row.integer("accept_call").filter(|t| *t != 0)).map(|(d, t)| Dt::posix(d + t));
    event
        .set("call_type", if end_time.is_some() { "ACCEPTED" } else { "WAITING" })
        .set("dst_call", destination)
        .set("duration", row.get("call_duration").clone())
        .set("end_time", end_time)
        .set("offset", row.get("id").clone())
        .set("src_call", source)
        .set("user_start_call", row.integer("is_incoming") == Some(0))
        .set("video_conference", row.integer("videostatus") == Some(3));
    database.emit(event);
    Ok(())
}

fn skype_chat(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let author = row.text("author");
    let accounts: Vec<&str> = row.text("participants").split(' ').filter(|p| *p != author).collect();
    let accounts = accounts.join(", ");
    let to_account = non_empty(&accounts).or(non_empty(row.text("dialog_partner"))).unwrap_or("Unknown User");
    event
        .set("from_account", format!("{} <{}>", row.text("from_displayname"), author))
        .set("to_account", to_account);
    database.emit(event);
    Ok(())
}

fn skype_file_transfer(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let partner = vec![row.get("partner_handle").clone(), row.get("partner_dispname").clone()];
    let other = |key: &str, sql| {
        let key = Some(row.get(key)).filter(|id| id.truthy());
        key.and_then(|id| database.lookup(sql).get(&id.to_py_string()).cloned())
            .unwrap_or_else(|| vec![Value::None, Value::None])
    };
    let (sender, receiver) = if row.get("parent_id").truthy() {
        (other("parent_id", "SELECT pk_id, partner_handle, partner_dispname FROM transfers"), partner)
    } else {
        (partner, other("pk_id", "SELECT parent_id, partner_handle, partner_dispname FROM transfers"))
    };
    let size = row.text("filesize").trim().parse::<i64>().ok();
    event.corrupted = size.is_none();
    event
        .set("receiver", receiver[0].clone())
        .set("receiver_display_name", receiver[1].clone())
        .set("sender", sender[0].clone())
        .set("sender_display_name", sender[1].clone())
        .set("transferred_filename", row.get("filename").clone())
        .set("transferred_file_size", size);
    database.emit(event);
    Ok(())
}

fn skype_sms(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    event.set("number", row.get("dstnum_sms").as_str().map(|number| number.replace(' ', "")));
    database.emit(event);
    Ok(())
}

fn tango_contact(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    for name in ["first_name", "friend_request_message", "last_name", "status"] {
        let text: String = row.text(name).split_ascii_whitespace().collect();
        match base64::engine::general_purpose::STANDARD.decode(text) {
            Ok(data) => drop(event.set(name, String::from_utf8_lossy(&data))),
            Err(e) => {
                database.warn(format!("unable to decode: {} with error: {}", name, e));
                event.corrupted = true;
            }
        }
    }
    event.set("is_friend", row.get("friend").truthy());
    database.emit(event);
    Ok(())
}

fn windows_event_transcript(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let payload = parse_json(row.bytes("payload"))?;
    let name = payload["name"].as_str().unwrap_or("");
    let data = |key: &str| Value::from(&payload["data"][key]);
    event
        .set("ikey", Value::from(&payload["iKey"]))
        .set("name", name)
        .set("version", Value::from(&payload["ver"]));
    if name == "Microsoft.Windows.Inventory.Core.InventoryApplicationAdd" {
        event
            .set("application_name", data("Name"))
            .set("application_version", data("Version"))
            .set("application_root_directory", data("RootDirPath"));
    } else if name == "Win32kTraceLogging.AppInteractivitySummary" {
        event.set("application_version", data("AppVersion"));
    }
    database.emit(event);
    Ok(())
}

fn windows_notification(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    if row.text("PayloadType").eq_ignore_ascii_case("xml") {
        event.set("payload", String::from_utf8_lossy(row.bytes("Payload")));
    } else {
        database.warn(format!("unsupported payload type: {}", row.text("PayloadType")));
    }
    database.emit(event);
    Ok(())
}

fn windows_timeline_generic(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let payload = parse_json(row.bytes("Payload"))?;
    let applications = parse_json(row.bytes("AppId"))?;
    let find = |platform: &str| {
        let mut entries = applications.as_array()?.iter();
        let entry = entries.find(|e| e["platform"] == platform && e["application"] != "")?;
        Some(Value::from(&entry["application"]))
    };
    // The last platform wins but, as in Plaso, the search ends when the first one is missing.
    let identifier = find("packageId").map(|identifier| {
        let platforms = ["x_exe_path", "windows_win32", "windows_universal", "alternateId"];
        platforms.into_iter().filter_map(find).last().unwrap_or(identifier)
    });
    let display_name = payload.get("appDisplayName").map(Value::from).filter(Value::truthy);
    event
        .set("application_display_name", display_name.or_else(|| payload.get("displayText").map(Value::from)))
        .set("description", payload.get("description").map(Value::from))
        .set("package_identifier", identifier);
    database.emit(event);
    Ok(())
}

fn windows_timeline_user_engaged(database: &Database, row: &Row, mut event: EventData) -> Result<()> {
    let payload = parse_json(row.bytes("Payload"))?;
    let duration = payload.get("activeDurationSeconds").and_then(Json::as_f64);
    event
        .set("active_duration_seconds", duration.map(|d| d as i64))
        .set("reporting_app", payload.get("reportingApp").map(Value::from));
    database.emit(event);
    Ok(())
}
