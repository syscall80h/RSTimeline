//! Property lists (plist).

use crate::bytes::{hex, utf16be, utf8z, Bytes};
use crate::datetime::{civil_from_days, parse_iso8601, Dt, Kind, Sub};
use crate::engine::{Ctx, Error, Result};
use crate::plist::Plist;
use crate::value::{EventData, Value};

struct Plugin {
    name: &'static str,
    /// Lower case names of the files, a name that ends with "*" is a prefix.
    files: &'static [&'static str],
    keys: &'static [&'static str],
    parse: fn(&Output, &Plist) -> Result<()>,
}

const DEFAULT_PLUGIN: &str = "plist_default";

const PLUGINS: &[Plugin] = &[
    Plugin {
        name: "airport",
        files: &["com.apple.airport.preferences.plist"],
        keys: &["RememberedNetworks"],
        parse: |output, plist| {
            for network in items(plist, "RememberedNetworks") {
                let mut event = event("macos:airport:entry", network, &[("security_type", "SecurityType"), ("ssid", "SSIDString")]);
                event.set("last_connected_time", date(network, "LastConnected"));
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "apple_id",
        files: &["com.apple.coreservices.appleidauthenticationinfo*"],
        keys: &["AuthCertificates", "AccessorVersions", "Accounts"],
        parse: |output, plist| {
            for (name, account) in entries(plist, "Accounts") {
                let mut event =
                    event("macos:apple_account:entry", account, &[("first_name", "FirstName"), ("last_name", "LastName")]);
                event
                    .set("account_name", name)
                    .set("creation_time", date(account, "CreationDate"))
                    .set("last_connected_time", date(account, "LastSuccessfulConnect"))
                    .set("validation_time", date(account, "ValidationDate"));
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "ios_carplay",
        files: &["com.apple.carplayapp.plist"],
        keys: &["CARRecentAppHistory"],
        parse: |output, plist| {
            for (identifier, time) in entries(plist, "CARRecentAppHistory") {
                let time = float(time).filter(|t| *t != 0.0).map(|t| Dt::posix_ns((t * 1e9) as i64));
                output.emit(
                    EventData::new("ios:carplay:history:entry")
                        .with("application_identifier", identifier)
                        .with("last_run_time", time),
                );
            }
            Ok(())
        },
    },
    Plugin {
        name: "ios_identityservices",
        files: &["com.apple.identityservices.idstatuscache.plist"],
        keys: &[],
        parse: |output, plist| {
            for (process_name, identifiers) in plist.dict().iter().filter(|(name, _)| name != "CacheVersion") {
                for (identifier, values) in identifiers.dict() {
                    output.emit(
                        EventData::new("ios:idstatuscache:lookup")
                            .with("apple_identifier", identifier)
                            .with("lookup_time", values.get("LookupDate").and_then(cocoa_time))
                            .with("process_name", process_name),
                    );
                }
            }
            Ok(())
        },
    },
    Plugin {
        name: "ios_mobile_backup",
        files: &["com.apple.mobilebackup.plist"],
        keys: &["AccountEnabledDate", "BackupStateInfo"],
        parse: |output, plist| {
            let info = plist.get("BackupStateInfo").unwrap_or(&Plist::Null);
            let mut state = event("ios:mobile_backup:entry", info, &[("backup_state", "state")]);
            state
                .set("account_enabled_time", date(plist, "AccountEnabledDate"))
                .set("backup_state_time", date(info, "date"));
            output.emit(state);
            for error in items(info, "errors") {
                let mut event = event("ios:mobile_backup:state", error, &[("description", "localizedDescription")]);
                event.set("backup_time", date(error, "date"));
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "ios_siminfo",
        files: &["com.apple.commcenter.data.plist"],
        keys: &["PersonalWallet", "PersonalitySlots", "pw_ver"],
        parse: |output, plist| {
            for (_, wallet) in entries(plist, "PersonalWallet") {
                let info = wallet.get("info").unwrap_or(&Plist::Null);
                let fields = [
                    ("cell_broadcast_version", "cb_ver"),
                    ("eap_aka_enabled", "eap_aka"),
                    ("label_identifier", "label-id"),
                    ("phone_number", "mdn"),
                    ("sim_type", "type"),
                ];
                let mut event = event("ios:sim:info", info, &fields);
                event.set(
                    "last_used_time",
                    match info.get("ts") {
                        Some(Plist::Int(time)) => Some(Dt::posix(*time)),
                        Some(Plist::Real(time)) => Some(Dt::posix_float(*time)),
                        _ => None,
                    },
                );
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "ios_wifi_known_networks",
        files: &["com.apple.wifi.known-networks.plist"],
        keys: &[],
        parse: |output, plist| {
            for (_, network) in plist.dict() {
                let ssid = data(network, "SSID").map(String::from_utf8_lossy);
                for station in items(network, "BSSList") {
                    let fields = [("bssid", "BSSID"), ("channel", "Channel")];
                    let mut event = event("ios:wifi:known_networks:entry", station, &fields);
                    event
                        .set("added_time", date(network, "AddedAt"))
                        .set("last_associated_time", date(station, "LastAssociatedAt"))
                        .set("ssid", ssid.as_deref());
                    output.emit(event);
                }
            }
            Ok(())
        },
    },
    Plugin {
        name: "ipod_device",
        files: &["com.apple.ipod.plist"],
        keys: &["Devices"],
        parse: |output, plist| {
            for (identifier, device) in entries(plist, "Devices") {
                let fields = [
                    ("device_class", "Device Class"),
                    ("family_identifier", "Family ID"),
                    ("firmware_version", "Firmware Version String"),
                    ("imei", "IMEI"),
                    ("serial_number", "Serial Number"),
                    ("use_count", "Use Count"),
                ];
                let mut event = event("ipod:device:entry", device, &fields);
                event.set("device_identifier", identifier).set("last_connected_time", date(device, "Connected"));
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "launchd_plist",
        files: &[],
        keys: &["Label"],
        parse: |output, plist| {
            let arguments = items(plist, "ProgramArguments").iter().filter_map(Plist::as_str);
            let program: Vec<&str> = plist.text("Program").into_iter().chain(arguments).collect();
            if !program.is_empty() {
                let fields = [("group_name", "GroupName"), ("name", "Label"), ("username", "UserName")];
                output.emit(event("macos:launchd:entry", plist, &fields).with("program", program.join(" ")));
            }
            Ok(())
        },
    },
    Plugin {
        name: "macos_background_items_plist",
        files: &["backgrounditems.btm", "backgrounditems-v*"],
        keys: &["$objects"],
        parse: parse_background_items,
    },
    Plugin {
        name: "macos_bluetooth",
        files: &["com.apple.bluetooth.plist"],
        keys: &["DeviceCache", "PairedDevices"],
        parse: |output, plist| {
            let paired = items(plist, "PairedDevices");
            for (identifier, device) in entries(plist, "DeviceCache") {
                let mut event = event("macos:bluetooth:entry", device, &[("device_name", "Name")]);
                event
                    .set("device_identifier", identifier)
                    .set("inquiry_time", date(device, "LastInquiryUpdate"))
                    .set("is_paired", paired.iter().any(|d| d.as_str() == Some(identifier)))
                    .set("name_update_time", date(device, "LastNameUpdate"))
                    .set("services_update_time", date(device, "LastServicesUpdate"));
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "macos_install_history",
        files: &["installhistory.plist"],
        keys: &["date", "displayName", "displayVersion", "processName", "packageIdentifiers"],
        parse: |output, plist| {
            for entry in plist.array() {
                let fields = [
                    ("identifiers", "packageIdentifiers"),
                    ("name", "displayName"),
                    ("process_name", "processName"),
                    ("version", "displayVersion"),
                ];
                let event = event("macos:install_history:entry", entry, &fields);
                output.emit(event.with("written_time", date(entry, "date")));
            }
            Ok(())
        },
    },
    Plugin {
        name: "macos_login_items_plist",
        files: &["com.apple.loginitems.plist"],
        keys: &["SessionItems"],
        parse: |output, plist| {
            for item in plist.get("SessionItems").map_or(&[][..], |items_| items(items_, "CustomListItems")) {
                let properties = item.get("CustomItemProperties").unwrap_or(&Plist::Null);
                let hidden = properties.get("com.apple.LSSharedFileList.ItemIsHidden");
                let mut event = event("macos:login_items:entry", item, &[("name", "Name")]);
                event.set("hidden", hidden.map_or(Value::Bool(false), Value::from));
                if let Some(alias) = data(item, "Alias") {
                    output.check(&mut event, |event| parse_alias(alias, event));
                }
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "macos_login_window_plist",
        files: &["loginwindow.plist", "com.apple.loginwindow.plist"],
        keys: &[],
        parse: |output, plist| {
            for item in items(plist, "AutoLaunchedApplicationDictionary") {
                let fields = [("is_hidden", "Hide"), ("path", "Path")];
                output.emit(event("macos:login_window:managed_login_item", item, &fields));
            }
            let fields = [("login_hook", "LoginHook"), ("logout_hook", "LogoutHook")];
            output.emit(event("macos:login_window:entry", plist, &fields));
            Ok(())
        },
    },
    Plugin {
        name: "macos_software_update",
        files: &["com.apple.softwareupdate.plist"],
        keys: &[
            "LastFullSuccessfulDate",
            "LastSuccessfulDate",
            "LastAttemptSystemVersion",
            "LastUpdatesAvailable",
            "LastRecommendedUpdatesAvailable",
            "RecommendedUpdates",
        ],
        parse: |output, plist| {
            let mut updates = Vec::new();
            if plist.get("LastUpdatesAvailable").is_some_and(|v| Value::from(v).truthy()) {
                for update in items(plist, "RecommendedUpdates") {
                    let text = |key| update.text(key).unwrap_or("");
                    updates.push(format!("{} ({})", text("Identifier"), text("Product Key")));
                }
            }
            let update_time = plist.get("LastSuccessfulDate").filter(|t| Some(*t) != plist.get("LastFullSuccessfulDate"));
            let mut event =
                event("macos:software_updata:entry", plist, &[("system_version", "LastAttemptSystemVersion")]);
            event
                .set("full_update_time", date(plist, "LastFullSuccessfulDate"))
                .set("recommended_updates", (!updates.is_empty()).then_some(updates))
                .set("update_time", update_time.and_then(to_date));
            output.emit(event);
            Ok(())
        },
    },
    Plugin {
        name: "macos_startup_item_plist",
        files: &["startupparameters.plist"],
        keys: &[],
        parse: |output, plist| {
            let fields = [
                ("description", "Description"),
                ("order_preference", "OrderPreference"),
                ("provides", "Provides"),
                ("requires", "Requires"),
                ("uses", "Uses"),
            ];
            output.emit(event("macos:startup_item:entry", plist, &fields));
            Ok(())
        },
    },
    Plugin {
        name: "macuser",
        files: &[],
        keys: &["home", "name", "passwordpolicyoptions", "ShadowHashData", "uid"],
        parse: parse_user,
    },
    Plugin {
        name: "safari_downloads",
        files: &["downloads.plist"],
        keys: &["DownloadHistory"],
        parse: |output, plist| {
            for download in items(plist, "DownloadHistory") {
                let fields = [
                    ("full_path", "DownloadEntryPath"),
                    ("received_bytes", "DownloadEntryProgressBytesSoFar"),
                    ("remove_on_completion", "DownloadEntryRemoveWhenDoneKey"),
                    ("total_bytes", "DownloadEntryProgressTotalToLoad"),
                    ("url", "DownloadEntryURL"),
                ];
                let mut event = event("safari:downloads:entry", download, &fields);
                event
                    .set("end_time", date(download, "DownloadEntryDateFinishedKey"))
                    .set("start_time", date(download, "DownloadEntryDateAddedKey"));
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "safari_history",
        files: &["history.plist"],
        keys: &["WebHistoryDates", "WebHistoryFileVersion"],
        parse: |output, plist| {
            if plist.get("WebHistoryFileVersion") != Some(&Plist::Int(1)) {
                return Err(Error::Failure("unsupported Safari history version".into()));
            }
            for entry in items(plist, "WebHistoryDates") {
                let fields = [
                    ("title", "title"),
                    ("url", ""),
                    ("visit_count", "visitCount"),
                    ("was_http_non_get", "lastVisitWasHTTPNonGet"),
                ];
                let mut event = event("safari:history:visit", entry, &fields);
                let time = match entry.get("lastVisitedDate") {
                    Some(Plist::Text(text)) if !text.is_empty() => {
                        let time = text.trim().parse().ok().map(Dt::cocoa);
                        event.corrupted = time.is_none();
                        time
                    }
                    time => time.and_then(float).map(Dt::cocoa),
                };
                event.set("last_visited_time", time);
                if entry.get("displayTitle") != entry.get("title") {
                    event.set("display_title", entry.get("displayTitle").map(Value::from));
                }
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "spotlight",
        files: &["com.apple.spotlight.plist"],
        keys: &["UserShortcuts"],
        parse: |output, plist| {
            for (term, shortcut) in entries(plist, "UserShortcuts") {
                let fields = [("application_display_name", "DISPLAY_NAME"), ("path", "PATH")];
                let mut event = event("spotlight_searched_terms:entry", shortcut, &fields);
                event.set("last_used_time", date(shortcut, "LAST_USED")).set("search_term", term);
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "spotlight_volume",
        files: &["volumeconfiguration.plist"],
        keys: &["Stores"],
        parse: |output, plist| {
            for (identifier, store) in entries(plist, "Stores") {
                let mut event =
                    event("spotlight_volume_configuration:store", store, &[("partial_path", "PartialPath")]);
                event.set("creation_time", date(store, "CreationDate")).set("volume_identifier", identifier);
                output.emit(event);
            }
            Ok(())
        },
    },
    Plugin {
        name: "time_machine",
        files: &["com.apple.timemachine.plist"],
        keys: &["Destinations", "RootVolumeUUID"],
        parse: |output, plist| {
            for destination in items(plist, "Destinations") {
                let alias = data(destination, "BackupAlias");
                let alias = alias.and_then(|d| d.at(11, d.byte(10).ok()? as usize).ok().map(utf8z));
                let times: Vec<Dt> = items(destination, "SnapshotDates").iter().filter_map(to_date).collect();
                let fields = [("destination_identifier", "DestinationID")];
                let mut event = event("macos:time_machine:backup", destination, &fields);
                event.set("backup_alias", alias).set("snapshot_times", (!times.is_empty()).then_some(times));
                output.emit(event);
            }
            Ok(())
        },
    },
];

pub fn plugin_names() -> impl Iterator<Item = &'static str> {
    PLUGINS.iter().map(|p| p.name).chain([DEFAULT_PLUGIN])
}

struct Output<'a> {
    ctx: &'a Ctx<'a>,
    chain: String,
}

impl Output<'_> {
    fn emit(&self, event: EventData) {
        self.ctx.emit(&self.chain, event);
    }

    /// Runs a function that completes an event and marks the event corrupted when it fails.
    fn check(&self, event: &mut EventData, complete: impl FnOnce(&mut EventData) -> Result<()>) {
        if let Err(Error::Failure(message)) = complete(event) {
            self.ctx.warn(&self.chain, message);
            event.corrupted = true;
        }
    }
}

impl From<&Plist> for Value {
    fn from(plist: &Plist) -> Value {
        match plist {
            Plist::Bool(value) => (*value).into(),
            Plist::Int(value) => i64::try_from(*value).map_or(Value::UInt(*value as u64), Value::Int),
            Plist::Real(value) => (*value).into(),
            Plist::Text(text) => text.into(),
            Plist::Data(data) => Value::Bytes(data.clone()),
            Plist::Array(items) => Value::List(items.iter().map(Value::from).collect()),
            _ => Value::None,
        }
    }
}

/// Creates an event with attributes that are copied from the items of a dictionary.
fn event(data_type: &'static str, plist: &Plist, fields: &[(&'static str, &str)]) -> EventData {
    let mut event = EventData::new(data_type);
    for (name, key) in fields {
        event.set(name, plist.get(key).map(Value::from));
    }
    event
}

/// The items of an array in a dictionary, empty when missing.
fn items<'a>(plist: &'a Plist, key: &str) -> &'a [Plist] {
    plist.get(key).map_or(&[], Plist::array)
}

/// The items of a dictionary in a dictionary, empty when missing.
fn entries<'a>(plist: &'a Plist, key: &str) -> impl Iterator<Item = (&'a str, &'a Plist)> {
    plist.get(key).map_or(&[][..], Plist::dict).iter().map(|(name, value)| (name.as_str(), value))
}

fn data<'a>(plist: &'a Plist, key: &str) -> Option<&'a [u8]> {
    match plist.get(key)? {
        Plist::Data(data) if !data.is_empty() => Some(data),
        _ => None,
    }
}

fn float(plist: &Plist) -> Option<f64> {
    match plist {
        Plist::Int(value) => Some(*value as f64),
        Plist::Real(value) => Some(*value),
        _ => None,
    }
}

fn cocoa_time(plist: &Plist) -> Option<Dt> {
    match plist {
        Plist::Int(time) => Some(Dt::int(Kind::Cocoa, *time)),
        _ => float(plist).map(Dt::cocoa),
    }
}

fn to_date(plist: &Plist) -> Option<Dt> {
    let Plist::Date(time) = plist else { return None };
    let seconds = time.div_euclid(1_000_000);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86400));
    let second = seconds.rem_euclid(86400) as u32;
    let fraction = Sub::Micro(time.rem_euclid(1_000_000) as u32);
    Dt::elements_sub(year as i32, month, day, second / 3600, second / 60 % 60, second % 60, fraction)
}

fn date(plist: &Plist, key: &str) -> Option<Dt> {
    to_date(plist.get(key)?)
}

/// Parses an alias data record.
fn parse_alias(data: &[u8], event: &mut EventData) -> Result<()> {
    let size = data.u16be(4)? as usize;
    if data.u32(0)? != 0 || size != data.len() || !matches!(data.u16be(6)?, 2 | 3) {
        return Err(Error::Failure("unsupported alias data".into()));
    }
    let hfs_time = |offset| data.u64be(offset).map(|time| Dt::int(Kind::Hfs, time >> 16));
    event
        .set("target_creation_time", hfs_time(32)?)
        .set("volume_creation_time", hfs_time(10)?)
        .set("volume_flags", data.u32be(40)?);
    let mut offset = 58;
    let mut target_path = None;
    while offset < size {
        let tag = data.u16be(offset)?;
        let value = data.at(offset + 4, data.u16be(offset + 2)? as usize)?;
        offset += 4 + value.len().next_multiple_of(2);
        match tag {
            0xffff => break,
            15 => drop(event.set("volume_name", utf16be(value.at(2, value.u16be(0)? as usize * 2)?))),
            18 => target_path = Some(utf8z(value)),
            19 => {
                let mount_point = utf8z(value);
                target_path = target_path.map(|path| mount_point.clone() + &path);
                event.set("volume_mount_point", mount_point);
            }
            _ => {}
        }
    }
    event.set("target_path", target_path);
    Ok(())
}

/// Parses bookmark data.
fn parse_bookmark(data: &[u8], event: &mut EventData) -> Result<()> {
    const DATA_AREA: usize = 48;
    let is_supported = matches!(data.at(0, 4)?, b"alis" | b"book")
        && data.u32(4)? as usize == data.len()
        && data.u32(12)? as usize == DATA_AREA;
    let contents = DATA_AREA + data.u32(DATA_AREA)? as usize;
    if !is_supported || data.u32(contents + 4)? != 0xffff_fffe || data.u32(contents + 12)? != 0 {
        return Err(Error::Failure("unsupported bookmark data".into()));
    }
    let record = |offset: usize| {
        let offset = DATA_AREA + offset;
        data.at(offset + 8, data.u32(offset)? as usize)
    };
    let mut target_path = None;
    for index in 0..data.u32(contents + 16)? as usize {
        let entry = contents + 20 + index * 12;
        let value = record(data.u32(entry + 4)? as usize)?;
        let time = || value.array(0).map(|bytes| Dt::cocoa(f64::from_be_bytes(bytes)));
        match data.u32(entry)? {
            0x1004 => {
                let mut segments = Vec::new();
                for offset in value.chunks_exact(4) {
                    segments.push(utf8z(record(offset.u32(0)? as usize)?));
                }
                target_path = Some(segments.join("/"));
            }
            0x1040 => drop(event.set("target_creation_time", time()?)),
            0x2002 => {
                let mount_point = utf8z(value);
                target_path = target_path.map(|path| mount_point.clone() + &path);
                event.set("volume_mount_point", mount_point);
            }
            0x2010 => drop(event.set("volume_name", utf8z(value))),
            0x2013 => drop(event.set("volume_creation_time", time()?)),
            0x2020 => drop(event.set("volume_flags", value.u64(0)? & value.u64(8)?)),
            0xf017 => drop(event.set("name", utf8z(value))),
            _ => {}
        }
    }
    event.set("target_path", target_path);
    Ok(())
}

fn parse_background_items(output: &Output, plist: &Plist) -> Result<()> {
    let plist = plist.decode_keyed_archive()?;
    let emit = |bookmark: Option<&[u8]>| {
        let mut event = EventData::new("macos:background_items:entry");
        if let Some(bookmark) = bookmark {
            output.check(&mut event, |event| parse_bookmark(bookmark, event));
        }
        output.emit(event);
    };
    let bookmark = |item: &Plist| item.get("bookmark").and_then(|b| data(b, "data")).map(<[u8]>::to_vec);
    match plist.get("backgroundItems").filter(|b| !b.dict().is_empty()) {
        Some(background_items) => {
            for container in items(background_items, "allContainers") {
                if let Some(bookmark) = bookmark(container) {
                    emit(Some(&bookmark));
                }
                emit(container.get("internalItems").and_then(bookmark).as_deref());
            }
        }
        None => {
            let store = plist.get("store").ok_or_else(|| "missing backgroundItems and store".to_owned())?;
            for (_, container) in entries(store, "itemsByUserIdentifier") {
                container.array().iter().for_each(|item| emit(data(item, "bookmark")));
            }
        }
    }
    Ok(())
}

/// Reads the texts of the (last) dictionary of an XML password policy.
fn read_password_policy(policy: &str) -> std::result::Result<Vec<(String, String)>, quick_xml::Error> {
    let mut reader = quick_xml::Reader::from_str(policy);
    reader.config_mut().expand_empty_elements = true;
    let mut texts = Vec::new();
    let mut depth = 0;
    loop {
        match reader.read_event()? {
            quick_xml::events::Event::Start(tag) => {
                depth += 1;
                match depth {
                    2 if tag.name().as_ref() == b"dict" => texts.clear(),
                    3 => texts.push(String::new()),
                    _ => {}
                }
            }
            quick_xml::events::Event::Text(text) if depth == 3 => {
                texts.last_mut().unwrap().push_str(&text.unescape()?);
            }
            quick_xml::events::Event::End(_) => depth -= 1,
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
    }
    Ok(texts.chunks_exact(2).map(|pair| (pair[0].clone(), pair[1].clone())).collect())
}

fn parse_user(output: &Output, plist: &Plist) -> Result<()> {
    let first = |key| items(plist, key).first();
    let salted_hash = match first("ShadowHashData") {
        Some(Plist::Data(data)) => {
            Plist::parse(data).unwrap_or_else(|e| {
                output.ctx.warn(&output.chain, format!("unable to parse ShadowHashData with error: {}", e));
                Plist::Null
            })
        }
        _ => Plist::Null,
    };
    let password_hash = salted_hash.get("SALTED-SHA512-PBKDF2").and_then(|hash| {
        let Plist::Int(iterations) = hash.get("iterations")? else { return None };
        Some(format!("$ml${}${}${}", iterations, hex(data(hash, "salt")?), hex(data(hash, "entropy")?)))
    });
    for policy in items(plist, "passwordpolicyoptions") {
        let policy = match policy {
            Plist::Data(data) => String::from_utf8_lossy(data).into_owned(),
            Plist::Text(text) => text.clone(),
            _ => continue,
        };
        let policy = match read_password_policy(&policy) {
            Ok(policy) => policy,
            Err(e) => {
                output.ctx.warn(&output.chain, format!("unable to read password policy with error: {}", e));
                continue;
            }
        };
        let value = |name| policy.iter().rfind(|(key, _)| key == name).map(|(_, value)| value.as_str());
        let mut event = EventData::new("macos:user:entry");
        event
            .set("fullname", first("realname").map(Value::from))
            .set("home_directory", first("home").map(Value::from))
            .set("number_of_failed_login_attempts", value("failedLoginCount"))
            .set("password_hash", password_hash.as_deref())
            .set("user_identifier", first("uid").map(Value::from))
            .set("username", first("name").map(Value::from));
        for (name, key) in [
            ("last_login_attempt_time", "failedLoginTimestamp"),
            ("last_login_time", "lastLoginTimestamp"),
            ("last_password_set_time", "passwordLastSetTime"),
        ] {
            // The start of the epoch is used when there is no time.
            if let Some(text) = value(key).filter(|t| !t.is_empty() && *t != "2001-01-01T00:00:00Z") {
                let time = parse_iso8601(text, "s");
                event.corrupted |= time.is_none();
                event.set(name, time);
            }
        }
        output.emit(event);
    }
    Ok(())
}

/// Emits all dates in a property list that is not supported by a plugin.
fn parse_dates(output: &Output, plist: &Plist, path: &str, depth: usize) {
    if depth < 1 {
        return;
    }
    plist.array().iter().for_each(|item| parse_dates(output, item, path, depth - 1));
    for (key, value) in plist.dict() {
        if let Some(date) = to_date(value) {
            output.emit(EventData::new("plist:key").with("key", key).with("root", path).with("written_time", date));
        }
        let path = || format!("{}/{}", path, key);
        match value {
            Plist::Dict(_) => parse_dates(output, value, &path(), depth - 1),
            Plist::Array(items) => {
                for item in items.iter().filter(|i| matches!(i, Plist::Dict(_))) {
                    parse_dates(output, item, &path(), depth - 1);
                }
            }
            _ => {}
        }
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const MAXIMUM_SIZE: usize = 50_000_000;
    if ctx.data.len() > MAXIMUM_SIZE {
        return Err(Error::WrongParser);
    }
    let plist = Plist::parse(ctx.data).map_err(|_| Error::WrongParser)?;
    let file_name = ctx.entry.name().to_lowercase();
    let mut is_supported = false;
    for plugin in PLUGINS {
        let is_match = |pattern: &&str| match pattern.strip_suffix('*') {
            Some(prefix) => file_name.starts_with(prefix),
            None => file_name == *pattern,
        };
        let root = match plugin.name {
            "macos_install_history" => plist.array().first().unwrap_or(&Plist::Null),
            _ => &plist,
        };
        let output = Output { ctx, chain: format!("plist/{}", plugin.name) };
        let has_format = matches!(root, Plist::Dict(_)) && plugin.keys.iter().all(|key| root.get(key).is_some());
        let has_program = || plist.get("Program").or(plist.get("ProgramArguments")).is_some();
        if (plugin.files.is_empty() || plugin.files.iter().any(is_match))
            && has_format
            && (plugin.name != "launchd_plist" || has_program())
            && ctx.app.enabled(&output.chain)
        {
            match (plugin.parse)(&output, &plist) {
                Err(Error::Failure(message)) => ctx.warn(&output.chain, message),
                _ => is_supported = true,
            }
        }
    }
    let output = Output { ctx, chain: format!("plist/{}", DEFAULT_PLUGIN) };
    if !is_supported && ctx.app.enabled(&output.chain) {
        parse_dates(&output, &plist, "", 15);
    }
    Ok(())
}
