//! ESE databases: SRUM, WebCache, File History and User Access Logging.

use std::collections::HashMap;

use crate::bytes::{guid, hex, sid, utf16, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Result};
use crate::ese::{Database, Record};
use crate::value::{EventData, Value};

type Plugin = (&'static str, &'static [&'static str], fn(&Ctx, &Database));

const PLUGIN_TABLE: &[Plugin] = &[
    ("file_history", &["backupset", "file", "library", "namespace"], parse_file_history),
    ("msie_webcache", &["Containers", "LeakFiles"], parse_webcache),
    ("srum", &["SruDbIdMapTable"], parse_srum),
    ("user_access_logging", &["CLIENTS", "DNS", "ROLE_ACCESS", "VIRTUALMACHINES"], parse_user_access_logging),
];

pub fn plugin_names() -> impl Iterator<Item = &'static str> {
    PLUGIN_TABLE.iter().map(|p| p.0)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let database = Database::open(ctx.data)?;
    for (name, required_tables, parse) in PLUGIN_TABLE {
        if ctx.app.options.parser_filter.enabled(&format!("esedb/{}", name))
            && required_tables.iter().all(|t| database.table(t).is_some())
        {
            parse(ctx, &database);
        }
    }
    Ok(())
}

fn filetime(record: &Record, name: &str) -> Option<Dt> {
    record.integer(name).filter(|t| *t != 0).map(|t| Dt::filetime(t as u64))
}

type Fields = &'static [(&'static str, &'static str)];

fn with_fields(mut event: EventData, record: &Record, fields: Fields) -> EventData {
    for (attribute, column) in fields {
        event.set(attribute, record.value(column));
    }
    event
}

fn parse_file_history(ctx: &Ctx, database: &Database) {
    let mut names = HashMap::new();
    for record in database.records("string") {
        if let [id, name] = record.values().as_slice() {
            if let Some(id) = id.as_i64().filter(|i| *i != 0) {
                names.insert(id, name.clone());
            }
        }
    }
    for record in database.records("namespace") {
        let name = record.integer("id").and_then(|id| names.get(&id)).cloned();
        let event = EventData::new("windows:file_history:namespace")
            .with("creation_time", filetime(&record, "fileCreated"))
            .with("modification_time", filetime(&record, "fileModified"))
            .with("original_filename", name.unwrap_or(Value::None));
        const FIELDS: Fields = &[
            ("file_attribute", "fileAttrib"),
            ("identifier", "id"),
            ("parent_identifier", "parentId"),
            ("usn_number", "usn"),
        ];
        ctx.emit("esedb/file_history", with_fields(event, &record, FIELDS));
    }
}

fn parse_srum(ctx: &Ctx, database: &Database) {
    const APPLICATION_USAGE: Fields = &[
        ("background_bytes_read", "BackgroundBytesRead"),
        ("background_bytes_written", "BackgroundBytesWritten"),
        ("background_context_switches", "BackgroundContextSwitches"),
        ("background_cycle_time", "BackgroundCycleTime"),
        ("background_number_for_flushes", "BackgroundNumberOfFlushes"),
        ("background_number_for_read_operations", "BackgroundNumReadOperations"),
        ("background_number_for_write_operations", "BackgroundNumWriteOperations"),
        ("face_time", "FaceTime"),
        ("foreground_bytes_read", "ForegroundBytesRead"),
        ("foreground_bytes_written", "ForegroundBytesWritten"),
        ("foreground_context_switches", "ForegroundContextSwitches"),
        ("foreground_cycle_time", "ForegroundCycleTime"),
        ("foreground_number_for_flushes", "ForegroundNumberOfFlushes"),
        ("foreground_number_for_read_operations", "ForegroundNumReadOperations"),
        ("foreground_number_for_write_operations", "ForegroundNumWriteOperations"),
        ("identifier", "AutoIncId"),
    ];
    const NETWORK_CONNECTIVITY: Fields = &[
        ("connected_time", "ConnectedTime"),
        ("identifier", "AutoIncId"),
        ("interface_luid", "InterfaceLuid"),
        ("l2_profile_flags", "L2ProfileFlags"),
        ("l2_profile_identifier", "L2ProfileId"),
    ];
    const NETWORK_USAGE: Fields = &[
        ("bytes_received", "BytesRecvd"),
        ("bytes_sent", "BytesSent"),
        ("identifier", "AutoIncId"),
        ("interface_luid", "InterfaceLuid"),
        ("l2_profile_flags", "L2ProfileFlags"),
        ("l2_profile_identifier", "L2ProfileId"),
    ];

    let mut identifiers = HashMap::new();
    for record in database.records("SruDbIdMapTable") {
        let (Some(id), Some(data)) = (record.integer("IdIndex"), record.bytes("IdBlob")) else { continue };
        let text = match record.integer("IdType") {
            Some(0..=2) => Some(utf16(&data).trim_end_matches('\0').to_owned()),
            Some(3) => sid(&data),
            _ => None,
        };
        if let Some(text) = text {
            identifiers.entry(id).or_insert(text);
        }
    }
    for (table, data_type, fields) in [
        ("{973F5D5C-1D90-4944-BE8E-24B94231A174}", "windows:srum:network_usage", NETWORK_USAGE),
        ("{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", "windows:srum:application_usage", APPLICATION_USAGE),
        ("{DD6636C4-8929-4683-974E-22C046A43763}", "windows:srum:network_connectivity", NETWORK_CONNECTIVITY),
    ] {
        for record in database.records(table) {
            let identifier = |name| {
                let value = record.value(name);
                match value.as_i64().and_then(|id| identifiers.get(&id)) {
                    Some(text) => text.into(),
                    None => value,
                }
            };
            let recorded_time = record.bytes("TimeStamp").and_then(|d| d.f64(0).ok()).filter(|t| *t != 0.0);
            let event = EventData::new(data_type)
                .with("application", identifier("AppId"))
                .with("user_identifier", identifier("UserId"))
                .with("recorded_time", recorded_time.map(Dt::ole))
                .with("last_connected_time", filetime(&record, "ConnectStartTime"));
            ctx.emit("esedb/srum", with_fields(event, &record, fields));
        }
    }
}

fn parse_webcache(ctx: &Ctx, database: &Database) {
    const CHAIN: &str = "esedb/msie_webcache";
    const IGNORED: [&str; 3] = ["MicrosoftEdge_DNTException", "MicrosoftEdge_EmieSiteList", "MicrosoftEdge_EmieUserList"];
    for record in database.records("Containers") {
        const FIELDS: Fields = &[
            ("container_identifier", "ContainerId"),
            ("directory", "Directory"),
            ("name", "Name"),
            ("set_identifier", "SetId"),
        ];
        let event = EventData::new("msie:webcache:containers")
            .with("access_time", webcache_time(&record, "LastAccessTime"))
            .with("scavenge_time", webcache_time(&record, "LastScavengeTime"));
        ctx.emit(CHAIN, with_fields(event, &record, FIELDS));
        let (Some(id), Some(name)) = (record.integer("ContainerId"), record.text("Name")) else { continue };
        if IGNORED.contains(&name.as_str()) {
            continue;
        }
        parse_webcache_container(ctx, database, &format!("Container_{}", id), &name);
        parse_webcache_cookies(ctx, database, &format!("CookieEntryEx_{}", id));
    }
    for record in database.records("LeakFiles") {
        const FIELDS: Fields = &[("cached_filename", "Filename"), ("leak_identifier", "LeakId")];
        let event = EventData::new("msie:webcache:leak_file")
            .with("creation_time", webcache_time(&record, "CreationTime"));
        ctx.emit(CHAIN, with_fields(event, &record, FIELDS));
    }
    for table in ["Partitions", "PartitionsEx"] {
        for record in database.records(table) {
            const FIELDS: Fields = &[
                ("directory", "Directory"),
                ("partition_identifier", "PartitionId"),
                ("partition_type", "PartitionType"),
                ("table_identifier", "TableId"),
            ];
            let event = EventData::new("msie:webcache:partitions")
                .with("scavenge_time", webcache_time(&record, "LastScavengeTime"));
            ctx.emit(CHAIN, with_fields(event, &record, FIELDS));
        }
    }
}

fn webcache_time(record: &Record, name: &str) -> Option<Dt> {
    match record.integer(name)? {
        0 => None,
        i64::MAX => Some(Dt::semantic("Infinite")),
        time => Some(Dt::filetime(time as u64)),
    }
}

fn parse_webcache_container(ctx: &Ctx, database: &Database, table: &str, name: &str) {
    const SUPPORTED: [&str; 6] = ["BackgroundTransferApi", "Content", "Cookies", "DOMStore", "History", "iedownload"];
    const FIELDS: Fields = &[
        ("access_count", "AccessCount"),
        ("cached_filename", "Filename"),
        ("cached_file_size", "FileSize"),
        ("cache_identifier", "CacheId"),
        ("container_identifier", "ContainerId"),
        ("entry_identifier", "EntryId"),
        ("file_extension", "FileExtension"),
        ("redirect_url", "RedirectUrl"),
        ("synchronization_count", "SyncCount"),
    ];
    if !SUPPORTED.contains(&name) && !name.starts_with("MSHist") {
        return;
    }
    for record in database.records(table) {
        let headers = |column| {
            let data = record.bytes(column).filter(|_| name == "Content")?;
            let text = std::str::from_utf8(&data).ok()?;
            let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).map(str::trim).collect();
            Some(format!("[{}]", lines.join("; ")))
        };
        let url = record.text("Url").filter(|u| u.starts_with(|c: char| c >= ' ' && c != '\x7f'));
        let event = EventData::new("msie:webcache:container")
            .with("access_time", webcache_time(&record, "AccessedTime"))
            .with("creation_time", webcache_time(&record, "CreationTime"))
            .with("expiration_time", webcache_time(&record, "ExpiryTime"))
            .with("modification_time", webcache_time(&record, "ModifiedTime"))
            .with("post_check_time", webcache_time(&record, "PostCheckTime"))
            .with("synchronization_time", webcache_time(&record, "SyncTime"))
            .with("request_headers", headers("RequestHeaders"))
            .with("response_headers", headers("ResponseHeaders"))
            .with("url", url);
        ctx.emit("esedb/msie_webcache", with_fields(event, &record, FIELDS));
    }
}

fn parse_webcache_cookies(ctx: &Ctx, database: &Database, table: &str) {
    const FIELDS: Fields = &[
        ("container_identifier", "ContainerId"),
        ("entry_identifier", "EntryId"),
        ("flags", "Flags"),
        ("request_domain", "RDomain"),
    ];
    for record in database.records(table) {
        let text = |name| {
            let data = record.bytes(name)?;
            Some(std::str::from_utf8(&data).ok()?.trim_end_matches('\0').to_owned())
        };
        let event = EventData::new("msie:webcache:cookie")
            .with("cookie_hash", record.bytes("CookieHash").map(|d| hex(&d)))
            .with("cookie_name", text("Name"))
            .with("cookie_value", text("Value"))
            .with("cookie_value_raw", record.bytes("Value").map(|d| hex(&d)))
            .with("expiration_time", webcache_time(&record, "Expires"))
            .with("modification_time", webcache_time(&record, "LastModified"));
        ctx.emit("esedb/msie_webcache", with_fields(event, &record, FIELDS));
    }
}

fn parse_user_access_logging(ctx: &Ctx, database: &Database) {
    const CHAIN: &str = "esedb/user_access_logging";
    let identifier = |record: &Record, name| {
        record.bytes(name).filter(|d| d.len() == 16).map(|d| format!("{{{}}}", guid(&d)))
    };

    // The names of the roles are stored in a separate database.
    let mut roles = HashMap::new();
    let system_identity = ctx.entry.sibling("SystemIdentity.mdb").and_then(|e| e.read().ok());
    match system_identity.as_deref().map(Database::open) {
        Some(Ok(database)) => {
            for record in database.records("ROLE_IDS") {
                if let (Some(role), Some(name)) = (identifier(&record, "RoleGuid"), record.text("RoleName")) {
                    roles.insert(role, name);
                }
            }
            for record in database.records("SYSTEM_IDENTITY") {
                const FIELDS: Fields = &[
                    ("operating_system_build", "OSBuildNumber"),
                    ("system_dns_hostname", "SystemDNSHostName"),
                    ("system_domain_name", "SystemDomainName"),
                ];
                let event = EventData::new("windows:user_access_logging:system_identity")
                    .with("creation_time", filetime(&record, "CreationTime"));
                ctx.emit(CHAIN, with_fields(event, &record, FIELDS));
            }
        }
        Some(Err(e)) => ctx.warn(CHAIN, format!("unable to open SystemIdentity.mdb with error: {}", e)),
        None => ctx.warn(CHAIN, "unable to open SystemIdentity.mdb"),
    }
    let role_name =
        |role: &Option<String>| role.as_ref().and_then(|r| roles.get(r)).map_or("Unknown", String::as_str).to_owned();

    for record in database.records("CLIENTS") {
        const FIELDS: Fields = &[
            ("authenticated_username", "AuthenticatedUserName"),
            ("client_name", "ClientName"),
            ("total_accesses", "TotalAccesses"),
        ];
        let address = record.bytes("Address").and_then(|d| match d.len() {
            4 => d.array::<4>(0).ok().map(|a| std::net::Ipv4Addr::from(a).to_string()),
            _ => d.array::<16>(0).ok().map(|a| crate::bytes::ipv6(&a)),
        });
        let role = identifier(&record, "RoleGuid");
        let event = EventData::new("windows:user_access_logging:clients")
            .with("access_time", filetime(&record, "LastAccess"))
            .with("insert_time", filetime(&record, "InsertDate"))
            .with("role_name", role_name(&role))
            .with("role_identifier", role)
            .with("source_ip_address", address)
            .with("tenant_identifier", identifier(&record, "TenantId"));
        ctx.emit(CHAIN, with_fields(event, &record, FIELDS));
    }
    for record in database.records("DNS") {
        let address = record.bytes("Address").map(|d| String::from_utf8_lossy(&d).replace('\0', ""));
        let event = EventData::new("windows:user_access_logging:dns")
            .with("hostname", record.value("HostName"))
            .with("ip_address", address)
            .with("last_seen_time", filetime(&record, "LastSeen"));
        ctx.emit(CHAIN, event);
    }
    for record in database.records("ROLE_ACCESS") {
        let role = identifier(&record, "RoleGuid");
        let event = EventData::new("windows:user_access_logging:role_access")
            .with("first_seen_time", filetime(&record, "FirstSeen"))
            .with("last_seen_time", filetime(&record, "LastSeen"))
            .with("role_name", role_name(&role))
            .with("role_identifier", role);
        ctx.emit(CHAIN, event);
    }
    for record in database.records("VIRTUALMACHINES") {
        let event = EventData::new("windows:user_access_logging:virtual_machines")
            .with("bios_identifier", identifier(&record, "BIOSGuid"))
            .with("creation_time", filetime(&record, "CreationTime"))
            .with("last_active_time", filetime(&record, "LastSeenActive"))
            .with("serial_number", record.value("SerialNumber"))
            .with("vm_identifier", identifier(&record, "VmGuid"));
        ctx.emit(CHAIN, event);
    }
}
