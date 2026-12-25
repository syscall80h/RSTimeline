//! Logs with one JSON object per line, mostly of cloud services and containers.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value as Json;

use crate::datetime::parse_iso8601;
use crate::engine::{Ctx, Error, Result};
use crate::value::{json_to_py_string, EventData, Value};

struct Plugin {
    name: &'static str,
    /// Tests if the first line is a record of the log.
    check: fn(&Json) -> bool,
    parse: fn(&Ctx, &Json) -> Option<EventData>,
}

static PLUGINS: [Plugin; 9] = [
    Plugin {
        name: "aws_cloudtrail_log",
        check: |json| get(json, "CloudTrailEvent").is_some() && has_time(json, "EventTime"),
        parse: |_, json| Some(parse_cloud_trail(json)),
    },
    Plugin {
        name: "azure_activity_log",
        check: |json| get(json, "subscription_id").is_some() && has_time(json, "event_timestamp"),
        parse: |_, json| {
            let mut event = EventData::new("azure:activitylog:entry");
            let attributes = [
                ("caller", "/caller"),
                ("client_ip", "/http_request/client_ip_address"),
                ("correlation_identifier", "/correlation_id"),
                ("event_data_identifier", "/event_data_id"),
                ("event_name", "/event_name/value"),
                ("level", "/level"),
                ("operation_identifier", "/operation_id"),
                ("operation_name", "/operation_name/value"),
                ("resource_group", "/resource_group_name"),
                ("resource_identifier", "/resource_id"),
                ("resource_provider", "/resource_provider_name/value"),
                ("resource_type", "/resource_type/value"),
                ("subscription_identifier", "/subscription_id"),
                ("tenant_identifier", "/tenant_id"),
            ];
            set_values(&mut event, json, &attributes);
            set_time(&mut event, "recorded_time", json, "event_timestamp", "us");
            Some(event)
        },
    },
    Plugin {
        name: "azure_application_gateway_access_log",
        check: |json| {
            let is_access = json.get("operationName").and_then(Json::as_str) == Some("ApplicationGatewayAccess");
            is_access && get(json, "properties").is_some() && has_time(json, "timeStamp")
        },
        parse: |_, json| {
            let mut event = EventData::new("azure:application_gateway_access:entry");
            let attributes = [
                ("client_ip", "/clientIP"),
                ("client_port", "/clientPort"),
                ("client_response_time", "/clientResponseTime"),
                ("request_host", "/host"),
                ("http_method", "/httpMethod"),
                ("http_status", "/httpStatus"),
                ("http_version", "/httpVersion"),
                ("instance_identifier", "/instanceId"),
                ("original_request_host", "/originalHost"),
                ("original_request_uri", "/originalRequestUriWithArgs"),
                ("received_bytes", "/receivedBytes"),
                ("request_query", "/requestQuery"),
                ("request_uri", "/requestUri"),
                ("sent_bytes", "/sentBytes"),
                ("server_response_latency", "/serverResponseLatency"),
                ("server_routed", "/serverRouted"),
                ("server_status", "/serverStatus"),
                ("ssl_cipher", "/sslCipher"),
                ("ssl_client_certificate_fingerprint", "/sslClientCertificateFingerprint"),
                ("ssl_client_certificate_issuer_name", "/sslClientCertificateIssuerName"),
                ("ssl_client_verify", "/sslClientVerify"),
                ("ssl_enabled", "/sslEnabled"),
                ("ssl_protocol", "/sslProtocol"),
                ("time_taken", "/timeTaken"),
                ("transaction_identifier", "/transactionId"),
                ("user_agent", "/userAgent"),
                ("waf_evaluation_time", "/WAFEvaluationTime"),
                ("waf_mode", "/WAFMode"),
            ];
            set_values(&mut event, json.get("properties").unwrap_or(&Json::Null), &attributes);
            set_time(&mut event, "recorded_time", json, "timeStamp", "us");
            Some(event)
        },
    },
    Plugin {
        name: "docker_container_config",
        check: |json| ["Config", "Driver", "ID"].into_iter().all(|name| get(json, name).is_some()),
        parse: |_, json| {
            let state = json.get("State").unwrap_or(&Json::Null);
            let name = json.pointer("/Config/Hostname").filter(|name| !is_empty(name));
            let mut event = EventData::new("docker:container:configuration");
            set_values(&mut event, json, &[("container_identifier", "/ID")]);
            event.set("container_name", name.map_or("Unknown container name".into(), Value::from));
            set_time(&mut event, "creation_time", json, "Created", "us");
            if state.get("FinishedAt").and_then(Json::as_str) != Some("0001-01-01T00:00:00Z") {
                set_time(&mut event, "end_time", state, "FinishedAt", "us");
            }
            set_time(&mut event, "start_time", state, "StartedAt", "us");
            Some(event)
        },
    },
    Plugin {
        name: "docker_container_log",
        check: |json| get(json, "log").is_some() && get(json, "stream").is_some() && has_time(json, "time"),
        parse: |ctx, json| {
            let mut event = EventData::new("docker:container:log:entry");
            event.set("container_identifier", directory_name(ctx));
            set_values(&mut event, json, &[("message_body", "/log"), ("log_source", "/stream")]);
            set_time(&mut event, "written_time", json, "time", "us");
            Some(event)
        },
    },
    Plugin {
        name: "docker_layer_config",
        check: |json| get(json, "container_config").is_some() && get(json, "docker_version").is_some(),
        parse: |ctx, json| {
            let arguments = json.pointer("/container_config/Cmd").and_then(Json::as_array);
            let command = arguments.filter(|arguments| !arguments.is_empty()).map(|arguments| {
                let arguments = arguments.iter().filter_map(Json::as_str).map(|text| text.replace('\t', ""));
                arguments.map(|text| text.trim().to_owned()).collect::<Vec<_>>().join(" ")
            });
            let mut event = EventData::new("docker:layer:configuration");
            event.set("command", command).set("layer_identifier", directory_name(ctx));
            set_time(&mut event, "creation_time", json, "created", "us");
            Some(event)
        },
    },
    Plugin {
        name: "gcp_log",
        check: |json| get(json, "logName").is_some() && has_time(json, "timestamp"),
        parse: |_, json| Some(parse_google_cloud(json)),
    },
    Plugin {
        name: "ios_application_privacy",
        check: |json| {
            let has = |pointer: &str| json.pointer(pointer).is_some_and(|value| !is_empty(value));
            has_time(json, "timeStamp")
                && match json.get("type").and_then(Json::as_str) {
                    Some("access") => has("/category") && has("/accessor/identifier"),
                    Some("networkActivity") => has("/domain") && has("/bundleID"),
                    _ => false,
                }
        },
        parse: |_, json| {
            let (data_type, attributes): (_, &[_]) = match json.get("type")?.as_str()? {
                "access" => (
                    "ios:app_privacy:access",
                    &[
                        ("accessor_identifier", "/accessor/identifier"),
                        ("accessor_identifier_type", "/accessor/identifierType"),
                        ("resource_category", "/category"),
                        ("resource_identifier", "/identifier"),
                    ],
                ),
                "networkActivity" => {
                    ("ios:app_privacy:network", &[("bundle_identifier", "/bundleID"), ("domain", "/domain")])
                }
                _ => return None,
            };
            let mut event = EventData::new(data_type);
            set_values(&mut event, json, attributes);
            set_time(&mut event, "recorded_time", json, "timeStamp", "us");
            Some(event)
        },
    },
    Plugin {
        name: "microsoft_audit_log",
        check: |json| {
            get(json, "Id").is_some() && get(json, "OrganizationId").is_some() && has_time(json, "CreationTime")
        },
        parse: |_, json| {
            let mut event = EventData::new("microsoft365:audit_log:entry");
            let attributes = [
                ("audit_record_identifier", "/Id"),
                ("application_access_context", "/AppAccessContext"),
                ("client_ip", "/ClientIP"),
                ("object_identifier", "/ObjectId"),
                ("operation_name", "/Operation"),
                ("organization_identifier", "/OrganizationId"),
                ("record_type", "/RecordType"),
                ("result_status", "/ResultStatus"),
                ("scope", "/Scope"),
                ("user_identifier", "/UserId"),
                ("user_key", "/UserKey"),
                ("user_type", "/UserType"),
                ("workload", "/Workload"),
            ];
            set_values(&mut event, json, &attributes);
            set_time(&mut event, "recorded_time", json, "CreationTime", "s");
            Some(event)
        },
    },
];

pub fn plugin_names() -> impl Iterator<Item = &'static str> {
    PLUGINS.iter().map(|plugin| plugin.name)
}

fn is_empty(json: &Json) -> bool {
    json.is_null() || json.as_str() == Some("")
}

fn get<'a>(json: &'a Json, name: &str) -> Option<&'a Json> {
    json.get(name).filter(|value| !is_empty(value))
}

fn get_text<'a>(json: &'a Json, name: &str) -> Option<&'a str> {
    get(json, name)?.as_str()
}

fn get_list<'a>(json: &'a Json, name: &str) -> &'a [Json] {
    json.get(name).and_then(Json::as_array).map_or(&[], |list| list)
}

fn has_time(json: &Json, name: &str) -> bool {
    get_text(json, name).is_some_and(|text| parse_iso8601(text, "us").is_some())
}

/// Sets attributes to the values at the JSON pointers.
fn set_values(event: &mut EventData, json: &Json, attributes: &[(&'static str, &str)]) {
    for (attribute, pointer) in attributes {
        if let Some(value) = json.pointer(pointer).filter(|value| !is_empty(value)) {
            event.set(attribute, value);
        }
    }
}

fn set_time(event: &mut EventData, attribute: &'static str, json: &Json, name: &str, precision: &str) {
    if let Some(value) = get(json, name) {
        let time = value.as_str().and_then(|text| parse_iso8601(text, precision));
        event.corrupted |= time.is_none();
        event.set(attribute, time);
    }
}

/// Name of the directory of the file, which is the identifier of a container or layer.
fn directory_name(ctx: &Ctx) -> Option<String> {
    ctx.entry.path.rsplit(ctx.entry.fs.separator()).nth(1).map(str::to_owned)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const MAXIMUM_CONSECUTIVE_FAILURES: usize = 20;
    let lines = || ctx.data.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii);
    if !ctx.data.trim_ascii_start().starts_with(b"{") {
        return Err(Error::WrongParser);
    }
    let first: Json = serde_json::from_slice(lines().next().unwrap_or(&[])).map_err(|_| Error::WrongParser)?;
    let mut is_supported = false;
    for plugin in PLUGINS.iter().filter(|plugin| (plugin.check)(&first)) {
        let chain = format!("jsonl/{}", plugin.name);
        if !ctx.app.enabled(&chain) {
            continue;
        }
        is_supported = true;
        let mut failures = 0;
        for (index, line) in lines().enumerate().filter(|(_, line)| !line.is_empty()) {
            let json = serde_json::from_slice::<Json>(line).ok().filter(Json::is_object);
            failures = if json.is_some() { 0 } else { failures + 1 };
            match json.and_then(|json| (plugin.parse)(ctx, &json)) {
                Some(event) => ctx.emit(&chain, event),
                None => ctx.warn(&chain, format_args!("unable to parse line: {}", index + 1)),
            }
            if failures > MAXIMUM_CONSECUTIVE_FAILURES {
                ctx.warn(&chain, "more than 20 consecutive lines could not be parsed");
                break;
            }
        }
    }
    if is_supported {
        Ok(())
    } else {
        Err(Error::WrongParser)
    }
}

fn parse_cloud_trail(json: &Json) -> EventData {
    let resources = get_list(json, "Resources").iter().filter_map(|resource| resource.get("ResourceName")?.as_str());
    let resources = Some(resources.collect::<Vec<_>>().join(", ")).filter(|resources| !resources.is_empty());
    let content = get_text(json, "CloudTrailEvent").unwrap_or("{}");
    let trail_event = serde_json::from_str::<Json>(content);

    let mut event = EventData::new("aws:cloudtrail:entry");
    event.corrupted = trail_event.is_err();
    event.set("cloud_trail_event", content).set("resources", resources);
    let attributes = [
        ("access_key", "/AccessKeyId"),
        ("event_name", "/EventName"),
        ("event_source", "/EventSource"),
        ("username", "/Username"),
    ];
    set_values(&mut event, json, &attributes);
    let attributes = [
        ("account_identifier", "/accountId"),
        ("source_ip", "/sourceIPAddress"),
        ("user_identity_arn", "/userIdentity/arn"),
    ];
    set_values(&mut event, &trail_event.unwrap_or(Json::Null), &attributes);
    set_time(&mut event, "recorded_time", json, "EventTime", "us");
    event
}

fn parse_google_cloud(json: &Json) -> EventData {
    static COMMAND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"command/(\S+)").unwrap());
    static INVOCATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"invocation-id/(\S+)").unwrap());
    let mut event = EventData::new("gcp:log:entry");
    let mut attributes = vec![
        ("container", "/jsonPayload/container"),
        ("event_subtype", "/jsonPayload/event_subtype"),
        ("event_type", "/jsonPayload/event_type"),
        ("filename", "/jsonPayload/filename"),
        ("log_name", "/logName"),
        ("message_body", "/jsonPayload/message"),
        ("resource_name", "/protoPayload/resourceName"),
        ("service_name", "/protoPayload/serviceName"),
        ("severity", "/severity"),
        ("text_payload", "/textPayload"),
        ("username", "/jsonPayload/actor/user"),
        ("principal_email", "/protoPayload/authenticationInfo/principalEmail"),
        ("principal_subject", "/protoPayload/authenticationInfo/principalSubject"),
        ("service_account_key_name", "/protoPayload/authenticationInfo/serviceAccountKeyName"),
        ("caller_ip", "/protoPayload/requestMetadata/callerIp"),
        ("user_agent", "/protoPayload/requestMetadata/callerSuppliedUserAgent"),
        ("request_account_identifier", "/protoPayload/request/account_id"),
        ("request_address", "/protoPayload/request/address"),
        ("request_description", "/protoPayload/request/description"),
        ("request_direction", "/protoPayload/request/direction"),
        ("request_email", "/protoPayload/request/email"),
        ("request_member", "/protoPayload/request/member"),
        ("request_name", "/protoPayload/request/name"),
        ("request_target_tags", "/protoPayload/request/targetTags"),
        ("firewall_source_ranges", "/protoPayload/request/sourceRanges"),
        ("service_account_display_name", "/protoPayload/request/service_account/display_name"),
    ];
    if json.pointer("/jsonPayload/event_subtype").is_none_or(is_empty) {
        attributes.push(("event_subtype", "/protoPayload/methodName"));
        attributes.push(("method_name", "/protoPayload/methodName"));
    }
    set_values(&mut event, json, &attributes);
    set_time(&mut event, "recorded_time", json, "timestamp", "us");

    // Attributes are only set if the list contains values.
    let mut set_list = |attribute: &'static str, values: Vec<Value>| {
        if !values.is_empty() {
            event.set(attribute, values);
        }
    };
    let texts = |list: &[Json], name: &str| -> Vec<Value> {
        list.iter().filter_map(|item| get(item, name)).map(Value::from).collect()
    };
    if let Some(labels) = json.pointer("/resource/labels").and_then(Json::as_object) {
        let labels = labels.iter().map(|(name, value)| format!("{}: {}", name, json_to_py_string(value)));
        set_list("resource_labels", labels.map(Value::from).collect());
    }

    let payload = json.get("protoPayload").unwrap_or(&Json::Null);
    let authentication = payload.get("authenticationInfo").unwrap_or(&Json::Null);
    let delegations: Vec<&str> = get_list(authentication, "serviceAccountDelegationInfo")
        .iter()
        .filter_map(|delegation| delegation.get("firstPartyPrincipal"))
        .filter_map(|principal| get_text(principal, "principalEmail").or_else(|| get_text(principal, "principalSubject")))
        .collect();
    set_list("service_account_delegation", delegations.iter().map(|text| Value::from(*text)).collect());
    set_list("permissions", texts(get_list(payload, "authorizationInfo"), "permission"));

    let request = payload.get("request").unwrap_or(&Json::Null);
    let mut rules = Vec::new();
    for (action, name) in [("ALLOW", "alloweds"), ("DENY", "denieds")] {
        for rule in get_list(request, name) {
            let protocol = get_text(rule, "IPProtocol").unwrap_or("None");
            let ports = get(rule, "ports").map_or("all".to_owned(), json_to_py_string);
            rules.push(format!("{}: {} {}", action, protocol, ports).into());
        }
    }
    set_list("firewall_rules", rules);
    let deltas = payload.pointer("/serviceData/policyDelta").map_or(&[][..], |delta| get_list(delta, "bindingDeltas"));
    let deltas = deltas.iter().map(|delta| {
        let value = |name| get_text(delta, name).unwrap_or("N/A");
        format!("{} {} with role {}", value("action"), value("member"), value("role")).into()
    });
    set_list("policy_deltas", deltas.collect());

    let request_type = request.get("@type").and_then(Json::as_str);
    let service = payload.get("serviceName").and_then(Json::as_str);
    if service == Some("compute.googleapis.com") && request_type == Some("type.googleapis.com/compute.instances.insert") {
        let images = get_list(request, "disks").iter().filter_map(|disk| get(disk.get("initializeParams")?, "sourceImage"));
        set_list("source_images", images.map(Value::from).collect());
        let accounts = get_list(request, "serviceAccounts");
        set_list("dcsa_emails", texts(accounts, "email"));
        set_list("dcsa_scopes", accounts.iter().flat_map(|account| get_list(account, "scopes")).map(Value::from).collect());
    }

    if let Some(status) = get(payload, "status").filter(|status| status.as_object().is_some_and(|status| !status.is_empty())) {
        set_list("status_reasons", texts(get_list(status, "details"), "reason"));
        event.set("status_code", get(status, "code").map_or(String::new(), json_to_py_string));
        event.set("message_body", get(status, "message").map_or(Value::None, Value::from));
    }
    if !delegations.is_empty() {
        event.set("delegation_chain", delegations.join("->"));
    }
    if let Some(user_agent) = payload.pointer("/requestMetadata/callerSuppliedUserAgent").and_then(Json::as_str) {
        let command = COMMAND.captures(user_agent).map(|found| found[1].replace('.', " "));
        let identity = INVOCATION.captures(user_agent).map(|found| found[1].to_owned());
        event.set("gcloud_command_partial", command).set("gcloud_command_identity", identity);
    }
    event
}
