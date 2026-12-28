use crate::{
    models::{FieldMapping, ImportFormat, NewEvent, Severity},
    CoreError, Result,
};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const TIMESTAMP: &[&str] = &[
    "timestamp",
    "time",
    "datetime",
    "@timestamp",
    "event_time",
    "TimeCreated",
    "UtcTime",
];
const SEVERITY: &[&str] = &["severity", "level", "priority", "loglevel"];
const SOURCE: &[&str] = &["source", "log_source", "provider", "channel"];
const EVENT_TYPE: &[&str] = &["event_type", "eventType", "type", "event_id", "EventID"];
const HOST: &[&str] = &["host", "hostname", "computer", "Computer", "device"];
const USER: &[&str] = &["user", "username", "account", "UserName"];
const SOURCE_IP: &[&str] = &["source_ip", "sourceIp", "src_ip", "src", "SourceIp"];
const DESTINATION_IP: &[&str] = &[
    "destination_ip",
    "destinationIp",
    "dst_ip",
    "dst",
    "DestinationIp",
];
const MESSAGE: &[&str] = &[
    "message",
    "msg",
    "description",
    "command_line",
    "CommandLine",
];

pub(super) fn suggest_mapping(fields: &[String], current: &FieldMapping) -> FieldMapping {
    let find = |current: &Option<String>, aliases: &[&str]| {
        current.clone().or_else(|| {
            aliases.iter().find_map(|alias| {
                fields
                    .iter()
                    .find(|field| field.eq_ignore_ascii_case(alias))
                    .cloned()
            })
        })
    };
    FieldMapping {
        timestamp: find(&current.timestamp, TIMESTAMP),
        severity: find(&current.severity, SEVERITY),
        source: find(&current.source, SOURCE),
        event_type: find(&current.event_type, EVENT_TYPE),
        host: find(&current.host, HOST),
        user: find(&current.user, USER),
        source_ip: find(&current.source_ip, SOURCE_IP),
        destination_ip: find(&current.destination_ip, DESTINATION_IP),
        message: find(&current.message, MESSAGE),
    }
}

pub(super) fn normalize(
    raw: &mut String,
    number: u64,
    source: &str,
    mapping: &FieldMapping,
    format: ImportFormat,
    parsed: Option<Value>,
    frame: Option<crate::models::EvtxFrame>,
) -> Result<NewEvent> {
    let fields = match parsed {
        Some(parsed) => parsed,
        None => match format {
            ImportFormat::Json | ImportFormat::Jsonl => serde_json::from_str(raw)?,
            ImportFormat::Syslog => parse_syslog(raw)?,
            ImportFormat::Text => json!({"message": raw.as_str()}),
            ImportFormat::Xml | ImportFormat::Evtx => {
                return Err(CoreError::Validation(
                    "XML event could not be decoded".into(),
                ))
            }
            ImportFormat::Csv | ImportFormat::Tsv => {
                return Err(CoreError::Validation(
                    "CSV record could not be decoded".into(),
                ))
            }
        },
    };
    let object = fields
        .as_object()
        .ok_or_else(|| CoreError::Validation("Each event must be a JSON object".into()))?;
    if object.len() > 256 {
        return Err(CoreError::Validation(
            "Event has more than 256 top-level fields".into(),
        ));
    }
    let windows = format == ImportFormat::Evtx;
    let timestamp_value = lookup(
        object,
        &mapping.timestamp,
        if windows { &["TimeCreated"] } else { TIMESTAMP },
    )?;
    let timestamp = timestamp_value
        .filter(|value| {
            !value.is_null() && !value.as_str().is_some_and(|text| text.trim().is_empty())
        })
        .map(|value| crate::timed!(Timestamp, parse_timestamp(value)))
        .transpose()?;
    if windows && mapping.severity.as_deref() == Some("Level") && !object.contains_key("Level") {
        return Err(CoreError::Validation(
            "Mapped field 'Level' is missing from this record".into(),
        ));
    }
    let severity = scalar(
        if windows
            && mapping
                .severity
                .as_deref()
                .is_none_or(|name| name == "Level")
        {
            object.get("severity")
        } else {
            lookup(object, &mapping.severity, SEVERITY)?
        },
        "severity",
        256,
    )?
    .map(|text| parse_severity(&text))
    .transpose()?
    .unwrap_or_default();
    let get = |mapped: &Option<String>, aliases: &[&str], name: &str| {
        scalar(lookup(object, mapped, aliases)?, name, 256)
    };
    let record_source = get(
        &mapping.source,
        if windows {
            &["Provider", "Channel"]
        } else {
            SOURCE
        },
        "source",
    )?
    .unwrap_or_else(|| source.to_owned());
    let event_type = get(
        &mapping.event_type,
        if windows { &["EventID"] } else { EVENT_TYPE },
        "event type",
    )?;
    let host = get(
        &mapping.host,
        if windows { &["Computer"] } else { HOST },
        "host",
    )?;
    let user = get(
        &mapping.user,
        if windows {
            &["Security.UserID", "TargetUserName", "UserName"]
        } else {
            USER
        },
        "user",
    )?;
    let source_ip = get(&mapping.source_ip, SOURCE_IP, "source IP")?;
    let destination_ip = get(&mapping.destination_ip, DESTINATION_IP, "destination IP")?;
    for address in [&source_ip, &destination_ip].into_iter().flatten() {
        address.parse::<std::net::IpAddr>().map_err(|_| {
            CoreError::Validation(
                "Mapped IP fields must contain valid IPv4 or IPv6 addresses".into(),
            )
        })?;
    }
    let message = scalar(
        lookup(object, &mapping.message, MESSAGE)?,
        "message",
        super::MAX_RECORD_BYTES,
    )?
    .unwrap_or_else(|| {
        if windows {
            return String::new();
        }
        // A missing message stays visible through the raw record and field viewer.
        event_type
            .as_ref()
            .map(|kind| format!("Event {kind}"))
            .unwrap_or_else(|| "Structured event".to_owned())
    });
    let fingerprint = crate::timed!(
        Fingerprint,
        match (windows, &frame) {
            (true, Some(frame)) => super::evtx::fingerprint(frame, raw),
            (false, None) => format!("{:x}", Sha256::digest(raw.as_bytes())),
            _ => {
                return Err(CoreError::Validation(
                    "Record format and binary frame disagree".into(),
                ));
            }
        }
    );
    Ok(NewEvent {
        evtx: frame,
        timestamp,
        severity,
        source: record_source,
        event_type,
        host,
        user,
        source_ip,
        destination_ip,
        message,
        raw: std::mem::take(raw),
        fields,
        fingerprint,
        record_number: number,
    })
}

fn lookup<'a>(
    fields: &'a Map<String, Value>,
    mapped: &Option<String>,
    aliases: &[&str],
) -> Result<Option<&'a Value>> {
    if let Some(field) = mapped {
        return fields.get(field).map(Some).ok_or_else(|| {
            CoreError::Validation(format!(
                "Mapped field '{field}' is missing from this record"
            ))
        });
    }
    Ok(aliases.iter().find_map(|alias| {
        fields.get(*alias).or_else(|| {
            fields
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(alias))
                .map(|(_, value)| value)
        })
    }))
}

fn scalar(value: Option<&Value>, name: &str, max_bytes: usize) -> Result<Option<String>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let text = match value {
        Value::String(value) => value.trim().to_owned(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        _ => {
            return Err(CoreError::Validation(format!(
                "Mapped {name} must be a scalar value"
            )))
        }
    };
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > max_bytes {
        return Err(CoreError::Validation(format!(
            "Mapped {name} exceeds the {max_bytes} byte limit"
        )));
    }
    if name != "message" && text.chars().any(char::is_control) {
        return Err(CoreError::Validation(format!(
            "Mapped {name} must not contain control characters"
        )));
    }
    Ok(Some(text))
}

fn parse_timestamp(value: &Value) -> Result<i64> {
    let text = match value {
        Value::String(text) => text.trim().to_owned(),
        Value::Number(number) => number.to_string(),
        _ => {
            return Err(CoreError::Validation(
                "Timestamp must be an ISO timestamp or integer epoch".into(),
            ))
        }
    };
    if let Ok(epoch) = text.parse::<i64>() {
        let millis = if epoch.unsigned_abs() < 100_000_000_000 {
            epoch.checked_mul(1000)
        } else {
            Some(epoch)
        }
        .ok_or_else(|| CoreError::Validation("Timestamp is outside the supported range".into()))?;
        if DateTime::<Utc>::from_timestamp_millis(millis).is_none() {
            return Err(CoreError::Validation(
                "Timestamp is outside the supported range".into(),
            ));
        }
        return Ok(millis);
    }
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(&text) {
        return Ok(timestamp.timestamp_millis());
    }
    if let Ok(timestamp) = DateTime::parse_from_rfc2822(&text) {
        return Ok(timestamp.timestamp_millis());
    }
    for format in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S%.f",
    ] {
        if let Ok(timestamp) = NaiveDateTime::parse_from_str(&text, format) {
            return Ok(timestamp.and_utc().timestamp_millis());
        }
    }
    Err(CoreError::Validation(
        "Timestamp is invalid; use ISO 8601, RFC 2822, a UTC date-time, or an integer Unix epoch"
            .into(),
    ))
}

fn parse_severity(value: &str) -> Result<Severity> {
    match value.to_ascii_lowercase().as_str() {
        "critical" | "fatal" | "emerg" | "emergency" | "alert" | "0" | "1" | "2" => Ok(Severity::Critical),
        "high" | "error" | "err" | "3" => Ok(Severity::High),
        "medium" | "warning" | "warn" | "4" => Ok(Severity::Medium),
        "low" | "notice" | "5" => Ok(Severity::Low),
        "info" | "information" | "informational" | "debug" | "trace" | "unknown" | "6" | "7" => Ok(Severity::Info),
        _ => Err(CoreError::Validation("Severity is unrecognized; map critical, high, medium, low, info, or a standard Syslog level".into())),
    }
}

fn parse_syslog(raw: &str) -> Result<Value> {
    let (priority, rest) = if let Some(remainder) = raw.strip_prefix('<') {
        let (priority, rest) = remainder.split_once('>').ok_or_else(|| {
            CoreError::Validation("Syslog priority is missing its closing delimiter".into())
        })?;
        let priority = priority
            .parse::<u16>()
            .map_err(|_| CoreError::Validation("Syslog priority must be numeric".into()))?;
        if priority > 191 {
            return Err(CoreError::Validation(
                "Syslog priority must be between 0 and 191".into(),
            ));
        }
        (Some(priority), rest)
    } else {
        (None, raw)
    };
    let mut fields = Map::new();
    if let Some(priority) = priority {
        fields.insert("syslogPriority".into(), json!(priority));
        fields.insert("severity".into(), json!((priority % 8).to_string()));
    }
    // RFC 5424: version timestamp hostname app-name procid msgid structured-data [message].
    let parts: Vec<&str> = rest.splitn(7, ' ').collect();
    if parts.len() == 7 && parts[0].parse::<u8>().is_ok() {
        if parts[1] != "-" {
            fields.insert("timestamp".into(), json!(parts[1]));
        }
        if parts[2] != "-" {
            fields.insert("host".into(), json!(parts[2]));
        }
        fields.insert("appName".into(), json!(parts[3]));
        fields.insert("processId".into(), json!(parts[4]));
        fields.insert("messageId".into(), json!(parts[5]));
        let structured_and_message = parts[6];
        let message = if let Some(message) = structured_and_message.strip_prefix("- ") {
            message
        } else if structured_and_message == "-" {
            ""
        } else {
            skip_structured_data(structured_and_message)?
        };
        fields.insert("message".into(), json!(message));
        fields.insert(
            "structuredDataOriginal".into(),
            json!(structured_and_message),
        );
    } else {
        // RFC 3164 has no year or time zone. Preserve its text instead of inventing a date.
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        if tokens.len() >= 4
            && months.contains(&tokens[0])
            && tokens[1].parse::<u8>().is_ok()
            && tokens[2].contains(':')
        {
            fields.insert(
                "timestampOriginal".into(),
                json!(format!("{} {} {}", tokens[0], tokens[1], tokens[2])),
            );
            fields.insert("host".into(), json!(tokens[3]));
            let mut offset = 0;
            for _ in 0..4 {
                let tail = rest[offset..].trim_start();
                offset = rest.len() - tail.len();
                offset += tail.find(char::is_whitespace).unwrap_or(tail.len());
            }
            fields.insert("message".into(), json!(rest[offset..].trim_start()));
        } else {
            return Err(CoreError::Validation("Syslog record is neither RFC 5424 nor RFC 3164; select text format to preserve unstructured lines".into()));
        }
    }
    Ok(Value::Object(fields))
}

fn skip_structured_data(value: &str) -> Result<&str> {
    let bytes = value.as_bytes();
    let mut index = 0;
    while bytes.get(index) == Some(&b'[') {
        index += 1;
        let mut quoted = false;
        let mut escaped = false;
        let mut closed = false;
        while let Some(byte) = bytes.get(index).copied() {
            index += 1;
            if escaped {
                escaped = false;
                continue;
            }
            if byte == b'\\' && quoted {
                escaped = true;
            } else if byte == b'"' {
                quoted = !quoted;
            } else if byte == b']' && !quoted {
                closed = true;
                break;
            }
        }
        if !closed {
            return Err(CoreError::Validation(
                "Syslog structured data is not closed".into(),
            ));
        }
    }
    if index == 0 {
        return Err(CoreError::Validation(
            "Syslog structured data must be '-' or bracketed elements".into(),
        ));
    }
    Ok(value[index..].trim_start())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_offset_and_epochs_without_fabricating_missing_time() {
        let normalize_raw = |raw: &str| {
            normalize(
                &mut raw.to_owned(),
                1,
                "fixture",
                &FieldMapping::default(),
                ImportFormat::Jsonl,
                None,
                None,
            )
        };
        let offset = normalize_raw(
            r#"{"timestamp":"2025-01-01T07:00:00+07:00","severity":"WARN","message":"safe"}"#,
        )
        .unwrap();
        assert_eq!(offset.timestamp, Some(1_735_689_600_000));
        assert_eq!(offset.severity, Severity::Medium);
        assert_eq!(
            normalize_raw(r#"{"timestamp":1735689600}"#)
                .unwrap()
                .timestamp,
            offset.timestamp
        );
        assert_eq!(
            normalize_raw(r#"{"timestamp":1735689600000}"#)
                .unwrap()
                .timestamp,
            offset.timestamp
        );
        assert_eq!(
            normalize_raw(r#"{"message":"missing time"}"#)
                .unwrap()
                .timestamp,
            None
        );
        assert!(normalize_raw(r#"{"timestamp":"yesterday"}"#).is_err());
    }

    #[test]
    fn syslog_retains_unknown_year_and_parses_structured_escaping() {
        let classic = normalize(
            &mut "<34>Oct 11 22:14:15 host sshd: Failed login".to_owned(),
            1,
            "syslog",
            &FieldMapping::default(),
            ImportFormat::Syslog,
            None,
            None,
        )
        .unwrap();
        assert_eq!(classic.timestamp, None);
        assert_eq!(classic.host.as_deref(), Some("host"));
        assert_eq!(classic.severity, Severity::Critical);
        assert_eq!(classic.message, "sshd: Failed login");
        let modern = normalize(&mut r#"<165>1 2025-01-01T00:00:00Z host app 42 login [meta key="escaped\]value"] Login failed"#.to_owned(), 1, "syslog", &FieldMapping::default(), ImportFormat::Syslog, None, None).unwrap();
        assert_eq!(modern.message, "Login failed");
        assert!(modern.timestamp.is_some());
    }

    #[test]
    fn mapping_and_typed_fields_are_validated_per_record() {
        let mapping = FieldMapping {
            host: Some("device".into()),
            message: Some("detail".into()),
            ..Default::default()
        };
        let event = normalize(
            &mut r#"{"device":"workstation","detail":"message"}"#.to_owned(),
            1,
            "file",
            &mapping,
            ImportFormat::Json,
            None,
            None,
        )
        .unwrap();
        assert_eq!(event.host.as_deref(), Some("workstation"));
        assert!(normalize(
            &mut r#"{"detail":"message"}"#.to_owned(),
            1,
            "file",
            &mapping,
            ImportFormat::Json,
            None,
            None
        )
        .is_err());
        assert!(normalize(
            &mut r#"{"source_ip":"999.1.2.3"}"#.to_owned(),
            1,
            "file",
            &FieldMapping::default(),
            ImportFormat::Json,
            None,
            None
        )
        .is_err());
        assert!(normalize(
            &mut format!(r#"{{"host":"{}"}}"#, "x".repeat(257)),
            1,
            "file",
            &FieldMapping::default(),
            ImportFormat::Json,
            None,
            None
        )
        .is_err());
    }
}
