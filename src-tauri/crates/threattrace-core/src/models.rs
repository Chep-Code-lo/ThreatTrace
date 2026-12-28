use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    #[default]
    Info,
}
impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewEvent {
    #[serde(skip)]
    pub evtx: Option<EvtxFrame>,
    pub timestamp: Option<i64>,
    pub severity: Severity,
    pub source: String,
    pub event_type: Option<String>,
    pub host: Option<String>,
    pub user: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub message: String,
    pub raw: String,
    pub fields: Value,
    pub fingerprint: String,
    pub record_number: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventSummary {
    pub id: i64,
    pub timestamp: Option<i64>,
    pub ingested_at: i64,
    pub severity: Severity,
    pub source: String,
    pub event_type: Option<String>,
    pub host: Option<String>,
    pub user: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub message: String,
    pub import_job_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvtxProvenance {
    pub source_name: String,
    pub source_sha256: Option<String>,
    pub source_modified_at: Option<i64>,
    pub file_offset: String,
    pub parser: String,
    pub frame_hex: String,
}

#[derive(Debug, Clone)]
pub struct EvtxFrame {
    pub file_offset: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evtx: Option<EvtxProvenance>,
    #[serde(flatten)]
    pub event: EventSummary,
    pub raw: String,
    pub fields: Value,
    pub record_number: u64,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    Asc,
    #[default]
    Desc,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct EventQuery {
    pub query: String,
    pub severity: Vec<Severity>,
    pub source: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub cursor: Option<i64>,
    pub limit: u32,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPage {
    pub items: Vec<EventSummary>,
    pub next_cursor: Option<i64>,
    pub total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DashboardFilter {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub severity: Vec<Severity>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeverityCount {
    pub severity: Severity,
    pub count: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceCount {
    pub source: String,
    pub count: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineBucket {
    pub timestamp: i64,
    pub count: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseStatus {
    pub healthy: bool,
    pub journal_mode: String,
    pub schema_version: u32,
    pub database_bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dashboard {
    pub total_events: u64,
    pub total_imports: u64,
    pub unique_hosts: u64,
    pub severity_counts: Vec<SeverityCount>,
    pub timeline: Vec<TimelineBucket>,
    pub recent_events: Vec<EventSummary>,
    pub sources: Vec<SourceCount>,
    pub database: DatabaseStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ImportFormat {
    Json,
    Jsonl,
    Csv,
    Tsv,
    Syslog,
    Xml,
    Evtx,
    Text,
}
impl ImportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Syslog => "syslog",
            Self::Xml => "xml",
            Self::Evtx => "evtx",
            Self::Text => "text",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldMapping {
    pub timestamp: Option<String>,
    pub severity: Option<String>,
    pub source: Option<String>,
    pub event_type: Option<String>,
    pub host: Option<String>,
    pub user: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportOptions {
    pub format: Option<ImportFormat>,
    pub mapping: FieldMapping,
    pub deduplicate: bool,
    pub batch_size: usize,
}
impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            format: None,
            mapping: FieldMapping::default(),
            deduplicate: true,
            batch_size: 250,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImportStatus {
    Pending,
    Running,
    Completed,
    CompletedWithErrors,
    Cancelled,
    Failed,
}
impl ImportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::CompletedWithErrors => "completed_with_errors",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportJob {
    pub source_sha256: Option<String>,
    pub source_modified_at: Option<i64>,
    pub id: String,
    pub name: String,
    pub format: ImportFormat,
    pub status: ImportStatus,
    pub processed: u64,
    pub imported: u64,
    pub duplicates: u64,
    pub failed: u64,
    pub bytes_read: u64,
    pub total_bytes: u64,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub error: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportRecordError {
    pub record_number: u64,
    pub message: String,
    pub raw_excerpt: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub fields: Vec<String>,
    pub records: Vec<Value>,
    pub errors: Vec<String>,
    pub mapping: FieldMapping,
}

#[derive(Debug, Clone, Default)]
pub struct InsertOutcome {
    pub inserted: u64,
    pub duplicates: u64,
    pub inserted_ids: Vec<i64>,
}
