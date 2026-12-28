use crate::models::EventQuery;
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackTactic {
    pub id: String,
    pub name: String,
    pub short_name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackTechnique {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub tactics: Vec<String>,
    pub description: String,
    pub references: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackDataset {
    pub version: String,
    pub source: String,
    pub tactics: Vec<AttackTactic>,
    pub techniques: Vec<AttackTechnique>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueCoverage {
    #[serde(flatten)]
    pub technique: AttackTechnique,
    pub mapped_rules: u64,
    pub enabled_rules: u64,
    pub observed_alerts: u64,
    pub related_events: u64,
    pub related_investigations: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackCoverage {
    pub version: String,
    pub source: String,
    pub tactics: Vec<AttackTactic>,
    pub techniques: Vec<TechniqueCoverage>,
    pub total_mapped: u64,
    pub total_observed: u64,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FeedInput {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub timeout_seconds: u32,
    pub cache_minutes: u32,
    pub sync_interval_minutes: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Feed {
    pub id: String,
    #[serde(flatten)]
    pub config: FeedInput,
    pub status: String,
    pub records: u64,
    pub last_synced_at: Option<i64>,
    pub error: Option<String>,
    pub credential_configured: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedError {
    pub record_number: u64,
    pub message: String,
    pub raw_excerpt: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedSyncResult {
    pub processed: u64,
    pub imported: u64,
    pub failed: u64,
    pub related_alerts: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntelResponse {
    pub provider_id: String,
    pub indicator: String,
    pub received_at: i64,
    pub from_cache: bool,
    pub data: serde_json::Value,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    Overview,
    Detection,
    Ioc,
    Investigation,
    Incident,
    Timeline,
    EvidenceInventory,
    Evidence,
    Attack,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Pdf,
    Html,
    Json,
    Csv,
    Markdown,
}
impl ReportFormat {
    pub fn extension(&self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Html => "html",
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Markdown => "md",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportRequest {
    pub kind: ReportKind,
    pub format: ReportFormat,
    pub title: String,
    pub analyst: String,
    pub scope: EventQuery,
    pub investigation_id: Option<String>,
    pub evidence_id: Option<String>,
    pub max_records: u32,
    pub draft: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRow {
    pub label: String,
    pub value: String,
    pub reference: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSection {
    pub title: String,
    pub rows: Vec<ReportRow>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDocument {
    pub version: u32,
    pub title: String,
    pub generated_at: i64,
    pub analyst: String,
    pub kind: ReportKind,
    pub scope: EventQuery,
    pub sections: Vec<ReportSection>,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiConfig {
    pub enabled: bool,
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    pub timeout_seconds: u32,
}
impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "ollama".into(),
            endpoint: "http://127.0.0.1:11434".into(),
            model: String::new(),
            timeout_seconds: 30,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiPreview {
    pub token: String,
    pub purpose: String,
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    pub payload: String,
    pub sha256: String,
    pub expires_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiRequest {
    pub purpose: String,
    pub artifact_kind: String,
    pub artifact_id: String,
    pub instructions: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformSettings {
    pub analyst: String,
    pub ai: AiConfig,
    pub remote_available: bool,
    pub ai_credential_configured: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub severity: String,
    pub version: u32,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueAlert {
    pub id: i64,
    pub title: String,
    pub severity: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub event_id: i64,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueCase {
    pub id: String,
    pub title: String,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueDetail {
    pub description: String,
    pub references: Vec<String>,
    pub rules: Vec<TechniqueRule>,
    pub alerts: Vec<TechniqueAlert>,
    pub cases: Vec<TechniqueCase>,
    pub next_cursor: Option<i64>,
}
