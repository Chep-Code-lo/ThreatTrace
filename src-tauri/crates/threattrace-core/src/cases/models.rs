//! Typed investigation, evidence and correlation contracts. Times are UTC milliseconds.
use crate::models::{EventQuery, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationStatus {
    #[default]
    New,
    Triage,
    Investigating,
    AnalysisComplete,
    Resolved,
    Archived,
}
impl InvestigationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Triage => "triage",
            Self::Investigating => "investigating",
            Self::AnalysisComplete => "analysis_complete",
            Self::Resolved => "resolved",
            Self::Archived => "archived",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvestigationInput {
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub status: InvestigationStatus,
    pub assigned_analyst: String,
    pub tags: Vec<String>,
    pub findings: String,
    pub conclusion: String,
    pub recommendations: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Investigation {
    pub id: String,
    #[serde(flatten)]
    pub fields: InvestigationInput,
    pub created_at: i64,
    pub updated_at: i64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct InvestigationQuery {
    pub query: String,
    pub status: Option<InvestigationStatus>,
    pub severity: Option<Severity>,
    pub cursor: Option<String>,
    pub limit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationPage<T = Investigation> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    Event,
    Ioc,
    Alert,
    Evidence,
}
impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Ioc => "ioc",
            Self::Alert => "alert",
            Self::Evidence => "evidence",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactLink {
    pub investigation_id: String,
    pub kind: ArtifactKind,
    pub artifact_id: String,
    pub actor: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactReference {
    pub kind: ArtifactKind,
    pub id: String,
    pub attached_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalystNote {
    pub id: String,
    pub investigation_id: String,
    pub analyst: String,
    pub text: String,
    pub created_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteInput {
    pub investigation_id: String,
    pub analyst: String,
    pub text: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEntry {
    pub id: String,
    pub timestamp: Option<i64>,
    pub kind: String,
    pub title: String,
    pub reference_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relationship: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationshipGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationDetail {
    pub investigation: Investigation,
    pub artifacts: Vec<ArtifactReference>,
    pub notes: Vec<AnalystNote>,
    pub timeline: Vec<TimelineEntry>,
    pub graph: RelationshipGraph,
    pub artifacts_total: u64,
    pub notes_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceInput {
    pub source: String,
    pub description: String,
    pub actor: String,
    pub investigation_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub id: String,
    pub original_filename: String,
    pub size: u64,
    pub sha256: String,
    pub imported_at: i64,
    pub source: String,
    pub description: String,
    pub last_verified_at: Option<i64>,
    pub integrity: Option<bool>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceQuery {
    pub query: String,
    pub cursor: Option<String>,
    pub limit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidencePage {
    pub items: Vec<Evidence>,
    pub next_cursor: Option<String>,
    pub total: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustodyEntry {
    pub id: String,
    pub evidence_id: String,
    pub timestamp: i64,
    pub actor: String,
    pub operation: String,
    pub details: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDetail {
    pub evidence: Evidence,
    pub custody: Vec<CustodyEntry>,
    pub custody_total: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityResult {
    pub evidence_id: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub expected_size: u64,
    pub actual_size: u64,
    pub valid: bool,
    pub checked_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceManifest {
    pub version: u32,
    pub exported_at: i64,
    pub evidence: EvidenceDetail,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceJobStatus {
    Pending,
    Running,
    Completed,
    Cancelled,
    Failed,
}
impl EvidenceJobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceImportJob {
    pub id: String,
    pub name: String,
    pub status: EvidenceJobStatus,
    pub bytes_read: u64,
    pub total_bytes: u64,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub evidence_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationField {
    Host,
    User,
    ProcessId,
    ParentProcessId,
    SourceIp,
    DestinationIp,
    Ioc,
    EventType,
    RuleMatch,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrelationRequest {
    pub scope: EventQuery,
    pub fields: Vec<CorrelationField>,
    pub window_ms: u64,
    pub sequence: Vec<String>,
    pub max_events: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationGroup {
    pub id: String,
    pub relationship: String,
    pub value: String,
    pub event_ids: Vec<i64>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub hypothesis: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationResult {
    pub groups: Vec<CorrelationGroup>,
    pub events_examined: u64,
    pub total_matching_events: u64,
    pub truncated: bool,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationPage {
    pub request: CorrelationRequest,
    pub result: CorrelationResult,
    pub group_count: usize,
    pub timeline: Vec<crate::models::EventSummary>,
    pub timeline_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationSummary {
    pub id: String,
    pub title: String,
    pub status: InvestigationStatus,
    pub severity: Severity,
    pub assigned_analyst: String,
    pub updated_at: i64,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseActivity {
    pub id: i64,
    pub timestamp: i64,
    pub action: String,
    pub actor: Option<String>,
    pub status: Option<String>,
    pub artifact_id: Option<String>,
    pub kind: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityPage {
    pub items: Vec<CaseActivity>,
    pub next_cursor: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceInspection {
    pub detail: EvidenceDetail,
    pub availability: String,
    pub cases: Vec<String>,
}
