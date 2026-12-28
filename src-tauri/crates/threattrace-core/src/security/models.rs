//! Deterministic security contracts. Confidence, reputation, severity and verdict are independent.
use crate::models::{EventDetail, EventSummary, Severity};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleCondition {
    All {
        conditions: Vec<RuleCondition>,
    },
    Any {
        conditions: Vec<RuleCondition>,
    },
    Not {
        condition: Box<RuleCondition>,
    },
    Field {
        field: String,
        operator: String,
        value: String,
    },
    MaliciousIoc {
        hash_only: bool,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Aggregation {
    pub group_by: String,
    pub threshold: u32,
    pub window_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub severity: Severity,
    pub confidence: u32,
    pub log_source: Option<String>,
    pub condition: RuleCondition,
    pub aggregation: Option<Aggregation>,
    pub tags: Vec<String>,
    pub attack: Vec<String>,
    pub references: Vec<String>,
    pub version: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleRecord {
    #[serde(flatten)]
    pub definition: RuleDefinition,
    pub executions: u64,
    pub matches: u64,
    pub elapsed_micros: u64,
    pub updated_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleTestRequest {
    pub rule: RuleDefinition,
    pub event: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestResult {
    pub matched: bool,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: i64,
    pub event_id: i64,
    pub rule_id: String,
    pub rule_version: u32,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: u32,
    pub status: String,
    pub notes: String,
    pub evidence_event_ids: Vec<i64>,
    pub created_at: i64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertQuery {
    pub query: String,
    pub status: Option<String>,
    pub severity: Option<Severity>,
    pub cursor: Option<i64>,
    pub limit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertPage {
    pub items: Vec<Alert>,
    pub next_cursor: Option<i64>,
    pub total: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertUpdate {
    pub id: i64,
    pub status: String,
    pub notes: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertDetail {
    pub alert: Alert,
    pub event: EventDetail,
    pub rule: RuleDefinition,
    pub iocs: Vec<Ioc>,
    pub related_investigations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IocInput {
    pub kind: String,
    pub value: String,
    pub verdict: String,
    pub reputation: String,
    pub confidence: u32,
    #[serde(deserialize_with = "super::exchange::read_tags")]
    pub tags: Vec<String>,
    pub watchlist: bool,
    pub source: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ioc {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub verdict: String,
    pub reputation: String,
    pub confidence: u32,
    pub tags: Vec<String>,
    pub watchlist: bool,
    pub first_seen: i64,
    pub last_seen: i64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct IocQuery {
    pub query: String,
    pub kind: Option<String>,
    pub verdict: Option<String>,
    pub watchlist: Option<bool>,
    pub cursor: Option<i64>,
    pub limit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocPage {
    pub items: Vec<Ioc>,
    pub next_cursor: Option<i64>,
    pub total: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocSource {
    pub source: String,
    pub observed_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocDetail {
    pub ioc: Ioc,
    pub sources: Vec<IocSource>,
    pub events: Vec<EventSummary>,
    pub alerts: Vec<Alert>,
    pub investigations: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisCounts {
    pub events: u64,
    pub alerts: u64,
    pub iocs: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityOverview {
    pub total_alerts: u64,
    pub critical_alerts: u64,
    pub high_alerts: u64,
    pub medium_alerts: u64,
    pub low_alerts: u64,
    pub unique_iocs: u64,
    pub suspicious_ips: u64,
    pub malicious_domains: u64,
    pub active_investigations: u64,
    pub recent_alerts: Vec<Alert>,
    pub rules: Vec<RuleRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePage {
    pub items: Vec<RuleRecord>,
    pub next_cursor: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleVersion {
    pub definition: RuleDefinition,
    pub created_at: i64,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionPage {
    pub items: Vec<RuleVersion>,
    pub next_cursor: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IocOverview {
    pub total: u64,
    pub watchlist: u64,
    pub malicious: u64,
    pub suspicious: u64,
    pub needs_review: u64,
}
