use super::{models::*, repository::audit, rules};
use crate::{
    jobs::{BackgroundJob, JobService},
    models::EventQuery,
    CoreError, Database, Result,
};
use rusqlite::params;
use serde_json::{json, Value};
use std::time::Instant;
use tokio_util::sync::CancellationToken;
#[derive(Clone)]
pub struct AnalysisService {
    db: Database,
    jobs: JobService,
}
impl AnalysisService {
    pub fn new(db: Database) -> Self {
        Self {
            jobs: JobService::single_worker(db.clone()),
            db,
        }
    }
    pub fn active_count(&self) -> Result<usize> {
        self.jobs.active_count()
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.jobs.cancel(id)
    }
    pub fn jobs(&self) -> Result<Vec<BackgroundJob>> {
        self.jobs.list(Some("analysis"))
    }
    pub async fn start(&self, query: EventQuery) -> Result<BackgroundJob> {
        let db = self.db.clone();
        self.jobs
            .start(
                "analysis",
                "Offline detection and IOC extraction".into(),
                0,
                move |context| {
                    let mut counts = AnalysisCounts::default();
                    let rules = db.enabled_rules()?;
                    db.visit_analysis_ids(&query, &context, |ids| {
                        let result = db.analyze_with_rules(ids, &rules, &context.cancellation)?;
                        counts.events += result.events;
                        counts.alerts += result.alerts;
                        counts.iocs += result.iocs;
                        Ok(())
                    })?;
                    Ok(serde_json::to_string(&counts)?)
                },
            )
            .await
    }
}
impl Database {
    /// Analyze only committed original event IDs; extraction never changes existing verdicts.
    pub fn analyze_event_ids(&self, ids: &[i64]) -> Result<AnalysisCounts> {
        self.analyze_import_ids(ids, &CancellationToken::new())
    }
    pub(crate) fn analyze_import_ids(
        &self,
        ids: &[i64],
        token: &CancellationToken,
    ) -> Result<AnalysisCounts> {
        if token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        if ids.len() > 1000 || ids.iter().any(|v| *v <= 0) {
            return Err(CoreError::Validation(
                "Analysis batches must contain at most 1,000 positive IDs".into(),
            ));
        }
        if ids.is_empty() {
            return Ok(AnalysisCounts::default());
        }
        self.analyze_with_rules(ids, &self.enabled_rules()?, token)
    }
    fn enabled_rules(&self) -> Result<Vec<RuleDefinition>> {
        let rules = self
            .list_rules()?
            .into_iter()
            .filter(|r| r.definition.enabled)
            .map(|r| r.definition)
            .collect::<Vec<_>>();
        for rule in &rules {
            rules::validate_rule(rule)?;
        }
        Ok(rules)
    }
    fn analyze_with_rules(
        &self,
        ids: &[i64],
        rules: &[RuleDefinition],
        token: &CancellationToken,
    ) -> Result<AnalysisCounts> {
        if token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let mut connection = self.connect()?;
        let mut counts = AnalysisCounts::default();
        let columns = crate::db::SUMMARY_COLUMNS.replace("substr(e.message,1,4096)", "e.message");
        let projection = format!(
            "SELECT {columns},e.fields FROM events e WHERE e.id IN (?,?,?,?,?) ORDER BY e.id"
        );
        // Keep the same cancellation and commit boundaries. Accumulate metrics
        // per transaction so each rule touches SQLite only once per batch.
        let mut stats = vec![(0_i64, 0_i64); rules.len()];
        for batch in ids.chunks(5) {
            stats.fill((0, 0));
            if token.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let tx =
                connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            {
                // No raw records or binary frames are needed for analysis. Five
                // IDs share one prepared cursor and each row is consumed in turn.
                let mut statement = tx.prepare_cached(&projection)?;
                let mut params = [0i64; 5];
                params[..batch.len()].copy_from_slice(batch);
                let mut rows = statement.query(params)?;
                let mut found = 0;
                while let Some(row) = rows.next()? {
                    if token.is_cancelled() {
                        return Err(CoreError::Cancelled);
                    }
                    found += 1;
                    let event = crate::db::event_row(row)?;
                    let id = &event.id;
                    let mut data: Value = serde_json::from_str(&row.get::<_, String>(12)?)?;
                    let map = data.as_object_mut().ok_or_else(|| {
                        CoreError::Validation("Event fields must be structured".into())
                    })?;
                    let mut text = event.message.clone();
                    for value in map.values() {
                        let values = match value {
                            Value::Array(items) => items.as_slice(),
                            single => std::slice::from_ref(single),
                        };
                        for value in values.iter().filter_map(Value::as_str) {
                            text.push('\n');
                            text.push_str(value);
                        }
                    }
                    if let Value::Object(typed) = serde_json::to_value(&event)? {
                        map.extend(typed);
                    }
                    if text.len() > 4 * 1024 * 1024 {
                        return Err(CoreError::Validation(
                            "Event analysis text exceeds 4 MiB".into(),
                        ));
                    }
                    let extracted = super::extract_iocs(&text);
                    let now = chrono::Utc::now().timestamp_millis();
                    let mut linked = Vec::new();
                    for (kind, value) in extracted {
                        if token.is_cancelled() {
                            return Err(CoreError::Cancelled);
                        }
                        let added = tx.prepare_cached(
                            "INSERT OR IGNORE INTO iocs(kind,value,verdict,reputation,confidence,tags,watchlist,first_seen,last_seen)
                             VALUES(?,?,'unknown','Unassessed',0,'[]',0,?,?)"
                        )?.execute(params![kind, value, now, now])?;
                        counts.iocs += added as u64;
                        let ioc_id: i64 = tx
                            .prepare_cached("SELECT id FROM iocs WHERE kind=? AND value=?")?
                            .query_row(params![kind, value], |r| r.get(0))?;
                        let observed = tx.prepare_cached(
                            "INSERT OR IGNORE INTO ioc_observations(ioc_id,event_id,observed_at) VALUES(?,?,?)"
                        )?.execute(params![ioc_id, id, event.timestamp.unwrap_or(event.ingested_at)])?;
                        if observed > 0 {
                            tx.prepare_cached("UPDATE iocs SET last_seen=? WHERE id=?")?
                                .execute(params![now, ioc_id])?;
                            tx.prepare_cached(
                                "INSERT INTO ioc_sources(ioc_id,source,observed_at) VALUES(?,?,?)
                                 ON CONFLICT(ioc_id,source) DO UPDATE SET observed_at=excluded.observed_at"
                            )?.execute(params![ioc_id, event.source, now])?;
                        }
                        linked.push(ioc_id);
                    }
                    let (malicious, malicious_hash) = tx
                        .prepare_cached(
                            "SELECT count(*)>0, coalesce(max(i.kind IN ('md5','sha1','sha256')),0)
                         FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id
                         WHERE o.event_id=? AND i.verdict='malicious'",
                        )?
                        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    for (rule, (matches, micros)) in rules.iter().zip(&mut stats) {
                        let started = Instant::now();
                        let mut evidence = vec![*id];
                        let mut matched = rule
                            .log_source
                            .as_ref()
                            .is_none_or(|source| source == &event.source)
                            && rules::matches(&rule.condition, &data, malicious, malicious_hash);
                        if matched {
                            if let Some(aggregation) = &rule.aggregation {
                                matched = false;
                                if let Some(timestamp) = event.timestamp {
                                    let group = rules::field(
                                        &data,
                                        if aggregation.group_by == "source_ip" {
                                            "sourceIp"
                                        } else {
                                            &aggregation.group_by
                                        },
                                    )
                                    .and_then(Value::as_str);
                                    if let Some(group) = group.filter(|v| !v.is_empty()) {
                                        let column = match aggregation.group_by.as_str() {
                                            "host" => "host",
                                            "user" => "user",
                                            _ => "source_ip",
                                        };
                                        let lower =
                                            timestamp.saturating_sub(aggregation.window_ms as i64);
                                        // Match normalized candidates with the same predicate as
                                        // the triggering event. Retain at most 1,000 IDs, including
                                        // the trigger, even when a window contains millions of rows.
                                        let columns = crate::db::SUMMARY_COLUMNS
                                            .replace("substr(e.message,1,4096)", "e.message");
                                        let mut stmt = tx.prepare_cached(&format!(
                                    "SELECT {columns},e.fields,
                                     EXISTS(SELECT 1 FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id WHERE o.event_id=e.id AND i.verdict='malicious'),
                                     EXISTS(SELECT 1 FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id WHERE o.event_id=e.id AND i.verdict='malicious' AND i.kind IN ('md5','sha1','sha256'))
                                     FROM events e WHERE e.{column}=? AND e.timestamp BETWEEN ? AND ? AND e.id<? ORDER BY e.timestamp DESC,e.id DESC"
                                ))?;
                                        let mut rows =
                                            stmt.query(params![group, lower, timestamp, id])?;
                                        while let Some(row) = rows.next()? {
                                            if token.is_cancelled() {
                                                return Err(CoreError::Cancelled);
                                            }
                                            let candidate = crate::db::event_row(row)?;
                                            if rule
                                                .log_source
                                                .as_ref()
                                                .is_some_and(|s| s != &candidate.source)
                                            {
                                                continue;
                                            }
                                            let mut fields: Value =
                                                serde_json::from_str(&row.get::<_, String>(12)?)?;
                                            let object =
                                                fields.as_object_mut().ok_or_else(|| {
                                                    CoreError::Validation(
                                                        "Event fields must be structured".into(),
                                                    )
                                                })?;
                                            if let Value::Object(typed) =
                                                serde_json::to_value(&candidate)?
                                            {
                                                object.extend(typed);
                                            }
                                            if rules::matches(
                                                &rule.condition,
                                                &fields,
                                                row.get(13)?,
                                                row.get(14)?,
                                            ) {
                                                evidence.push(candidate.id);
                                                if evidence.len() == 1000 {
                                                    break;
                                                }
                                            }
                                        }
                                        evidence.reverse();
                                        matched = evidence.len() >= aggregation.threshold as usize;
                                    }
                                }
                            }
                        }
                        let elapsed = started.elapsed().as_micros().min(i64::MAX as u128) as i64;
                        *matches += i64::from(matched);
                        *micros = micros.saturating_add(elapsed);
                        if matched {
                            let inserted = tx.prepare_cached(
                                "INSERT OR IGNORE INTO alerts(event_id,rule_id,rule_version,title,description,severity,confidence,evidence_event_ids,created_at)
                                 VALUES(?,?,?,?,?,?,?,?,?)"
                            )?.execute(params![id,rule.id,rule.version,rule.name,rule.description,
                                rule.severity.as_str(),rule.confidence,serde_json::to_string(&evidence)?,now])?;
                            counts.alerts += inserted as u64;
                            let alert_id: i64 = tx.prepare_cached(
                                "SELECT id FROM alerts WHERE event_id=? AND rule_id=? AND rule_version=?"
                            )?.query_row(params![id, rule.id, rule.version], |r| r.get(0))?;
                            for ioc_id in &linked {
                                tx.prepare_cached(
                                    "INSERT OR IGNORE INTO alert_iocs(alert_id,ioc_id) VALUES(?,?)",
                                )?
                                .execute(params![alert_id, ioc_id])?;
                            }
                            if inserted > 0 {
                                audit(
                                    &tx,
                                    "alert_generated",
                                    "alert",
                                    &alert_id.to_string(),
                                    json!({"rule":rule.id,"eventId":id,"hypothesis":true}),
                                )?;
                            }
                        }
                    }
                    counts.events += 1;
                }
                if found != batch.len() {
                    return Err(CoreError::Validation(
                        "Analysis requires distinct, existing event IDs.".into(),
                    ));
                }
            }
            if token.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            {
                let mut update = tx.prepare_cached(
                    "UPDATE detection_rules SET executions=executions+?,matches=matches+?,elapsed_micros=elapsed_micros+? WHERE id=?"
                )?;
                for (rule, (matches, micros)) in rules.iter().zip(&stats) {
                    if token.is_cancelled() {
                        return Err(CoreError::Cancelled);
                    }
                    update.execute(params![batch.len() as i64, matches, micros, rule.id])?;
                }
            }
            tx.commit()?;
        }
        self.invalidate()?;
        Ok(counts)
    }
    pub fn observe_ioc(&self, id: i64, event_id: i64, source: &str) -> Result<()> {
        let connection = self.connect()?;
        let now = chrono::Utc::now().timestamp_millis();
        connection.execute(
            "INSERT OR IGNORE INTO ioc_observations(ioc_id,event_id,observed_at) VALUES(?,?,?)",
            params![id, event_id, now],
        )?;
        connection.execute("INSERT INTO ioc_sources(ioc_id,source,observed_at) VALUES(?,?,?) ON CONFLICT(ioc_id,source) DO UPDATE SET observed_at=excluded.observed_at",params![id,source,now])?;
        self.invalidate()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{import::ImportService, models::*};
    #[tokio::test]
    async fn detection_and_iocs_are_persistent_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("test.db")).unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path,"{\"message\":\"powershell.exe -EncodedCommand abc https://example.com/a\",\"source_ip\":\"192.0.2.1\"}\n").unwrap();
        let service = ImportService::new(db.clone());
        let job = service
            .start(path, "DEMO".into(), ImportOptions::default())
            .await
            .unwrap();
        for _ in 0..500 {
            let status = db.get_import_job(&job.id).unwrap();
            if matches!(
                status.status,
                ImportStatus::Completed | ImportStatus::Failed
            ) {
                assert_eq!(status.status, ImportStatus::Completed);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let ids = db
            .query_events(&EventQuery::default())
            .unwrap()
            .items
            .iter()
            .map(|v| v.id)
            .collect::<Vec<_>>();
        db.analyze_event_ids(&ids).unwrap();
        let alerts = db.query_alerts(&AlertQuery::default()).unwrap();
        assert!(alerts.total >= 2);
        let before = alerts.total;
        db.analyze_event_ids(&ids).unwrap();
        assert_eq!(
            db.query_alerts(&AlertQuery::default()).unwrap().total,
            before
        );
        let iocs = db.query_iocs(&IocQuery::default()).unwrap();
        assert!(iocs.items.iter().all(|i| i.verdict == "unknown"));
        assert!(iocs.items.iter().any(|i| i.kind == "ipv4"));
        let alert = alerts.items[0].clone();
        assert!(db
            .update_alert(&AlertUpdate {
                id: alert.id,
                status: "false_positive".into(),
                notes: "".into()
            })
            .is_err());
        db.update_alert(&AlertUpdate {
            id: alert.id,
            status: "false_positive".into(),
            notes: "Reviewed test fixture".into(),
        })
        .unwrap();
        assert_eq!(db.alert(alert.id).unwrap().status, "false_positive");
    }
}
