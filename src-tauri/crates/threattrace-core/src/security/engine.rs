use super::{models::*, repository::audit, rules};
use crate::{
    jobs::{BackgroundJob, JobService},
    models::{EventQuery, SortDirection},
    CoreError, Database, Result,
};
use rusqlite::params;
use serde_json::{json, Value};
use std::time::Instant;
#[derive(Clone)]
pub struct AnalysisService {
    db: Database,
    jobs: JobService,
}
impl AnalysisService {
    pub fn new(db: Database) -> Self {
        Self {
            jobs: JobService::new(db.clone()),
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
        self.db.list_jobs(Some("analysis"))
    }
    pub async fn start(&self, mut query: EventQuery) -> Result<BackgroundJob> {
        query.cursor = None;
        query.limit = 20;
        query.direction = SortDirection::Asc;
        let db = self.db.clone();
        self.jobs
            .start(
                "analysis",
                "Offline detection and IOC extraction".into(),
                0,
                move |context| {
                    let mut counts = AnalysisCounts::default();
                    loop {
                        context.check()?;
                        let page = db.query_events(&query)?;
                        let ids = page.items.iter().map(|e| e.id).collect::<Vec<_>>();
                        let result = db.analyze_event_ids(&ids)?;
                        counts.events += result.events;
                        counts.alerts += result.alerts;
                        counts.iocs += result.iocs;
                        context.progress(counts.events, page.total)?;
                        match page.next_cursor {
                            Some(id) => query.cursor = Some(id),
                            None => break,
                        }
                    }
                    Ok(serde_json::to_string(&counts)?)
                },
            )
            .await
    }
}
impl Database {
    /// Analyze only committed original event IDs; extraction never changes existing verdicts.
    pub fn analyze_event_ids(&self, ids: &[i64]) -> Result<AnalysisCounts> {
        if ids.len() > 1000 || ids.iter().any(|v| *v <= 0) {
            return Err(CoreError::Validation(
                "Analysis batches must contain at most1000 positive IDs".into(),
            ));
        }
        if ids.is_empty() {
            return Ok(AnalysisCounts::default());
        }
        let rules = self
            .list_rules()?
            .into_iter()
            .filter(|r| r.definition.enabled)
            .map(|r| r.definition)
            .collect::<Vec<_>>();
        for rule in &rules {
            rules::validate_rule(rule)?;
        }
        self.analyze_with_rules(ids, &rules)
    }
    fn analyze_with_rules(&self, ids: &[i64], rules: &[RuleDefinition]) -> Result<AnalysisCounts> {
        if ids.len() > 5 {
            let _keep_database_open = self.connect()?;
            let mut total = AnalysisCounts::default();
            for batch in ids.chunks(5) {
                let counts = self.analyze_with_rules(batch, rules)?;
                total.events += counts.events;
                total.alerts += counts.alerts;
                total.iocs += counts.iocs;
            }
            return Ok(total);
        }
        let events = ids
            .iter()
            .map(|id| self.event_detail(*id))
            .collect::<Result<Vec<_>>>()?;
        let mut connection = self.connect()?;
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut counts = AnalysisCounts::default();
        for (id, event) in ids.iter().zip(events) {
            let mut data = event.fields.clone();
            if !data.is_object() {
                data = json!({});
            }
            let map = data
                .as_object_mut()
                .ok_or_else(|| CoreError::Validation("Event fields must be structured".into()))?;
            for (key, value) in serde_json::to_value(&event.event)?
                .as_object()
                .into_iter()
                .flat_map(|object| object.iter())
            {
                map.insert(key.clone(), value.clone());
            }
            let mut text = event.event.message.clone();
            for value in event
                .fields
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
            {
                if let Some(value) = value.as_str() {
                    text.push('\n');
                    text.push_str(value);
                }
            }
            if text.len() > 4 * 1024 * 1024 {
                return Err(CoreError::Validation(
                    "Event analysis text exceeds4MiB".into(),
                ));
            }
            let extracted = super::extract_iocs(&text);
            let now = chrono::Utc::now().timestamp_millis();
            let mut linked = Vec::new();
            for (kind, value) in extracted {
                let added=tx.execute("INSERT OR IGNORE INTO iocs(kind,value,verdict,reputation,confidence,tags,watchlist,first_seen,last_seen) VALUES(?,?,'unknown','Unassessed',0,'[]',0,?,?)",params![kind,value,now,now])?;
                counts.iocs += added as u64;
                let ioc_id: i64 = tx.query_row(
                    "SELECT id FROM iocs WHERE kind=? AND value=?",
                    params![kind, value],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "UPDATE iocs SET last_seen=? WHERE id=?",
                    params![now, ioc_id],
                )?;
                tx.execute("INSERT INTO ioc_sources(ioc_id,source,observed_at) VALUES(?,?,?) ON CONFLICT(ioc_id,source) DO UPDATE SET observed_at=excluded.observed_at",params![ioc_id,event.event.source,now])?;
                tx.execute("INSERT OR IGNORE INTO ioc_observations(ioc_id,event_id,observed_at) VALUES(?,?,?)",params![ioc_id,id,event.event.timestamp.unwrap_or(event.event.ingested_at)])?;
                linked.push(ioc_id);
            }
            let malicious:bool=tx.query_row("SELECT EXISTS(SELECT1 FROM iocs JOIN ioc_observations o ON o.ioc_id=iocs.id WHERE o.event_id=? AND verdict='malicious')".replace("SELECT1","SELECT 1").as_str(),[id],|r|r.get(0))?;
            let malicious_hash:bool=tx.query_row("SELECT EXISTS(SELECT1 FROM iocs JOIN ioc_observations o ON o.ioc_id=iocs.id WHERE o.event_id=? AND verdict='malicious' AND kind IN('md5','sha1','sha256'))".replace("SELECT1","SELECT 1").as_str(),[id],|r|r.get(0))?;
            for rule in rules {
                let started = Instant::now();
                let mut evidence = vec![*id];
                let mut matched = rule
                    .log_source
                    .as_ref()
                    .is_none_or(|source| source == &event.event.source)
                    && rules::matches(&rule.condition, &data, malicious, malicious_hash);
                if matched {
                    if let Some(aggregation) = &rule.aggregation {
                        matched = false;
                        if let Some(timestamp) = event.event.timestamp {
                            let group =
                                rules::field(&data, &aggregation.group_by).and_then(Value::as_str);
                            if let Some(group) = group.filter(|v| !v.is_empty()) {
                                let column = match aggregation.group_by.as_str() {
                                    "host" => "host",
                                    "user" => "user",
                                    _ => "source_ip",
                                };
                                let lower = timestamp.saturating_sub(aggregation.window_ms as i64);
                                let mut stmt=tx.prepare(&format!("SELECT id,fields,message FROM events WHERE {column}=? AND timestamp BETWEEN ? AND ? AND id<=? ORDER BY timestamp,id LIMIT 1001"))?;
                                let rows =
                                    stmt.query_map(params![group, lower, timestamp, id], |r| {
                                        Ok((
                                            r.get::<_, i64>(0)?,
                                            r.get::<_, String>(1)?,
                                            r.get::<_, String>(2)?,
                                        ))
                                    })?;
                                evidence.clear();
                                // Candidate event JSON can be several MiB. Retain only matching IDs.
                                for row in rows {
                                    let (other_id, fields, message) = row?;
                                    let mut other: Value = serde_json::from_str(&fields)?;
                                    if let Some(object) = other.as_object_mut() {
                                        object.insert("message".into(), Value::String(message));
                                    }
                                    if rules::matches(&rule.condition, &other, false, false) {
                                        evidence.push(other_id);
                                    }
                                }
                                matched = evidence.len() >= aggregation.threshold as usize;
                                evidence.truncate(1000);
                            }
                        }
                    }
                }
                let elapsed = started.elapsed().as_micros().min(i64::MAX as u128) as i64;
                tx.execute("UPDATE detection_rules SET executions=executions+1,matches=matches+?,elapsed_micros=elapsed_micros+? WHERE id=?",params![i64::from(matched),elapsed,rule.id])?;
                if matched {
                    let inserted=tx.execute("INSERT OR IGNORE INTO alerts(event_id,rule_id,rule_version,title,description,severity,confidence,evidence_event_ids,created_at) VALUES(?,?,?,?,?,?,?,?,?)",params![id,rule.id,rule.version,rule.name,rule.description,rule.severity.as_str(),rule.confidence,serde_json::to_string(&evidence)?,now])?;
                    counts.alerts += inserted as u64;
                    let alert_id: i64 = tx.query_row(
                        "SELECT id FROM alerts WHERE event_id=? AND rule_id=? AND rule_version=?",
                        params![id, rule.id, rule.version],
                        |r| r.get(0),
                    )?;
                    for ioc_id in &linked {
                        tx.execute(
                            "INSERT OR IGNORE INTO alert_iocs(alert_id,ioc_id) VALUES(?,?)",
                            params![alert_id, ioc_id],
                        )?;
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
        tx.commit()?;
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
