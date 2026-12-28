use super::models::*;
use crate::{models::DashboardFilter, CoreError, Database, Result};
use rusqlite::{params, OptionalExtension};
use std::collections::HashMap;

// Alert mappings are immutable history. The active rule definition can change independently.
const MATCHES: &str = " FROM alerts a JOIN events e ON e.id=a.event_id
    JOIN rule_versions v ON v.rule_id=a.rule_id AND v.version=a.rule_version
    JOIN json_each(v.definition,'$.attack') m";
const FILTER:&str=" WHERE (?1 IS NULL OR e.timestamp>=?1) AND (?2 IS NULL OR e.timestamp<=?2)
    AND (?3 IS NULL OR e.source=?3) AND (?4='[]' OR a.severity IN (SELECT value FROM json_each(?4)))";
const CURRENT: &str = " FROM detection_rules r JOIN json_each(r.definition,'$.attack') m
    WHERE (?1='[]' OR r.severity IN (SELECT value FROM json_each(?1)))";
fn severity_filter(filter: &DashboardFilter) -> Result<String> {
    if filter.from.zip(filter.to).is_some_and(|(a, b)| a > b)
        || filter.severity.len() > 5
        || filter.source.as_ref().is_some_and(|v| v.len() > 256)
    {
        return Err(CoreError::Validation("Invalid coverage filters".into()));
    }
    Ok(serde_json::to_string(&filter.severity)?)
}
const DATA: &str = include_str!("../../../../../resources/attack/enterprise.json");
impl Database {
    pub fn initialize_attack(&self) -> Result<()> {
        if self.connect()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM settings WHERE key='attack.dataset')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        let dataset: AttackDataset = serde_json::from_str(DATA.trim_start_matches('\u{feff}'))?;
        self.import_attack(&dataset)
    }
    pub fn import_attack(&self, dataset: &AttackDataset) -> Result<()> {
        if dataset.version.is_empty()
            || dataset.version.len() > 64
            || dataset.tactics.len() > 32
            || dataset.techniques.len() > 2000
            || dataset.techniques.iter().any(|v| {
                v.id.len() > 16
                    || v.name.len() > 512
                    || v.description.len() > 32768
                    || v.tactics.len() > 32
                    || v.references.len() > 32
            })
        {
            return Err(CoreError::Validation(
                "ATT&CK dataset exceeds allowed limits".into(),
            ));
        }
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        tx.execute("DELETE FROM attack_techniques", [])?;
        tx.execute("DELETE FROM attack_tactics", [])?;
        for tactic in &dataset.tactics {
            tx.execute(
                "INSERT INTO attack_tactics(id,name,short_name,dataset_version) VALUES(?,?,?,?)",
                params![tactic.id, tactic.name, tactic.short_name, dataset.version],
            )?;
        }
        for technique in &dataset.techniques {
            tx.execute("INSERT INTO attack_techniques(id,name,parent_id,tactics,description,reference_urls,dataset_version) VALUES(?,?,?,?,?,?,?)",params![technique.id,technique.name,technique.parent_id,serde_json::to_string(&technique.tactics)?,technique.description,serde_json::to_string(&technique.references)?,dataset.version])?;
        }
        tx.execute("INSERT INTO settings(key,value) VALUES('attack.dataset',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[serde_json::json!({"version":dataset.version,"source":dataset.source}).to_string()])?;
        tx.commit()?;
        self.record_platform_audit(
            "attack_dataset_imported",
            "attack",
            serde_json::json!({"version":dataset.version,"techniques":dataset.techniques.len()}),
        )?;
        Ok(())
    }
    pub fn attack_coverage(&self, filter: &DashboardFilter) -> Result<AttackCoverage> {
        self.coverage(filter, false)
    }
    pub fn attack_matrix(&self, filter: &DashboardFilter) -> Result<AttackCoverage> {
        self.coverage(filter, true)
    }
    fn coverage(&self, filter: &DashboardFilter, compact: bool) -> Result<AttackCoverage> {
        let severity = severity_filter(filter)?;
        let database = self.connect()?;
        let connection = database.unchecked_transaction()?;
        let metadata: String = connection.query_row(
            "SELECT value FROM settings WHERE key='attack.dataset'",
            [],
            |r| r.get(0),
        )?;
        let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
        let mut stmt =
            connection.prepare("SELECT id,name,short_name FROM attack_tactics ORDER BY id")?;
        let tactics = stmt
            .query_map([], |r| {
                Ok(AttackTactic {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    short_name: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt=connection.prepare(if compact{
            "SELECT id,name,parent_id,tactics,'','[]' FROM attack_techniques ORDER BY id"
        }else{
            "SELECT id,name,parent_id,tactics,substr(description,1,4096),reference_urls FROM attack_techniques ORDER BY id"
        })?;
        let mut techniques = stmt
            .query_map([], |r| {
                let tactics: String = r.get(3)?;
                let references: String = r.get(5)?;
                Ok(TechniqueCoverage {
                    technique: AttackTechnique {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        parent_id: r.get(2)?,
                        tactics: serde_json::from_str(&tactics).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                3,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?,
                        description: r.get(4)?,
                        references: serde_json::from_str(&references).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                5,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?,
                    },
                    mapped_rules: 0,
                    enabled_rules: 0,
                    observed_alerts: 0,
                    related_events: 0,
                    related_investigations: 0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut by_id: HashMap<_, _> = techniques
            .iter_mut()
            .map(|t| (t.technique.id.clone(), t))
            .collect();
        let mut current = connection.prepare(&format!(
            "SELECT m.value,count(DISTINCT r.id),
            count(DISTINCT r.id) FILTER (WHERE r.enabled=1) {CURRENT} GROUP BY m.value"
        ))?;
        let mut rows = current.query([&severity])?;
        while let Some(row) = rows.next()? {
            if let Some(t) = by_id.get_mut(&row.get::<_, String>(0)?) {
                t.mapped_rules = row.get::<_, i64>(1)? as u64;
                t.enabled_rules = row.get::<_, i64>(2)? as u64;
            }
        }
        let mut observed = connection.prepare(&format!(
            "SELECT m.value,count(DISTINCT a.id),
            count(DISTINCT a.event_id),count(DISTINCT ia.investigation_id) {MATCHES}
            LEFT JOIN investigation_alerts ia ON ia.alert_id=a.id {FILTER} GROUP BY m.value"
        ))?;
        let mut rows = observed.query(params![filter.from, filter.to, filter.source, severity])?;
        while let Some(row) = rows.next()? {
            if let Some(t) = by_id.get_mut(&row.get::<_, String>(0)?) {
                t.observed_alerts = row.get::<_, i64>(1)? as u64;
                t.related_events = row.get::<_, i64>(2)? as u64;
                t.related_investigations = row.get::<_, i64>(3)? as u64;
            }
        }
        let total_mapped = techniques.iter().filter(|v| v.mapped_rules > 0).count() as u64;
        let total_observed = techniques.iter().filter(|v| v.observed_alerts > 0).count() as u64;
        Ok(AttackCoverage{version:metadata["version"].as_str().unwrap_or("unknown").into(),source:metadata["source"].as_str().unwrap_or("").into(),tactics,techniques,total_mapped,total_observed,limitations:vec!["Current mappings describe rule coverage. Historical alerts use their triggering version and require analyst review.".into(),"Severity filters the current rules and the original alert severity separately. Case counts include directly linked alerts.".into()]})
    }
}

impl Database {
    pub fn technique_detail(
        &self,
        id: &str,
        filter: &DashboardFilter,
        cursor: Option<i64>,
    ) -> Result<TechniqueDetail> {
        if id.len() > 16 || cursor.is_some_and(|i| i <= 0) {
            return Err(CoreError::Validation(
                "Invalid technique or alert cursor.".into(),
            ));
        }
        let severity = severity_filter(filter)?;
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let (description, refs): (String, String) = tx
            .query_row(
                "SELECT description,reference_urls FROM attack_techniques WHERE id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| {
                CoreError::NotFound("Technique not found in the local dataset.".into())
            })?;
        let mut stmt = tx.prepare(&format!(
            "SELECT DISTINCT r.id,r.name,r.enabled,r.severity,r.version {CURRENT}
            AND m.value=?2 ORDER BY r.id LIMIT 100"
        ))?;
        let rules = stmt
            .query_map(params![severity, id], |r| {
                Ok(TechniqueRule {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    enabled: r.get(2)?,
                    severity: r.get(3)?,
                    version: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt=tx.prepare(&format!("SELECT DISTINCT a.id,a.title,a.severity,a.rule_id,a.rule_version,a.event_id
            {MATCHES} {FILTER} AND m.value=?5 AND a.id < coalesce(?6,9223372036854775807) ORDER BY a.id DESC LIMIT 26"))?;
        let mut alerts = stmt
            .query_map(
                params![filter.from, filter.to, filter.source, severity, id, cursor],
                |r| {
                    Ok(TechniqueAlert {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        severity: r.get(2)?,
                        rule_id: r.get(3)?,
                        rule_version: r.get(4)?,
                        event_id: r.get(5)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = alerts.len() > 25;
        alerts.truncate(25);
        let next_cursor = if more {
            alerts.last().map(|r| r.id)
        } else {
            None
        };
        let mut stmt=tx.prepare(&format!("SELECT DISTINCT c.id,c.title {MATCHES}
            JOIN investigation_alerts ia ON ia.alert_id=a.id JOIN investigations c ON c.id=ia.investigation_id
            {FILTER} AND m.value=?5 ORDER BY c.id LIMIT 100"))?;
        let cases = stmt
            .query_map(
                params![filter.from, filter.to, filter.source, severity, id],
                |r| {
                    Ok(TechniqueCase {
                        id: r.get(0)?,
                        title: r.get(1)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(TechniqueDetail {
            description,
            references: serde_json::from_str(&refs)?,
            rules,
            alerts,
            cases,
            next_cursor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Severity;
    #[test]
    fn historical_mappings_respect_severity_scope_and_cursors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("db"))?;
        let mut rule = db.get_rule("tt-encoded-command")?;
        let code = "T1059.001";
        assert!(rule.attack.iter().any(|v| v == code));
        let mut conn = db.connect()?;
        let tx = conn.transaction()?;
        tx.execute_batch("INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at) VALUES('demo','synthetic','jsonl','completed',1,1);
            INSERT INTO investigations VALUES('test','Case','','high','new','tester','[]','','','',1,1)")?;
        for id in 1..=27i64 {
            tx.execute("INSERT INTO events(timestamp,ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id)
                VALUES(1,1,'info','synthetic','test','text','{}',?,?,'demo')",params![format!("{id:064x}"),id])?;
            tx.execute("INSERT INTO alerts(event_id,rule_id,rule_version,title,description,severity,confidence,evidence_event_ids,created_at)
                VALUES(?,'tt-encoded-command',1,'synthetic','','high',90,'[]',1)",[id])?;
            tx.execute("INSERT INTO investigation_alerts VALUES('test',?,1)", [id])?;
        }
        tx.commit()?;
        rule.attack = vec!["T1059".into()];
        rule.version += 1;
        db.save_rule(&rule)?;
        let mut filter = DashboardFilter {
            severity: vec![Severity::High],
            ..Default::default()
        };
        let matrix = db.attack_matrix(&filter)?;
        let t = matrix
            .techniques
            .iter()
            .find(|t| t.technique.id == code)
            .expect("dataset technique");
        assert_eq!(
            (
                t.observed_alerts,
                t.related_events,
                t.related_investigations
            ),
            (27, 27, 1)
        );
        assert!(!db
            .technique_detail(code, &filter, None)?
            .rules
            .iter()
            .any(|r| r.id == rule.id));
        let detail = db.technique_detail(code, &filter, None)?;
        assert_eq!(detail.alerts.len(), 25);
        assert_eq!(detail.cases.len(), 1);
        assert!(detail.alerts.iter().all(|a| a.rule_version == 1));
        assert_eq!(
            db.technique_detail(code, &filter, detail.next_cursor)?
                .alerts
                .len(),
            2
        );
        assert!(db
            .technique_detail("T1059", &filter, None)?
            .alerts
            .is_empty());
        filter.source = Some("different".into());
        assert_eq!(db.attack_coverage(&filter)?.total_observed, 0);
        filter.source = None;
        filter.severity = vec![Severity::Info];
        assert_eq!(db.attack_matrix(&filter)?.total_observed, 0);
        assert!(db.technique_detail(code, &filter, None)?.alerts.is_empty());
        Ok(())
    }
}
