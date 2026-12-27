use super::models::*;
use crate::{models::DashboardFilter, CoreError, Database, Result};
use rusqlite::params;
const DATA: &str = include_str!("../../../../../resources/attack/enterprise.json");
impl Database {
    pub fn initialize_attack(&self) -> Result<()> {
        if self.connect()?.query_row(
            "SELECT EXISTS(SELECT1 FROM settings WHERE key='attack.dataset')"
                .replace("SELECT1", "SELECT 1")
                .as_str(),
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
        if filter.from.zip(filter.to).is_some_and(|(a, b)| a > b)
            || filter.severity.len() > 5
            || filter.source.as_ref().is_some_and(|v| v.len() > 256)
        {
            return Err(CoreError::Validation("Invalid coverage filters".into()));
        }
        let connection = self.connect()?;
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
        let mut stmt=connection.prepare("SELECT id,name,parent_id,tactics,description,reference_urls FROM attack_techniques ORDER BY id")?;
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
                        description: r.get::<_, String>(4)?.chars().take(4096).collect(),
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
        let rules = self.list_rules()?;
        let mut stmt=connection.prepare("SELECT a.id,a.event_id,a.rule_id FROM alerts a JOIN events e ON e.id=a.event_id WHERE (?1 IS NULL OR e.timestamp>=?1) AND (?2 IS NULL OR e.timestamp<=?2) AND (?3 IS NULL OR e.source=?3)")?;
        let alerts = stmt
            .query_map(params![filter.from, filter.to, filter.source], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for technique in &mut techniques {
            let mapped = rules
                .iter()
                .filter(|r| r.definition.attack.contains(&technique.technique.id))
                .collect::<Vec<_>>();
            technique.mapped_rules = mapped.len() as u64;
            technique.enabled_rules = mapped.iter().filter(|r| r.definition.enabled).count() as u64;
            let matched = alerts
                .iter()
                .filter(|(_, _, rule)| mapped.iter().any(|r| r.definition.id == *rule))
                .collect::<Vec<_>>();
            technique.observed_alerts = matched.len() as u64;
            technique.related_events = matched
                .iter()
                .map(|(_, event, _)| *event)
                .collect::<std::collections::BTreeSet<_>>()
                .len() as u64;
            let mut cases = std::collections::BTreeSet::new();
            for (id, _, _) in matched {
                let mut stmt = connection.prepare(
                    "SELECT investigation_id FROM investigation_alerts WHERE alert_id=?",
                )?;
                for row in stmt.query_map([id], |r| r.get::<_, String>(0))? {
                    cases.insert(row?);
                }
            }
            technique.related_investigations = cases.len() as u64;
        }
        let total_mapped = techniques.iter().filter(|v| v.mapped_rules > 0).count() as u64;
        let total_observed = techniques.iter().filter(|v| v.observed_alerts > 0).count() as u64;
        Ok(AttackCoverage{version:metadata["version"].as_str().unwrap_or("unknown").into(),source:metadata["source"].as_str().unwrap_or("").into(),tactics,techniques,total_mapped,total_observed,limitations:vec!["Rule mappings describe theoretical coverage. Observed alerts are rule matches, not confirmed ATT&CK activity.".into(),"Technique descriptions in the UI are bounded to4096 characters.".into()]})
    }
}
