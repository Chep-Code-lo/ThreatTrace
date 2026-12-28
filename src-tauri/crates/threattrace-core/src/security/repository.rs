use super::{ioc::validate_input, models::*, rules::validate_rule};
use crate::{models::DashboardFilter, CoreError, Database, Result};
use rusqlite::{
    params, params_from_iter,
    types::{Type, Value},
    OptionalExtension, Row,
};
use serde::de::DeserializeOwned;
pub(super) fn decode<T: DeserializeOwned>(value: String, index: usize) -> rusqlite::Result<T> {
    serde_json::from_str(&value)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(e)))
}
pub(super) fn alert_row(row: &Row<'_>) -> rusqlite::Result<Alert> {
    Ok(Alert {
        id: row.get(0)?,
        event_id: row.get(1)?,
        rule_id: row.get(2)?,
        rule_version: row.get(3)?,
        title: row.get(4)?,
        description: row.get(5)?,
        severity: decode(
            serde_json::to_string(&row.get::<_, String>(6)?).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(6, Type::Text, Box::new(e))
            })?,
            6,
        )?,
        confidence: row.get(7)?,
        status: row.get(8)?,
        notes: row.get(9)?,
        evidence_event_ids: decode(row.get(10)?, 10)?,
        created_at: row.get(11)?,
    })
}
pub(super) fn ioc_row(row: &Row<'_>) -> rusqlite::Result<Ioc> {
    Ok(Ioc {
        id: row.get(0)?,
        kind: row.get(1)?,
        value: row.get(2)?,
        verdict: row.get(3)?,
        reputation: row.get(4)?,
        confidence: row.get(5)?,
        tags: decode(row.get(6)?, 6)?,
        watchlist: row.get(7)?,
        first_seen: row.get(8)?,
        last_seen: row.get(9)?,
    })
}
pub(super) const ALERT_COLUMNS:&str="a.id,a.event_id,a.rule_id,a.rule_version,a.title,a.description,a.severity,a.confidence,a.status,a.notes,a.evidence_event_ids,a.created_at";
pub(super) const IOC_COLUMNS: &str =
    "id,kind,value,verdict,reputation,confidence,tags,watchlist,first_seen,last_seen";
pub(super) const IOC_FILTER: &str = " WHERE value LIKE ?1 AND (?2 IS NULL OR kind=?2) AND (?3 IS NULL OR verdict=?3) AND (?4 IS NULL OR watchlist=?4)";
fn limit(value: u32) -> Result<u32> {
    if value > 100 {
        return Err(CoreError::Validation(
            "Pages contain at most100 records".into(),
        ));
    }
    Ok(if value == 0 { 50 } else { value })
}
fn check_status(value: &str) -> Result<()> {
    if !matches!(value, "new" | "triage" | "resolved" | "false_positive") {
        return Err(CoreError::Validation("Invalid alert status".into()));
    }
    Ok(())
}
pub(super) fn audit(
    connection: &rusqlite::Connection,
    action: &str,
    kind: &str,
    id: &str,
    details: serde_json::Value,
) -> Result<()> {
    connection.execute(
        "INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)",
        params![
            chrono::Utc::now().timestamp_millis(),
            action,
            kind,
            id,
            details.to_string()
        ],
    )?;
    Ok(())
}
impl Database {
    pub fn initialize_security(&self) -> Result<()> {
        if self.connect()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM settings WHERE key='security.builtins.v1')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        for rule in super::rules::default_rules() {
            if !self.connect()?.query_row(
                "SELECT EXISTS(SELECT1 FROM detection_rules WHERE id=?)"
                    .replace("SELECT1", "SELECT 1")
                    .as_str(),
                [&rule.id],
                |r| r.get::<_, bool>(0),
            )? {
                self.save_rule(&rule)?;
            }
        }
        self.connect()?.execute("INSERT INTO settings(key,value) VALUES('security.builtins.v1','true') ON CONFLICT(key) DO NOTHING",[])?;
        Ok(())
    }
    pub fn list_rules(&self) -> Result<Vec<RuleRecord>> {
        let connection = self.connect()?;
        self.rules_on(&connection)
    }

    pub(super) fn rules_on(&self, connection: &rusqlite::Connection) -> Result<Vec<RuleRecord>> {
        // Legacy workspaces can exceed new write limits. Refuse a partial
        // scan rather than silently omitting rules or allocating without bound.
        let oversized: bool = connection.query_row(
            "SELECT COUNT(*)>1024 OR coalesce(SUM(length(CAST(definition AS BLOB))),0)>8388608 FROM detection_rules", [], |r| r.get(0))?;
        if oversized {
            return Err(CoreError::Validation(
                "Rule registry exceeds 1024 rules or 8 MiB. Review the registry before analysis."
                    .into(),
            ));
        }
        self.rule_rows(connection, "", 1024)
    }

    pub fn query_rules(&self, cursor: Option<&str>) -> Result<RulePage> {
        let cursor = cursor.unwrap_or("");
        if cursor.len() > 128 {
            return Err(CoreError::Validation("Invalid rule cursor.".into()));
        }
        let conn = self.connect()?;
        let mut items = self.rule_rows(&conn, cursor, 26)?;
        let more = items.len() > 25;
        items.truncate(25);
        let next_cursor = if more {
            items.last().map(|item| item.definition.id.clone())
        } else {
            None
        };
        Ok(RulePage { items, next_cursor })
    }

    fn rule_rows(
        &self,
        connection: &rusqlite::Connection,
        after: &str,
        limit: u32,
    ) -> Result<Vec<RuleRecord>> {
        let mut stmt=connection.prepare("SELECT definition,executions,matches,elapsed_micros,updated_at FROM detection_rules WHERE id>? ORDER BY id LIMIT ?")?;
        let result = stmt
            .query_map(params![after, limit], |r| {
                Ok(RuleRecord {
                    definition: decode(r.get(0)?, 0)?,
                    executions: r.get::<_, i64>(1)?.max(0) as u64,
                    matches: r.get::<_, i64>(2)?.max(0) as u64,
                    elapsed_micros: r.get::<_, i64>(3)?.max(0) as u64,
                    updated_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }
    pub fn rule_versions(&self, id: &str, cursor: Option<u32>) -> Result<VersionPage> {
        if id.is_empty() || id.len() > 128 || cursor == Some(0) {
            return Err(CoreError::Validation(
                "Invalid rule identifier or version cursor.".into(),
            ));
        }
        let conn = self.connect()?;
        let mut statement=conn.prepare("SELECT definition,created_at FROM rule_versions WHERE rule_id=? AND version<? ORDER BY version DESC LIMIT 11")?;
        let mut items = statement
            .query_map(
                params![id, cursor.map(i64::from).unwrap_or(i64::MAX)],
                |row| {
                    Ok(RuleVersion {
                        definition: decode(row.get(0)?, 0)?,
                        created_at: row.get(1)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = items.len() > 10;
        items.truncate(10);
        let next_cursor = if more {
            items.last().map(|v| v.definition.version)
        } else {
            None
        };
        Ok(VersionPage { items, next_cursor })
    }
    pub fn get_rule(&self, id: &str) -> Result<RuleDefinition> {
        self.connect()?
            .query_row(
                "SELECT definition FROM detection_rules WHERE id=?",
                [id],
                |r| decode(r.get(0)?, 0),
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Rule does not exist".into()))
    }
    pub fn save_rule(&self, rule: &RuleDefinition) -> Result<RuleDefinition> {
        validate_rule(rule)?;
        let mut connection = self.connect()?;
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let previous: Option<(u32, String)> = tx
            .query_row(
                "SELECT version,definition FROM detection_rules WHERE id=?",
                [&rule.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let stored = rule.clone();
        let text = serde_json::to_string(&stored)?;
        if let Some((version, definition)) = previous {
            if definition == text {
                return Ok(stored);
            }
            if version.checked_add(1) != Some(rule.version) {
                return Err(CoreError::Validation(
                    "The rule changed. Reload it and submit the next version.".into(),
                ));
            }
        } else if rule.version != 1 {
            return Err(CoreError::Validation(
                "New rules start at version 1.".into(),
            ));
        }
        let exceeds:bool=tx.query_row(
            "SELECT COUNT(*)>=1024 OR coalesce(SUM(length(CAST(definition AS BLOB))),0)+?>8388608 FROM detection_rules WHERE id<>?",
            params![text.len() as i64,rule.id], |r|r.get(0))?;
        if exceeds {
            return Err(CoreError::Validation(
                "The rule registry is limited to 1024 rules and 8 MiB.".into(),
            ));
        }
        let now = chrono::Utc::now().timestamp_millis();
        tx.execute("INSERT INTO detection_rules(id,name,enabled,severity,confidence,version,definition,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,enabled=excluded.enabled,severity=excluded.severity,confidence=excluded.confidence,version=excluded.version,definition=excluded.definition,updated_at=excluded.updated_at",params![stored.id,stored.name,stored.enabled,stored.severity.as_str(),stored.confidence,stored.version,text,now])?;
        tx.execute(
            "INSERT INTO rule_versions(rule_id,version,definition,created_at) VALUES(?,?,?,?)",
            params![stored.id, stored.version, text, now],
        )?;
        audit(
            &tx,
            "rule_saved",
            "rule",
            &stored.id,
            serde_json::json!({"version":stored.version}),
        )?;
        tx.commit()?;
        self.invalidate()?;
        Ok(stored)
    }
    pub fn delete_rule(&self, id: &str, confirmed: bool) -> Result<()> {
        if !confirmed {
            return Err(CoreError::Validation("Confirm deleting the rule".into()));
        }
        let connection = self.connect()?;
        if connection.query_row(
            "SELECT EXISTS(SELECT1 FROM alerts WHERE rule_id=?)"
                .replace("SELECT1", "SELECT 1")
                .as_str(),
            [id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(CoreError::Validation(
                "Rules referenced by alerts must be disabled to preserve history".into(),
            ));
        }
        if connection.execute("DELETE FROM detection_rules WHERE id=?", [id])? == 0 {
            return Err(CoreError::NotFound("Rule does not exist".into()));
        }
        audit(
            &connection,
            "rule_deleted",
            "rule",
            id,
            serde_json::json!({}),
        )?;
        self.invalidate()
    }
    pub fn import_rule_definitions(&self, rules: &[RuleDefinition]) -> Result<u64> {
        if rules.len() > 100 {
            return Err(CoreError::Validation("Import at most100 rules".into()));
        }
        for rule in rules {
            validate_rule(rule)?;
        }
        for rule in rules {
            self.save_rule(rule)?;
        }
        Ok(rules.len() as u64)
    }
    pub fn export_rules_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(
            &self
                .list_rules()?
                .into_iter()
                .map(|r| r.definition)
                .collect::<Vec<_>>(),
        )?)
    }
    /// Use the event index to include matches even when unrelated alerts are newer.
    pub(crate) fn report_alerts(&self, ids: &[i64], limit: u32) -> Result<Vec<Alert>> {
        let connection = self.connect()?;
        let mut statement = connection.prepare(&format!(
            "SELECT {ALERT_COLUMNS} FROM alerts a WHERE a.event_id IN
             (SELECT value FROM json_each(?1)) ORDER BY a.id DESC LIMIT ?2"
        ))?;
        let rows = statement.query_map(params![serde_json::to_string(ids)?, limit], alert_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub fn query_alerts(&self, request: &AlertQuery) -> Result<AlertPage> {
        let page = limit(request.limit)?;
        if request.query.len() > 512 || request.cursor.is_some_and(|v| v <= 0) {
            return Err(CoreError::Validation(
                "Invalid alert search or cursor".into(),
            ));
        }
        if let Some(status) = &request.status {
            check_status(status)?;
        }
        let connection = self.connect()?;
        let mut condition = " WHERE (a.title LIKE ? OR a.description LIKE ?)".to_owned();
        let search = format!("%{}%", request.query);
        let mut values = vec![Value::Text(search.clone()), Value::Text(search)];
        if let Some(status) = &request.status {
            condition.push_str(" AND a.status=?");
            values.push(Value::Text(status.clone()));
        }
        if let Some(severity) = request.severity {
            condition.push_str(" AND a.severity=?");
            values.push(Value::Text(severity.as_str().into()));
        }
        let total: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM alerts a{condition}"),
            params_from_iter(values.iter()),
            |r| r.get(0),
        )?;
        if let Some(cursor) = request.cursor {
            condition.push_str(" AND a.id<?");
            values.push(Value::Integer(cursor));
        }
        values.push(Value::Integer(i64::from(page) + 1));
        let mut stmt = connection.prepare(&format!(
            "SELECT {ALERT_COLUMNS} FROM alerts a{condition} ORDER BY a.id DESC LIMIT ?"
        ))?;
        let mut items = stmt
            .query_map(params_from_iter(values.iter()), alert_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = items.len() > page as usize;
        items.truncate(page as usize);
        Ok(AlertPage {
            next_cursor: if more {
                items.last().map(|a| a.id)
            } else {
                None
            },
            items,
            total: total.max(0) as u64,
        })
    }
    pub fn update_alert(&self, request: &AlertUpdate) -> Result<Alert> {
        check_status(&request.status)?;
        if request.notes.len() > 8192
            || request.status == "false_positive" && request.notes.trim().is_empty()
        {
            return Err(CoreError::Validation(
                "False positives require a reason. Review notes are limited to 8 KiB.".into(),
            ));
        }
        let mut db = self.connect()?;
        let connection = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if connection.execute(
            "UPDATE alerts SET status=?,notes=? WHERE id=?",
            params![request.status, request.notes, request.id],
        )? == 0
        {
            return Err(CoreError::NotFound("Alert does not exist".into()));
        }
        audit(
            &connection,
            "alert_status_changed",
            "alert",
            &request.id.to_string(),
            serde_json::json!({"status":request.status,"reason":request.notes}),
        )?;
        connection.commit()?;
        self.invalidate()?;
        self.alert(request.id)
    }
    pub fn alert(&self, id: i64) -> Result<Alert> {
        self.connect()?
            .query_row(
                &format!("SELECT {ALERT_COLUMNS} FROM alerts a WHERE a.id=?"),
                [id],
                alert_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Alert does not exist".into()))
    }
    pub fn get_alert(&self, id: i64) -> Result<AlertDetail> {
        let alert = self.alert(id)?;
        let event = self.event_detail(alert.event_id)?;
        let connection = self.connect()?;
        let rule = connection.query_row(
            "SELECT definition FROM rule_versions WHERE rule_id=? AND version=?",
            params![alert.rule_id, alert.rule_version],
            |r| decode(r.get(0)?, 0),
        )?;
        let mut stmt=connection.prepare(&format!("SELECT {IOC_COLUMNS} FROM iocs WHERE id IN(SELECT ioc_id FROM alert_iocs WHERE alert_id=?) LIMIT100").replace("LIMIT100","LIMIT 100"))?;
        let iocs = stmt
            .query_map([id], ioc_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt = connection.prepare(
            "SELECT investigation_id FROM investigation_alerts WHERE alert_id=? LIMIT100"
                .replace("LIMIT100", "LIMIT 100")
                .as_str(),
        )?;
        let related_investigations = stmt
            .query_map([id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(AlertDetail {
            alert,
            event,
            rule,
            iocs,
            related_investigations,
        })
    }
    pub fn upsert_ioc(&self, input: &IocInput) -> Result<Ioc> {
        let id = self.apply_indicators(std::slice::from_ref(input))?;
        self.ioc(id)
    }
    pub(super) fn apply_indicators(&self, items: &[IocInput]) -> Result<i64> {
        let mut connection = self.connect()?;
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = chrono::Utc::now().timestamp_millis();
        let mut last_id = 0;
        {
            let mut write = tx.prepare_cached(
                "INSERT INTO iocs(kind,value,verdict,reputation,confidence,tags,watchlist,first_seen,last_seen)
                 VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,value) DO UPDATE SET
                 verdict=excluded.verdict,reputation=excluded.reputation,confidence=excluded.confidence,
                 tags=excluded.tags,watchlist=excluded.watchlist RETURNING id")?;
            let mut source = tx.prepare_cached("INSERT INTO ioc_sources(ioc_id,source,observed_at)
                 VALUES(?,?,?) ON CONFLICT(ioc_id,source) DO UPDATE SET observed_at=excluded.observed_at")?;
            for input in items {
                let value = validate_input(input)?;
                last_id = write.query_row(
                    params![
                        input.kind,
                        value,
                        input.verdict,
                        input.reputation,
                        input.confidence,
                        serde_json::to_string(&input.tags)?,
                        input.watchlist,
                        now,
                        now
                    ],
                    |r| r.get(0),
                )?;
                source.execute(params![last_id, input.source, now])?;
                audit(
                    &tx,
                    "ioc_updated",
                    "ioc",
                    &last_id.to_string(),
                    serde_json::json!({"verdict":input.verdict,"source":input.source}),
                )?;
            }
        }
        tx.commit()?;
        self.invalidate()?;
        Ok(last_id)
    }
    pub fn ioc(&self, id: i64) -> Result<Ioc> {
        self.connect()?
            .query_row(
                &format!("SELECT {IOC_COLUMNS} FROM iocs WHERE id=?"),
                [id],
                ioc_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("IOC does not exist".into()))
    }
    pub fn query_iocs(&self, request: &IocQuery) -> Result<IocPage> {
        let page = limit(request.limit)?;
        Self::validate_ioc_query(request)?;
        self.ioc_page(request, page)
    }
    pub(super) fn validate_ioc_query(request: &IocQuery) -> Result<()> {
        if request.query.len() > 512
            || request.kind.as_ref().is_some_and(|v| v.len() > 32)
            || request.verdict.as_ref().is_some_and(|v| v.len() > 32)
            || request.cursor.is_some_and(|v| v <= 0)
        {
            return Err(CoreError::Validation("Invalid IOC filters".into()));
        }
        Ok(())
    }
    fn ioc_page(&self, request: &IocQuery, page: u32) -> Result<IocPage> {
        let connection = self.connect()?;
        let condition = IOC_FILTER;
        let search = format!("%{}%", request.query);
        let total: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM iocs{condition}"),
            params![search, request.kind, request.verdict, request.watchlist],
            |r| r.get(0),
        )?;
        let mut stmt=connection.prepare(&format!("SELECT {IOC_COLUMNS} FROM iocs{condition} AND (?5 IS NULL OR id<?5) ORDER BY id DESC LIMIT ?6"))?;
        let mut items = stmt
            .query_map(
                params![
                    search,
                    request.kind,
                    request.verdict,
                    request.watchlist,
                    request.cursor,
                    page + 1
                ],
                ioc_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = items.len() > page as usize;
        items.truncate(page as usize);
        Ok(IocPage {
            next_cursor: if more {
                items.last().map(|a| a.id)
            } else {
                None
            },
            items,
            total: total.max(0) as u64,
        })
    }
    pub fn get_ioc(&self, id: i64) -> Result<IocDetail> {
        let ioc = self.ioc(id)?;
        let connection = self.connect()?;
        let mut stmt=connection.prepare("SELECT source,observed_at FROM ioc_sources WHERE ioc_id=? ORDER BY observed_at DESC LIMIT100".replace("LIMIT100","LIMIT 100").as_str())?;
        let sources = stmt
            .query_map([id], |r| {
                Ok(IocSource {
                    source: r.get(0)?,
                    observed_at: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt = connection.prepare(&format!(
            "SELECT {} FROM ioc_observations o JOIN events e ON e.id=o.event_id
             WHERE o.ioc_id=? ORDER BY o.event_id DESC LIMIT 50",
            crate::db::SUMMARY_COLUMNS
        ))?;
        let events = stmt
            .query_map([id], crate::db::event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt=connection.prepare(&format!("SELECT {ALERT_COLUMNS} FROM alerts a WHERE a.id IN(SELECT alert_id FROM alert_iocs WHERE ioc_id=?) ORDER BY a.id DESC LIMIT50").replace("LIMIT50","LIMIT 50"))?;
        let alerts = stmt
            .query_map([id], alert_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt = connection.prepare(
            "SELECT investigation_id FROM investigation_iocs WHERE ioc_id=? LIMIT100"
                .replace("LIMIT100", "LIMIT 100")
                .as_str(),
        )?;
        let investigations = stmt
            .query_map([id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(IocDetail {
            ioc,
            sources,
            events,
            alerts,
            investigations,
        })
    }
    pub fn delete_ioc(&self, id: i64, confirmed: bool) -> Result<()> {
        if !confirmed {
            return Err(CoreError::Validation(
                "Confirm deleting the indicator".into(),
            ));
        }
        let connection = self.connect()?;
        if connection.execute("DELETE FROM iocs WHERE id=?", [id])? == 0 {
            return Err(CoreError::NotFound("IOC does not exist".into()));
        }
        audit(
            &connection,
            "ioc_deleted",
            "ioc",
            &id.to_string(),
            serde_json::json!({}),
        )?;
        self.invalidate()
    }
    pub fn bulk_import_iocs(&self, items: &[IocInput]) -> Result<u64> {
        if items.len() > 1000 {
            return Err(CoreError::Validation(
                "Bulk imports are limited to 1,000 indicators per batch".into(),
            ));
        }
        self.apply_indicators(items)?;
        Ok(items.len() as u64)
    }
    pub fn security_overview(&self, filter: &DashboardFilter) -> Result<SecurityOverview> {
        self.overview(filter, true)
    }
    pub fn detection_overview(&self) -> Result<SecurityOverview> {
        self.overview(&DashboardFilter::default(), false)
    }
    fn overview(&self, filter: &DashboardFilter, include_rules: bool) -> Result<SecurityOverview> {
        let connection = self.connect()?;
        let mut condition=" WHERE (?1 IS NULL OR e.timestamp>=?1) AND (?2 IS NULL OR e.timestamp<=?2) AND (?3 IS NULL OR e.source=?3)".to_owned();
        let mut values = vec![
            filter.from.map(Value::Integer).unwrap_or(Value::Null),
            filter.to.map(Value::Integer).unwrap_or(Value::Null),
            filter
                .source
                .clone()
                .map(Value::Text)
                .unwrap_or(Value::Null),
        ];
        if !filter.severity.is_empty() {
            condition.push_str(" AND a.severity IN(");
            for (index, severity) in filter.severity.iter().enumerate() {
                if index > 0 {
                    condition.push(',');
                }
                condition.push('?');
                values.push(Value::Text(severity.as_str().into()));
            }
            condition.push(')');
        }
        let mut counts = [0_u64; 5];
        let mut stmt=connection.prepare(&format!("SELECT a.severity,COUNT(*) FROM alerts a JOIN events e ON e.id=a.event_id{condition} GROUP BY a.severity"))?;
        for row in stmt.query_map(params_from_iter(values.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (severity, count) = row?;
            let index = match severity.as_str() {
                "critical" => 0,
                "high" => 1,
                "medium" => 2,
                "low" => 3,
                _ => 4,
            };
            counts[index] = count.max(0) as u64;
        }
        let mut stmt=connection.prepare(&format!("SELECT {ALERT_COLUMNS} FROM alerts a JOIN events e ON e.id=a.event_id{condition} ORDER BY a.id DESC LIMIT8").replace("LIMIT8","LIMIT 8"))?;
        let recent_alerts = stmt
            .query_map(params_from_iter(values.iter()), alert_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let unique_iocs = connection
            .query_row("SELECT COUNT(*) FROM iocs", [], |r| r.get::<_, i64>(0))?
            .max(0) as u64;
        let suspicious_ips=connection.query_row("SELECT COUNT(*) FROM iocs WHERE kind IN('ipv4','ipv6') AND verdict IN('suspicious','malicious')",[],|r|r.get::<_,i64>(0))?.max(0) as u64;
        let malicious_domains = connection
            .query_row(
                "SELECT COUNT(*) FROM iocs WHERE kind='domain' AND verdict='malicious'",
                [],
                |r| r.get::<_, i64>(0),
            )?
            .max(0) as u64;
        let active_investigations=connection.query_row("SELECT COUNT(*) FROM investigations WHERE status IN('new','triage','investigating')",[],|r|r.get::<_,i64>(0))?.max(0) as u64;
        Ok(SecurityOverview {
            total_alerts: counts.iter().sum(),
            critical_alerts: counts[0],
            high_alerts: counts[1],
            medium_alerts: counts[2],
            low_alerts: counts[3],
            unique_iocs,
            suspicious_ips,
            malicious_domains,
            active_investigations,
            recent_alerts,
            rules: if include_rules {
                self.list_rules()?
            } else {
                Vec::new()
            },
        })
    }
}
