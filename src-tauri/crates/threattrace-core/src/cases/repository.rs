use super::models::*;
use crate::{CoreError, Database, Result};
use rusqlite::{params, types::Type, OptionalExtension, Row};
use serde::de::DeserializeOwned;
fn decode<T: DeserializeOwned>(text: String, column: usize) -> rusqlite::Result<T> {
    serde_json::from_str(&text)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(column, Type::Text, Box::new(e)))
}
fn case_row(row: &Row<'_>) -> rusqlite::Result<Investigation> {
    let severity: String = row.get(3)?;
    let status: String = row.get(4)?;
    Ok(Investigation {
        id: row.get(0)?,
        fields: InvestigationInput {
            title: row.get(1)?,
            description: row.get(2)?,
            severity: decode(format!("\"{severity}\""), 3)?,
            status: decode(format!("\"{status}\""), 4)?,
            assigned_analyst: row.get(5)?,
            tags: decode(row.get(6)?, 6)?,
            findings: row.get(7)?,
            conclusion: row.get(8)?,
            recommendations: row.get(9)?,
        },
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}
const COLUMNS:&str="id,title,description,severity,status,assigned_analyst,tags,findings,conclusion,recommendations,created_at,updated_at";
fn evidence_row(row: &Row<'_>) -> rusqlite::Result<Evidence> {
    Ok(Evidence {
        id: row.get(0)?,
        original_filename: row.get(1)?,
        size: row.get::<_, i64>(2)?.max(0) as u64,
        sha256: row.get(3)?,
        imported_at: row.get(4)?,
        source: row.get(5)?,
        description: row.get(6)?,
        last_verified_at: row.get(7)?,
        integrity: row.get(8)?,
    })
}
pub(super) const EVIDENCE_COLUMNS: &str =
    "id,original_filename,size,sha256,imported_at,source,description,last_verified_at,integrity";
pub(super) fn custody_row(r: &Row<'_>) -> rusqlite::Result<CustodyEntry> {
    Ok(CustodyEntry {
        id: r.get(0)?,
        evidence_id: r.get(1)?,
        timestamp: r.get(2)?,
        actor: r.get(3)?,
        operation: r.get(4)?,
        details: r.get(5)?,
    })
}
fn cursor(value: Option<&str>) -> Result<(Option<i64>, Option<String>)> {
    match value {
        None => Ok((None, None)),
        Some(value) => {
            if value.len() > 128 {
                return Err(CoreError::Validation("Invalid cursor".into()));
            }
            let (time, id) = value
                .split_once(':')
                .ok_or_else(|| CoreError::Validation("Invalid cursor".into()))?;
            let time = time
                .parse::<i64>()
                .map_err(|_| CoreError::Validation("Invalid cursor time".into()))?;
            uuid::Uuid::parse_str(id)
                .map_err(|_| CoreError::Validation("Invalid cursor identifier".into()))?;
            Ok((Some(time), Some(id.into())))
        }
    }
}
fn page_limit(limit: u32) -> Result<u32> {
    if limit > 100 {
        return Err(CoreError::Validation(
            "Pages contain at most100 records".into(),
        ));
    }
    Ok(if limit == 0 { 50 } else { limit })
}
pub(super) fn audit(
    connection: &rusqlite::Connection,
    action: &str,
    kind: &str,
    id: &str,
    data: serde_json::Value,
) -> Result<()> {
    connection.execute(
        "INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)",
        params![
            chrono::Utc::now().timestamp_millis(),
            action,
            kind,
            id,
            data.to_string()
        ],
    )?;
    Ok(())
}
fn valid_input(input: &InvestigationInput) -> Result<()> {
    if input.title.trim().is_empty()
        || input.title.len() > 256
        || input.description.len() > 32768
        || input.findings.len() > 65536
        || input.conclusion.len() > 32768
        || input.recommendations.len() > 32768
        || input.assigned_analyst.len() > 256
        || input.tags.len() > 32
        || input.tags.iter().any(|v| v.len() > 128)
    {
        return Err(CoreError::Validation(
            "Investigation fields exceed their allowed limits".into(),
        ));
    }
    Ok(())
}
impl Database {
    pub fn create_investigation(&self, input: &InvestigationInput) -> Result<Investigation> {
        valid_input(input)?;
        let now = chrono::Utc::now().timestamp_millis();
        let id = uuid::Uuid::new_v4().to_string();
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        tx.execute("INSERT INTO investigations(id,title,description,severity,status,assigned_analyst,tags,findings,conclusion,recommendations,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",params![id,input.title,input.description,input.severity.as_str(),input.status.as_str(),input.assigned_analyst,serde_json::to_string(&input.tags)?,input.findings,input.conclusion,input.recommendations,now,now])?;
        audit(
            &tx,
            "investigation_created",
            "investigation",
            &id,
            serde_json::json!({"analyst":input.assigned_analyst}),
        )?;
        tx.commit()?;
        self.invalidate()?;
        self.investigation(&id)
    }
    pub fn investigation(&self, id: &str) -> Result<Investigation> {
        self.connect()?
            .query_row(
                &format!("SELECT {COLUMNS} FROM investigations WHERE id=?"),
                [id],
                case_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Investigation does not exist".into()))
    }
    pub fn update_investigation(
        &self,
        id: &str,
        input: &InvestigationInput,
    ) -> Result<Investigation> {
        valid_input(input)?;
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        if tx.execute("UPDATE investigations SET title=?,description=?,severity=?,status=?,assigned_analyst=?,tags=?,findings=?,conclusion=?,recommendations=?,updated_at=? WHERE id=?",params![input.title,input.description,input.severity.as_str(),input.status.as_str(),input.assigned_analyst,serde_json::to_string(&input.tags)?,input.findings,input.conclusion,input.recommendations,chrono::Utc::now().timestamp_millis(),id])?==0{return Err(CoreError::NotFound("Investigation does not exist".into()));}
        audit(
            &tx,
            "investigation_updated",
            "investigation",
            id,
            serde_json::json!({"status":input.status,"analyst":input.assigned_analyst}),
        )?;
        tx.commit()?;
        self.invalidate()?;
        self.investigation(id)
    }
    pub fn archive_investigation(&self, id: &str, confirmed: bool) -> Result<Investigation> {
        if !confirmed {
            return Err(CoreError::Validation(
                "Confirm archiving the investigation".into(),
            ));
        }
        let mut case = self.investigation(id)?;
        case.fields.status = InvestigationStatus::Archived;
        self.update_investigation(id, &case.fields)
    }
    pub fn delete_investigation(&self, id: &str, confirmed: bool) -> Result<()> {
        if !confirmed {
            return Err(CoreError::Validation(
                "Confirm deleting the investigation".into(),
            ));
        }
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        if tx.execute("DELETE FROM investigations WHERE id=?", [id])? == 0 {
            return Err(CoreError::NotFound("Investigation does not exist".into()));
        }
        audit(
            &tx,
            "investigation_deleted",
            "investigation",
            id,
            serde_json::json!({"originalArtifactsPreserved":true}),
        )?;
        tx.commit()?;
        self.invalidate()
    }
    pub fn query_investigations(&self, request: &InvestigationQuery) -> Result<InvestigationPage> {
        let limit = page_limit(request.limit)?;
        if request.query.len() > 512 {
            return Err(CoreError::Validation(
                "Investigation search is limited to512 bytes".into(),
            ));
        }
        let (time, id) = cursor(request.cursor.as_deref())?;
        let search = format!("%{}%", request.query);
        let status = request.status.map(|v| v.as_str());
        let severity = request.severity.map(|v| v.as_str());
        let connection = self.connect()?;
        let condition=" WHERE (title LIKE ?1 OR description LIKE ?1) AND (?2 IS NULL OR status=?2) AND (?3 IS NULL OR severity=?3)";
        let total: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM investigations{condition}"),
            params![search, status, severity],
            |r| r.get(0),
        )?;
        let mut stmt=connection.prepare(&format!("SELECT {COLUMNS} FROM investigations{condition} AND (?4 IS NULL OR created_at<?4 OR (created_at=?4 AND id<?5)) ORDER BY created_at DESC,id DESC LIMIT ?6"))?;
        let mut items = stmt
            .query_map(
                params![search, status, severity, time, id, limit + 1],
                case_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok(InvestigationPage {
            next_cursor: if more {
                items.last().map(|v| format!("{}:{}", v.created_at, v.id))
            } else {
                None
            },
            items,
            total: total.max(0) as u64,
        })
    }
    pub fn add_note(&self, input: &NoteInput) -> Result<AnalystNote> {
        self.investigation(&input.investigation_id)?;
        if input.analyst.trim().is_empty()
            || input.analyst.len() > 256
            || input.text.trim().is_empty()
            || input.text.len() > 8192
        {
            return Err(CoreError::Validation(
                "Notes require an analyst and1–8192 bytes of text".into(),
            ));
        }
        let note = AnalystNote {
            id: uuid::Uuid::new_v4().to_string(),
            investigation_id: input.investigation_id.clone(),
            analyst: input.analyst.clone(),
            text: input.text.clone(),
            created_at: chrono::Utc::now().timestamp_millis(),
        };
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        tx.execute("INSERT INTO investigation_notes(id,investigation_id,analyst,text,created_at) VALUES(?,?,?,?,?)",params![note.id,note.investigation_id,note.analyst,note.text,note.created_at])?;
        audit(
            &tx,
            "analyst_note_added",
            "investigation",
            &note.investigation_id,
            serde_json::json!({"noteId":note.id,"analyst":note.analyst}),
        )?;
        tx.commit()?;
        Ok(note)
    }
    pub fn link_artifact(&self, link: &ArtifactLink, remove: bool) -> Result<()> {
        self.investigation(&link.investigation_id)?;
        if link.actor.trim().is_empty() || link.actor.len() > 256 {
            return Err(CoreError::Validation(
                "Artifact operations require an analyst".into(),
            ));
        }
        let (table, column) = match link.kind {
            ArtifactKind::Event => ("investigation_events", "event_id"),
            ArtifactKind::Ioc => ("investigation_iocs", "ioc_id"),
            ArtifactKind::Alert => ("investigation_alerts", "alert_id"),
            ArtifactKind::Evidence => ("investigation_evidence", "evidence_id"),
        };
        if link.kind != ArtifactKind::Evidence
            && link
                .artifact_id
                .parse::<i64>()
                .ok()
                .is_none_or(|id| id <= 0)
        {
            return Err(CoreError::Validation(
                "Artifact IDs must be positive".into(),
            ));
        }
        let now = chrono::Utc::now().timestamp_millis();
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        if remove {
            tx.execute(
                &format!("DELETE FROM {table} WHERE investigation_id=? AND {column}=?"),
                params![link.investigation_id, link.artifact_id],
            )?;
        } else {
            tx.execute(&format!("INSERT OR IGNORE INTO {table}(investigation_id,{column},attached_at) VALUES(?,?,?)"),params![link.investigation_id,link.artifact_id,now])?;
        }
        audit(
            &tx,
            if remove {
                "artifact_detached"
            } else {
                "artifact_attached"
            },
            "investigation",
            &link.investigation_id,
            serde_json::json!({"kind":link.kind,"artifactId":link.artifact_id,"actor":link.actor}),
        )?;
        if link.kind == ArtifactKind::Evidence {
            tx.execute("INSERT INTO evidence_custody(id,evidence_id,timestamp,actor,operation,details) VALUES(?,?,?,?,?,?)",params![uuid::Uuid::new_v4().to_string(),link.artifact_id,now,link.actor,if remove{"detached_from_investigation"}else{"attached_to_investigation"},link.investigation_id])?;
        }
        tx.commit()?;
        self.invalidate()
    }
    pub fn investigation_detail(&self, id: &str) -> Result<InvestigationDetail> {
        let investigation = self.investigation(id)?;
        let connection = self.connect()?;
        let union="SELECT 'event' AS kind,CAST(event_id AS TEXT) AS artifact_id,attached_at FROM investigation_events WHERE investigation_id=?1 UNION ALL SELECT 'ioc',CAST(ioc_id AS TEXT),attached_at FROM investigation_iocs WHERE investigation_id=?1 UNION ALL SELECT 'alert',CAST(alert_id AS TEXT),attached_at FROM investigation_alerts WHERE investigation_id=?1 UNION ALL SELECT 'evidence',evidence_id,attached_at FROM investigation_evidence WHERE investigation_id=?1";
        let artifacts_total: i64 =
            connection.query_row(&format!("SELECT COUNT(*) FROM ({union})"), [id], |r| {
                r.get(0)
            })?;
        let mut stmt = connection.prepare(
            &format!("{union} ORDER BY attached_at DESC,artifact_id LIMIT100")
                .replace("LIMIT100", "LIMIT 100"),
        )?;
        let artifacts = stmt
            .query_map([id], |r| {
                let kind: String = r.get(0)?;
                Ok(ArtifactReference {
                    kind: decode(format!("\"{kind}\""), 0)?,
                    id: r.get(1)?,
                    attached_at: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let notes_total: i64 = connection.query_row(
            "SELECT COUNT(*) FROM investigation_notes WHERE investigation_id=?",
            [id],
            |r| r.get(0),
        )?;
        let mut stmt=connection.prepare("SELECT id,investigation_id,analyst,text,created_at FROM investigation_notes WHERE investigation_id=? ORDER BY created_at DESC,id DESC LIMIT100".replace("LIMIT100","LIMIT 100").as_str())?;
        let notes = stmt
            .query_map([id], |r| {
                Ok(AnalystNote {
                    id: r.get(0)?,
                    investigation_id: r.get(1)?,
                    analyst: r.get(2)?,
                    text: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut timeline = vec![TimelineEntry {
            id: format!("case:{id}"),
            timestamp: Some(investigation.created_at),
            kind: "investigation".into(),
            title: investigation.fields.title.clone(),
            reference_id: id.into(),
        }];
        let mut graph = RelationshipGraph {
            nodes: vec![GraphNode {
                id: format!("investigation:{id}"),
                kind: "investigation".into(),
                label: investigation.fields.title.clone(),
            }],
            edges: vec![],
            truncated: artifacts_total > 100,
        };
        for artifact in &artifacts {
            let kind = artifact.kind.as_str();
            let node_id = format!("{kind}:{}", artifact.id);
            let mut title = format!("{kind} {}", artifact.id);
            let mut timestamp = Some(artifact.attached_at);
            if artifact.kind == ArtifactKind::Event {
                let event = self.event_detail(
                    artifact
                        .id
                        .parse()
                        .map_err(|_| CoreError::Validation("Invalid stored event ID".into()))?,
                )?;
                title = event.event.message.chars().take(128).collect();
                timestamp = event.event.timestamp;
            } else if artifact.kind == ArtifactKind::Ioc {
                title = self
                    .ioc(
                        artifact
                            .id
                            .parse()
                            .map_err(|_| CoreError::Validation("Invalid stored IOC ID".into()))?,
                    )?
                    .value;
            } else if artifact.kind == ArtifactKind::Alert {
                title = self
                    .alert(
                        artifact
                            .id
                            .parse()
                            .map_err(|_| CoreError::Validation("Invalid stored alert ID".into()))?,
                    )?
                    .title;
            } else if artifact.kind == ArtifactKind::Evidence {
                let evidence = self.evidence_record(&artifact.id)?;
                title = evidence.original_filename;
                timestamp = Some(evidence.imported_at);
            }
            timeline.push(TimelineEntry {
                id: node_id.clone(),
                timestamp,
                kind: kind.into(),
                title: title.clone(),
                reference_id: artifact.id.clone(),
            });
            graph.nodes.push(GraphNode {
                id: node_id.clone(),
                kind: kind.into(),
                label: title,
            });
            graph.edges.push(GraphEdge {
                id: format!("link:{node_id}"),
                source: format!("investigation:{id}"),
                target: node_id,
                relationship: "attached evidence or observation".into(),
            });
        }
        for note in &notes {
            timeline.push(TimelineEntry {
                id: format!("note:{}", note.id),
                timestamp: Some(note.created_at),
                kind: "note".into(),
                title: note.text.chars().take(256).collect(),
                reference_id: note.id.clone(),
            });
        }
        timeline.sort_by_key(|v| v.timestamp);
        Ok(InvestigationDetail {
            investigation,
            artifacts,
            notes,
            timeline,
            graph,
            artifacts_total: artifacts_total.max(0) as u64,
            notes_total: notes_total.max(0) as u64,
        })
    }
    pub fn evidence_record(&self, id: &str) -> Result<Evidence> {
        self.connect()?
            .query_row(
                &format!("SELECT {EVIDENCE_COLUMNS} FROM evidence WHERE id=?"),
                [id],
                evidence_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Evidence does not exist".into()))
    }
    pub fn query_evidence(&self, request: &EvidenceQuery) -> Result<EvidencePage> {
        let limit = page_limit(request.limit)?;
        if request.query.len() > 512 {
            return Err(CoreError::Validation(
                "Evidence search is limited to512 bytes".into(),
            ));
        }
        let (time, id) = cursor(request.cursor.as_deref())?;
        let search = format!("%{}%", request.query);
        let connection = self.connect()?;
        let total: i64 = connection.query_row(
            "SELECT COUNT(*) FROM evidence WHERE original_filename LIKE ?1 OR description LIKE ?1",
            [&search],
            |r| r.get(0),
        )?;
        let mut stmt=connection.prepare(&format!("SELECT {EVIDENCE_COLUMNS} FROM evidence WHERE (original_filename LIKE ?1 OR description LIKE ?1) AND (?2 IS NULL OR imported_at<?2 OR (imported_at=?2 AND id<?3)) ORDER BY imported_at DESC,id DESC LIMIT ?4"))?;
        let mut items = stmt
            .query_map(params![search, time, id, limit + 1], evidence_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok(EvidencePage {
            next_cursor: if more {
                items.last().map(|v| format!("{}:{}", v.imported_at, v.id))
            } else {
                None
            },
            items,
            total: total.max(0) as u64,
        })
    }
    pub fn evidence_detail(&self, id: &str, actor: &str) -> Result<EvidenceDetail> {
        let evidence = self.evidence_record(id)?;
        if actor.is_empty() || actor.len() > 256 {
            return Err(CoreError::Validation(
                "Evidence access requires an analyst".into(),
            ));
        }
        let connection = self.connect()?;
        audit(
            &connection,
            "evidence_viewed",
            "evidence",
            id,
            serde_json::json!({"actor":actor}),
        )?;
        let custody_total: i64 = connection.query_row(
            "SELECT COUNT(*) FROM evidence_custody WHERE evidence_id=?",
            [id],
            |r| r.get(0),
        )?;
        let mut stmt=connection.prepare("SELECT id,evidence_id,timestamp,actor,operation,details FROM evidence_custody WHERE evidence_id=? ORDER BY timestamp DESC,id DESC LIMIT100".replace("LIMIT100","LIMIT 100").as_str())?;
        let custody = stmt
            .query_map([id], custody_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(EvidenceDetail {
            evidence,
            custody,
            custody_total: custody_total.max(0) as u64,
        })
    }
    pub fn evidence_custody(
        &self,
        id: &str,
        actor: &str,
        operation: &str,
        data: serde_json::Value,
    ) -> Result<()> {
        if actor.trim().is_empty() || actor.len() > 256 {
            return Err(CoreError::Validation("Custody requires an analyst".into()));
        }
        let now = chrono::Utc::now().timestamp_millis();
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        tx.execute("INSERT INTO evidence_custody(id,evidence_id,timestamp,actor,operation,details) VALUES(?,?,?,?,?,?)",params![uuid::Uuid::new_v4().to_string(),id,now,actor,operation,data.to_string()])?;
        audit(
            &tx,
            operation,
            "evidence",
            id,
            serde_json::json!({"actor":actor,"details":data}),
        )?;
        tx.commit()?;
        Ok(())
    }
}
