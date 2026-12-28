//! Scoped, reference-bearing reports. Imported content is always escaped as data.
use super::models::*;
use crate::{
    cases::models::EvidenceQuery, jobs::JobContext, models::*, security::models::IocQuery,
    CoreError, Database, Result,
};
use printpdf::*;
fn row(label: impl Into<String>, value: impl Into<String>, reference: Option<String>) -> ReportRow {
    ReportRow {
        label: label.into(),
        value: value.into(),
        reference,
    }
}
pub fn build_report(
    db: &Database,
    request: &ReportRequest,
    context: &JobContext,
) -> Result<ReportDocument> {
    assemble(db, request, Some(context))
}

pub fn validate_report(request: &ReportRequest) -> Result<()> {
    let scope = &request.scope;
    let has_filters = !scope.severity.is_empty()
        || scope.from.is_some()
        || scope.to.is_some()
        || scope.source.is_some();
    if request.title.trim().is_empty()
        || request.title.len() > 255
        || request.analyst.len() > 256
        || !(1..=1000).contains(&request.max_records)
        || request.draft.as_ref().is_some_and(|v| v.len() > 32768)
        || scope.cursor.is_some()
        || scope.limit > 100
        || scope.query.len() > 4096
        || scope.source.as_ref().is_some_and(|v| v.len() > 256)
        || scope.severity.len() > 5
        || matches!((scope.from,scope.to),(Some(a),Some(b)) if a>b)
        || (!scope.query.is_empty()
            && !matches!(request.kind, ReportKind::Overview | ReportKind::Detection))
        || (has_filters
            && !matches!(
                request.kind,
                ReportKind::Overview | ReportKind::Detection | ReportKind::Attack
            ))
    {
        return Err(CoreError::Validation(
            "Check the report title, analyst, filters and record limit (1–1,000).".into(),
        ));
    }
    for (id, required) in [
        (
            &request.investigation_id,
            matches!(
                request.kind,
                ReportKind::Incident | ReportKind::Investigation | ReportKind::Timeline
            ),
        ),
        (
            &request.evidence_id,
            matches!(request.kind, ReportKind::Evidence),
        ),
    ] {
        if id.is_some() != required
            || id
                .as_ref()
                .is_some_and(|v| uuid::Uuid::parse_str(v).is_err())
        {
            return Err(CoreError::Validation(
                "Select a valid case or evidence record for this report.".into(),
            ));
        }
    }
    if matches!(request.kind, ReportKind::Evidence) && request.analyst.trim().is_empty() {
        return Err(CoreError::Validation(
            "Enter the analyst accessing evidence.".into(),
        ));
    }
    Ok(())
}

pub(super) fn write_report(
    db: &Database,
    request: &ReportRequest,
    path: &std::path::Path,
    context: &JobContext,
) -> Result<String> {
    use std::io::{ErrorKind, Write};
    let document = build_report(db, request, context)?;
    context.check()?;
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::Validation("Choose a report directory.".into()))?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(CoreError::Output)?;
    let bytes = render_report(&document, &request.format)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(CoreError::Validation(
            "Report exceeds 64 MiB. Narrow the scope.".into(),
        ));
    }
    for chunk in bytes.chunks(64 * 1024) {
        context.check()?;
        file.write_all(chunk).map_err(CoreError::Output)?;
    }
    file.as_file().sync_all().map_err(CoreError::Output)?;
    context.check()?;
    file.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == ErrorKind::AlreadyExists {
            CoreError::Validation("Choose a new filename. Existing reports are preserved.".into())
        } else {
            CoreError::Output(e.error)
        }
    })?;
    let details = serde_json::json!({
        "kind":request.kind, "format":request.format, "scope":request.scope, "analyst":request.analyst,
        "maxRecords":request.max_records, "investigationId":request.investigation_id,
        "evidenceId":request.evidence_id, "limitations":document.limitations
    });
    db.record_platform_audit("report_exported", "report", details)
        .map_err(|_| {
            CoreError::Validation("Report saved, but the local audit entry failed.".into())
        })?;
    Ok("Report saved with scope, references and limitations.".into())
}

/// A preview is never stored as a job result. Budget escaped JSON before returning it to IPC.
pub fn preview_report(db: &Database, mut request: ReportRequest) -> Result<ReportDocument> {
    validate_report(&request)?;
    let requested_limit = request.max_records;
    request.max_records = request.max_records.min(25);
    let mut doc = assemble(db, &request, None)?;
    if requested_limit > 25 {
        if let Some(limit) = doc
            .sections
            .first_mut()
            .and_then(|s| s.rows.iter_mut().find(|r| r.label == "Record limit"))
        {
            limit.label = "Preview / export limits".into();
            limit.value = format!("25 / {requested_limit}");
        }
    }
    let mut remaining = 48 * 1024_usize;
    let mut shortened = false;
    for section in &mut doc.sections {
        for (index, row) in section.rows.iter_mut().enumerate() {
            for value in [&mut row.label, &mut row.value] {
                if value.len() > 1024 {
                    value.truncate(value.floor_char_boundary(1024));
                    value.push('…');
                    shortened = true;
                }
            }
            let bytes = serde_json::to_vec(row)?.len() + 1;
            if index >= 25 || bytes > remaining {
                section.rows.truncate(index);
                shortened = true;
                break;
            }
            remaining -= bytes;
        }
    }
    if shortened {
        doc.limitations.push(
            "The preview shortens long fields and omits rows to fit the display limit.".into(),
        );
    }
    if serde_json::to_vec(&doc)?.len() > 64 * 1024 {
        return Err(CoreError::Validation(
            "Preview exceeds 64 KiB. Narrow the scope.".into(),
        ));
    }
    Ok(doc)
}

fn assemble(
    db: &Database,
    request: &ReportRequest,
    context: Option<&JobContext>,
) -> Result<ReportDocument> {
    validate_report(request)?;
    let check = || context.map_or(Ok(()), JobContext::check);
    let progress = |done, total| context.map_or(Ok(()), |job| job.progress(done, total));
    check()?;
    let kind = serde_json::to_value(&request.kind)?;
    let mut provenance = vec![
        row("ThreatTrace version", env!("CARGO_PKG_VERSION"), None),
        row(
            "Report type",
            kind.as_str()
                .ok_or_else(|| CoreError::Validation("Unknown report type".into()))?,
            None,
        ),
        row("Time unit", "UTC milliseconds since Unix epoch", None),
    ];
    if matches!(
        request.kind,
        ReportKind::Overview
            | ReportKind::Detection
            | ReportKind::Ioc
            | ReportKind::EvidenceInventory
    ) {
        provenance.push(row("Record limit", request.max_records.to_string(), None));
    }
    let mut document = ReportDocument {
        version: 1,
        title: request.title.clone(),
        generated_at: chrono::Utc::now().timestamp_millis(),
        analyst: request.analyst.clone(),
        kind: request.kind.clone(),
        scope: request.scope.clone(),
        sections: vec![ReportSection { title: "Report provenance".into(), rows: provenance }],
        limitations: vec![
            "Detections and correlations are hypotheses. IOC presence alone does not prove malicious activity.".into(),
            "Analyst notes and verdicts reflect the data read during generation. References identify local records.".into(),
        ],
    };
    match request.kind {
        ReportKind::Overview | ReportKind::Detection => {
            let mut query = request.scope.clone();
            query.limit = request.max_records;
            let page = db.event_page(&query)?;
            let total = page.total;
            let events = page.items;
            progress(events.len() as u64, total)?;
            document.limitations.push("The scope selects events by event ID order. Message excerpts include up to 4,096 characters.".into());
            let mut counts = std::collections::BTreeMap::new();
            for event in &events {
                *counts.entry(event.severity.as_str()).or_insert(0_u64) += 1;
            }
            let mut summary = vec![
                row("Total matching events", total.to_string(), None),
                row("Events included", events.len().to_string(), None),
            ];
            for (severity, count) in counts {
                summary.push(row(
                    format!("Included {severity} events"),
                    count.to_string(),
                    None,
                ));
            }
            document.sections.push(ReportSection {
                title: "Scope summary".into(),
                rows: summary,
            });
            if total > events.len() as u64 {
                document.limitations.push(format!("This report includes at most {} matching events. {} additional matching events are outside the exported sample.",request.max_records,total-events.len() as u64));
            }
            let mut rows = Vec::new();
            if matches!(request.kind, ReportKind::Overview) {
                for event in &events {
                    rows.push(row(
                        format!("Event {} • {}", event.id, event.severity.as_str()),
                        format!(
                            "time={} source={} host={} message={}",
                            event
                                .timestamp
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "unknown".into()),
                            event.source,
                            event.host.as_deref().unwrap_or("unknown"),
                            event.message
                        ),
                        Some(format!("event:{} import:{}", event.id, event.import_job_id)),
                    ));
                }
            } else {
                let ids: Vec<_> = events.iter().map(|e| e.id).collect();
                for alert in db.report_alerts(&ids, request.max_records + 1)? {
                    check()?;
                    if rows.len() == request.max_records as usize {
                        document.limitations.push(
                            "Additional alerts for these events are outside the output limit."
                                .into(),
                        );
                        break;
                    }
                    rows.push(row(
                        format!(
                            "Alert {} • {} • {}",
                            alert.id,
                            alert.severity.as_str(),
                            alert.status
                        ),
                        format!(
                            "{} • confidence={} • notes={} • related event IDs={:?}",
                            alert.title, alert.confidence, alert.notes, alert.evidence_event_ids
                        ),
                        Some(format!(
                            "event:{} rule:{} v{}",
                            alert.event_id, alert.rule_id, alert.rule_version
                        )),
                    ));
                }
            }
            document.sections.push(ReportSection {
                title: if matches!(request.kind, ReportKind::Overview) {
                    "Included event records"
                } else {
                    "Detection hypotheses related to included events"
                }
                .into(),
                rows,
            });
        }
        ReportKind::Ioc => {
            let mut query = IocQuery {
                limit: 100,
                ..Default::default()
            };
            let mut rows = Vec::new();
            let mut total;
            loop {
                check()?;
                let page = db.query_iocs(&query)?;
                total = page.total;
                for ioc in page.items {
                    rows.push(row(format!("{} • {}",ioc.kind,ioc.verdict),format!("{}; reputation={}; confidence={}; first_seen={}; last_seen={}; tags={}",ioc.value,ioc.reputation,ioc.confidence,ioc.first_seen,ioc.last_seen,ioc.tags.join(", ")),Some(format!("ioc:{}",ioc.id))));
                    if rows.len() >= request.max_records as usize {
                        break;
                    }
                }
                progress(rows.len() as u64, total)?;
                if rows.len() >= request.max_records as usize {
                    break;
                }
                match page.next_cursor {
                    Some(id) => query.cursor = Some(id),
                    None => break,
                }
            }
            document.limitations.push("IOC inventory is a global local-database scope; event filters do not filter intelligence-feed-only indicators.".into());
            if total > rows.len() as u64 {
                document.limitations.push(format!(
                    "{} additional indicators are outside the output limit.",
                    total - rows.len() as u64
                ));
            }
            document.sections.push(ReportSection {
                title: "IOC analysis inventory".into(),
                rows,
            });
        }
        ReportKind::Investigation | ReportKind::Incident | ReportKind::Timeline => {
            let id = request
                .investigation_id
                .as_deref()
                .ok_or_else(|| CoreError::Validation("Select an investigation".into()))?;
            let case = db.investigation_detail(id)?;
            let data = &case.investigation;
            document.sections.push(ReportSection {
                title: if matches!(request.kind, ReportKind::Incident) {
                    "Incident summary"
                } else {
                    "Investigation"
                }
                .into(),
                rows: vec![
                    row(
                        "Case",
                        data.fields.title.clone(),
                        Some(format!("investigation:{id}")),
                    ),
                    row("Description", data.fields.description.clone(), None),
                    row("Status", data.fields.status.as_str(), None),
                    row("Severity", data.fields.severity.as_str(), None),
                    row(
                        "Assigned analyst",
                        data.fields.assigned_analyst.clone(),
                        None,
                    ),
                    row(
                        "Created / updated",
                        format!("{} / {}", data.created_at, data.updated_at),
                        None,
                    ),
                    row("Findings", data.fields.findings.clone(), None),
                    row("Conclusion", data.fields.conclusion.clone(), None),
                    row("Recommendations", data.fields.recommendations.clone(), None),
                ],
            });
            if matches!(request.kind, ReportKind::Timeline) {
                if let Some(metadata) = document.sections.last_mut() {
                    metadata.rows.truncate(1);
                }
            } else {
                document.sections.push(ReportSection {
                    title: "Original artifact references".into(),
                    rows: case
                        .artifacts
                        .iter()
                        .map(|v| {
                            row(
                                v.kind.as_str(),
                                format!("{} attached_at={}", v.id, v.attached_at),
                                Some(format!("{}:{}", v.kind.as_str(), v.id)),
                            )
                        })
                        .collect(),
                });
            }
            if matches!(request.kind, ReportKind::Investigation) {
                document.sections.push(ReportSection {
                    title: "Analyst notes".into(),
                    rows: case
                        .notes
                        .iter()
                        .map(|v| {
                            row(
                                format!("{} at {}", v.analyst, v.created_at),
                                v.text.clone(),
                                Some(format!("note:{}", v.id)),
                            )
                        })
                        .collect(),
                });
            }
            if !matches!(request.kind, ReportKind::Incident) {
                document.sections.push(ReportSection {
                    title: "Timeline".into(),
                    rows: case
                        .timeline
                        .iter()
                        .map(|v| {
                            row(
                                format!(
                                    "{} • {}",
                                    v.kind,
                                    v.timestamp
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "unknown time".into())
                                ),
                                v.title.clone(),
                                Some(v.reference_id.clone()),
                            )
                        })
                        .collect(),
                });
            }
            if case.artifacts_total > case.artifacts.len() as u64
                || case.notes_total > case.notes.len() as u64
            {
                document.limitations.push("Investigation details include the most recent 100 attachments and 100 notes. Original records remain stored.".into());
            }
            progress(1, 1)?;
        }
        ReportKind::EvidenceInventory => {
            let mut query = EvidenceQuery {
                limit: 100,
                ..Default::default()
            };
            let mut rows = Vec::new();
            loop {
                check()?;
                let page = db.query_evidence(&query)?;
                for item in page.items {
                    let status = match item.integrity {
                        Some(true) => "matched",
                        Some(false) => "mismatch or unavailable",
                        None => "unverified",
                    };
                    rows.push(row(item.original_filename, format!("SHA-256={} • {} bytes • source={} • imported={} • last check={} ({status})",item.sha256,item.size,item.source,item.imported_at,item.last_verified_at.map_or_else(||"none".into(), |t|t.to_string())), Some(format!("evidence:{}",item.id))));
                    if rows.len() == request.max_records as usize {
                        break;
                    }
                }
                progress(rows.len() as u64, page.total)?;
                if rows.len() == request.max_records as usize || page.next_cursor.is_none() {
                    if page.total > rows.len() as u64 {
                        document.limitations.push(format!(
                            "{} additional evidence records are outside this inventory.",
                            page.total - rows.len() as u64
                        ));
                    }
                    break;
                }
                query.cursor = page.next_cursor;
            }
            document.sections.push(ReportSection {
                title: "Evidence inventory".into(),
                rows,
            });
            document.limitations.push("The inventory reflects stored verification results. Run Verify to check current bytes.".into());
        }
        ReportKind::Evidence => {
            let id = request
                .evidence_id
                .as_deref()
                .ok_or_else(|| CoreError::Validation("Select evidence".into()))?;
            let evidence = db.evidence_detail(id, &request.analyst)?;
            let item = &evidence.evidence;
            document.sections.push(ReportSection {
                title: "Evidence integrity record".into(),
                rows: vec![
                    row(
                        "Original filename",
                        item.original_filename.clone(),
                        Some(format!("evidence:{id}")),
                    ),
                    row("Recorded SHA-256", item.sha256.clone(), None),
                    row("Size", item.size.to_string(), None),
                    row("Imported at", item.imported_at.to_string(), None),
                    row("Source", item.source.clone(), None),
                    row("Description", item.description.clone(), None),
                    row(
                        "Most recent verification",
                        format!(
                            "at={:?}; matches recorded hash={:?}",
                            item.last_verified_at, item.integrity
                        ),
                        None,
                    ),
                ],
            });
            document.sections.push(ReportSection {
                title: "Recorded chain of custody".into(),
                rows: evidence
                    .custody
                    .iter()
                    .map(|v| {
                        row(
                            format!("{} • {} • {}", v.timestamp, v.actor, v.operation),
                            v.details.clone(),
                            Some(format!("custody:{}", v.id)),
                        )
                    })
                    .collect(),
            });
            document.limitations.push("This report records the most recent verification; use Verify to check current managed-file bytes. Operating-system tamper resistance is not claimed.".into());
            if evidence.custody_total > evidence.custody.len() as u64 {
                document.limitations.push("Only 100 custody operations are shown. Full evidence manifest export includes all custody operations.".into());
            }
            progress(1, 1)?;
        }
        ReportKind::Attack => {
            let coverage = db.attack_coverage(&DashboardFilter {
                from: request.scope.from,
                to: request.scope.to,
                severity: request.scope.severity.clone(),
                source: request.scope.source.clone(),
            })?;
            document.sections.push(ReportSection {
                title: format!("ATT&CK dataset {}", coverage.version),
                rows: vec![
                    row("Source", coverage.source, None),
                    row(
                        "Techniques with rule mappings",
                        coverage.total_mapped.to_string(),
                        None,
                    ),
                    row(
                        "Techniques with observed alerts",
                        coverage.total_observed.to_string(),
                        None,
                    ),
                ],
            });
            document.sections.push(ReportSection{title:"Theoretical mapping and observed rule matches".into(),rows:coverage.techniques.iter().filter(|v|v.mapped_rules>0||v.observed_alerts>0).map(|v|row(format!("{} • {}",v.technique.id,v.technique.name),format!("mapped_rules={}; enabled_rules={}; observed_alerts={}; related_events={}; investigations={}",v.mapped_rules,v.enabled_rules,v.observed_alerts,v.related_events,v.related_investigations),Some(format!("attack:{}",v.technique.id)))).collect()});
            document.limitations.extend(coverage.limitations);
            progress(1, 1)?;
        }
    }
    if let Some(draft) = &request.draft {
        document.sections.push(ReportSection {
            title: "Analyst-supplied draft, not evidentiary findings".into(),
            rows: vec![row("Draft", draft.clone(), None)],
        });
        document.limitations.push(
            "Draft text may contain unverified AI suggestions and requires analyst review.".into(),
        );
    }
    check()?;
    let size: usize = document
        .sections
        .iter()
        .flat_map(|s| &s.rows)
        .map(|r| r.label.len() + r.value.len() + r.reference.as_deref().map_or(0, str::len))
        .sum();
    if size > 8 * 1024 * 1024 {
        return Err(CoreError::Validation(
            "Report text exceeds 8 MiB. Narrow the scope.".into(),
        ));
    }
    Ok(document)
}
pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn lines(document: &ReportDocument) -> Result<Vec<String>> {
    let mut lines = vec![
        document.title.clone(),
        format!(
            "Generated UTC: {} • Analyst: {}",
            document.generated_at, document.analyst
        ),
        format!("Scope: {}", serde_json::to_string(&document.scope)?),
    ];
    for section in &document.sections {
        lines.push(String::new());
        lines.push(section.title.clone());
        for row in &section.rows {
            lines.push(format!(
                "{}: {}{}",
                row.label,
                row.value,
                row.reference
                    .as_ref()
                    .map(|r| format!(" [{r}]"))
                    .unwrap_or_default()
            ));
        }
    }
    lines.push(String::new());
    lines.push("Limitations".into());
    lines.extend(document.limitations.clone());
    Ok(lines)
}
pub fn render_report(document: &ReportDocument, format: &ReportFormat) -> Result<Vec<u8>> {
    match format {
        ReportFormat::Json => Ok(serde_json::to_vec_pretty(document)?),
        ReportFormat::Html => {
            let mut html=format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{}</title><style>body{{font:14px system-ui;max-width:1050px;margin:40px auto;color:#152337}}h1,h2{{color:#0b4261}}table{{width:100%;border-collapse:collapse}}td,th{{padding:8px;border:1px solid #cbd5e1;text-align:left;vertical-align:top;overflow-wrap:anywhere}}pre{{white-space:pre-wrap}}</style><h1>{}</h1><p>Generated UTC milliseconds: {} • Analyst: {}</p><h2>Scope</h2><pre>{}</pre>",escape_html(&document.title),escape_html(&document.title),document.generated_at,escape_html(&document.analyst),escape_html(&serde_json::to_string_pretty(&document.scope)?));
            for section in &document.sections {
                html.push_str(&format!(
                    "<h2>{}</h2><table><tr><th>Field</th><th>Value</th><th>Reference</th></tr>",
                    escape_html(&section.title)
                ));
                for row in &section.rows {
                    html.push_str(&format!(
                        "<tr><td>{}</td><td><pre>{}</pre></td><td>{}</td></tr>",
                        escape_html(&row.label),
                        escape_html(&row.value),
                        escape_html(row.reference.as_deref().unwrap_or(""))
                    ));
                }
                html.push_str("</table>");
            }
            html.push_str("<h2>Limitations</h2><ul>");
            for limitation in &document.limitations {
                html.push_str(&format!("<li>{}</li>", escape_html(limitation)));
            }
            html.push_str("</ul></html>");
            Ok(html.into_bytes())
        }
        ReportFormat::Markdown => {
            let safe = |v: &str| escape_html(v).replace('|', "\\|").replace('\n', " ");
            let mut output = format!(
                "# {}\n\nGenerated UTC milliseconds: {}\n\nAnalyst: {}\n\nScope: {}\n",
                safe(&document.title),
                document.generated_at,
                safe(&document.analyst),
                safe(&serde_json::to_string(&document.scope)?)
            );
            for section in &document.sections {
                output.push_str(&format!(
                    "\n## {}\n\n|Field|Value|Reference|\n|---|---|---|\n",
                    safe(&section.title)
                ));
                for row in &section.rows {
                    output.push_str(&format!(
                        "|{}|{}|{}|\n",
                        safe(&row.label),
                        safe(&row.value),
                        safe(row.reference.as_deref().unwrap_or(""))
                    ));
                }
            }
            output.push_str("\n## Limitations\n\n");
            for limitation in &document.limitations {
                output.push_str(&format!("- {}\n", safe(limitation)));
            }
            Ok(output.into_bytes())
        }
        ReportFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            writer.write_record([
                "generated_at_utc_ms",
                "title",
                "analyst",
                "scope",
                "section",
                "field",
                "value",
                "reference",
            ])?;
            let scope = serde_json::to_string(&document.scope)?;
            let generated_at = document.generated_at.to_string();
            let mut write_row = |section: &str, field: &str, value: &str, reference: &str| {
                writer.write_record(
                    [
                        generated_at.as_str(),
                        document.title.as_str(),
                        document.analyst.as_str(),
                        scope.as_str(),
                        section,
                        field,
                        value,
                        reference,
                    ]
                    .into_iter()
                    .map(crate::export::safe_csv_cell),
                )
            };
            for section in &document.sections {
                for row in &section.rows {
                    write_row(
                        &section.title,
                        &row.label,
                        &row.value,
                        row.reference.as_deref().unwrap_or(""),
                    )?;
                }
            }
            for limitation in &document.limitations {
                write_row("Limitations", "", limitation, "")?;
            }
            writer
                .into_inner()
                .map_err(|e| CoreError::Io(e.into_error()))
        }
        ReportFormat::Pdf => {
            let mut pdf = PdfDocument::new(&document.title);
            let mut warnings = Vec::new();
            let font = ParsedFont::from_bytes(
                include_bytes!("../../../../../resources/fonts/NotoSans-Regular.ttf"),
                0,
                &mut warnings,
            )
            .ok_or_else(|| {
                CoreError::Validation("The bundled report font could not be loaded".into())
            })?;
            let font_id = pdf.add_font(&font);
            let mut wrapped = Vec::new();
            for line in lines(document)? {
                for subline in line.lines() {
                    let chars = subline.chars().collect::<Vec<_>>();
                    if chars.is_empty() {
                        wrapped.push(String::new());
                    }
                    if wrapped.len() + chars.len().div_ceil(90) > 14_500 {
                        return Err(CoreError::Validation(
                            "PDF exceeds 250 pages. Choose JSON or narrow the scope.".into(),
                        ));
                    }
                    for chunk in chars.chunks(90) {
                        wrapped.push(chunk.iter().collect::<String>());
                    }
                }
            }
            let mut pages = Vec::new();
            for chunk in wrapped.chunks(58) {
                let mut ops = vec![
                    Op::StartTextSection,
                    Op::SetTextCursor {
                        pos: Point::new(Mm(15.0), Mm(280.0)),
                    },
                    Op::SetFont {
                        font: PdfFontHandle::External(font_id.clone()),
                        size: Pt(9.0),
                    },
                    Op::SetLineHeight { lh: Pt(12.0) },
                ];
                for line in chunk {
                    ops.push(Op::ShowText {
                        items: vec![TextItem::Text(line.clone())],
                    });
                    ops.push(Op::AddLineBreak);
                }
                ops.push(Op::EndTextSection);
                pages.push(PdfPage::new(Mm(210.0), Mm(297.0), ops));
            }
            let bytes = pdf
                .with_pages(pages)
                .save(&PdfSaveOptions::default(), &mut Vec::new());
            if bytes.len() > 64 * 1024 * 1024 {
                return Err(CoreError::Validation(
                    "PDF output exceeds 64 MiB. Narrow the report".into(),
                ));
            }
            Ok(bytes)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> ReportRequest {
        ReportRequest {
            kind: ReportKind::Overview,
            format: ReportFormat::Json,
            title: "Synthetic test".into(),
            analyst: "Test analyst".into(),
            scope: EventQuery::default(),
            max_records: 200,
            investigation_id: None,
            evidence_id: None,
            draft: None,
        }
    }

    #[test]
    fn preview_bounds_unicode_without_persisting_jobs_and_rejects_ignored_filters() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("preview.db"))?;
        let connection = db.connect()?;
        connection.execute_batch(
            "INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at)
            VALUES('fixture','synthetic','jsonl','completed',1,1)",
        )?;
        connection.execute("WITH RECURSIVE ids(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM ids WHERE id<110)
            INSERT INTO events(ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id)
            SELECT 1,'info','synthetic',?1,'{}','{}',printf('%064x',id),id,'fixture' FROM ids", ["界".repeat(1800)])?;
        let mut input = request();
        let preview = preview_report(&db, input.clone())?;
        assert!(serde_json::to_vec(&preview)?.len() <= 65536);
        assert_eq!(preview.sections[2].rows.len(), 25);
        assert!(preview.sections[2].rows[0].value.ends_with('…'));
        assert!(db.list_jobs(None)?.is_empty());
        let context = crate::jobs::test_context(&db);
        let full = build_report(&db, &input, &context)?;
        assert_eq!(full.sections[2].rows.len(), 110);
        assert!(full.sections[2].rows[0].value.ends_with('界'));
        assert_eq!(full.sections[0].rows[0].value, env!("CARGO_PKG_VERSION"));
        context.cancellation.cancel();
        assert!(matches!(
            build_report(&db, &input, &context),
            Err(CoreError::Cancelled)
        ));
        input.kind = ReportKind::Ioc;
        input.scope.query = "ignored".into();
        assert!(validate_report(&input).is_err());
        input.scope.query.clear();
        input.max_records = 1001;
        assert!(validate_report(&input).is_err());
        input.max_records = 1;
        input.kind = ReportKind::Timeline;
        assert!(validate_report(&input).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn report_jobs_validate_extensions_publish_once_and_preserve_files() -> Result<()> {
        use crate::intelligence::IntelligenceService;
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("reports.db"))?;
        let service = IntelligenceService::new(db.clone());
        assert!(service
            .start_report(request(), dir.path().join("wrong.html"))
            .await
            .is_err());
        let path = dir.path().join("new.json");
        for expected in ["completed", "failed"] {
            let job = service.start_report(request(), path.clone()).await?;
            let finished = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                loop {
                    let saved = db.get_job(&job.id)?;
                    if saved.finished_at.is_some() {
                        break Ok::<_, CoreError>(saved);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("report job timeout")?;
            assert_eq!(finished.status, expected, "{:?}", finished.error);
            if expected == "completed" {
                let doc: ReportDocument = serde_json::from_slice(&std::fs::read(&path)?)?;
                assert_eq!(doc.title, request().title);
                std::fs::write(&path, b"analyst copy")?;
            }
        }
        assert_eq!(std::fs::read(path)?, b"analyst copy");
        assert_eq!(service.report_jobs()?.len(), 2);
        assert!(service.feed_jobs()?.is_empty());
        Ok(())
    }

    #[test]
    fn csv_limitations_protect_metadata_as_well_as_content() -> Result<()> {
        let doc = ReportDocument {
            version: 1,
            title: "=1+1".into(),
            generated_at: 1,
            analyst: "  +1".into(),
            kind: ReportKind::Overview,
            scope: EventQuery::default(),
            sections: Vec::new(),
            limitations: vec!["@example".into()],
        };
        let csv = render_report(&doc, &ReportFormat::Csv)?;
        let mut reader = csv::Reader::from_reader(csv.as_slice());
        let row = reader.records().next().expect("limitation record")?;
        assert_eq!(row.get(1), Some("'=1+1"));
        assert_eq!(row.get(2), Some("'  +1"));
        assert_eq!(row.get(6), Some("'@example"));
        Ok(())
    }
    #[test]
    fn output_formats_escape_untrusted_values_and_preserve_references() {
        let doc = ReportDocument {
            version: 1,
            title: "<script>alert(1)</script>".into(),
            generated_at: 1,
            analyst: "Analyst".into(),
            kind: ReportKind::Overview,
            scope: EventQuery::default(),
            sections: vec![ReportSection {
                title: "Events".into(),
                rows: vec![row(
                    "=formula",
                    "<img src=x onerror=alert(1)>",
                    Some("event:42".into()),
                )],
            }],
            limitations: vec!["Bounded scope".into()],
        };
        let html = String::from_utf8(render_report(&doc, &ReportFormat::Html).unwrap()).unwrap();
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img"));
        assert!(html.contains("event:42"));
        let csv = String::from_utf8(render_report(&doc, &ReportFormat::Csv).unwrap()).unwrap();
        assert!(csv.contains("'=formula"));
        let json: serde_json::Value =
            serde_json::from_slice(&render_report(&doc, &ReportFormat::Json).unwrap()).unwrap();
        assert_eq!(json["sections"][0]["rows"][0]["reference"], "event:42");
        assert!(render_report(&doc, &ReportFormat::Pdf)
            .unwrap()
            .starts_with(b"%PDF-"));
    }
}
