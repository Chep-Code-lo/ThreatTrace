//! Scoped, reference-bearing reports. Imported content is always escaped as data.
use super::models::*;
use crate::{
    jobs::JobContext,
    models::*,
    security::models::{AlertQuery, IocQuery},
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
    if request.title.trim().is_empty()
        || request.title.len() > 256
        || request.analyst.len() > 256
        || !(1..=1000).contains(&request.max_records)
        || request.draft.as_ref().is_some_and(|v| v.len() > 32768)
    {
        return Err(CoreError::Validation(
            "Reports require a title, at most1000 records and bounded analyst/draft fields".into(),
        ));
    }
    let mut document=ReportDocument{version:1,title:request.title.clone(),generated_at:chrono::Utc::now().timestamp_millis(),analyst:request.analyst.clone(),kind:request.kind.clone(),scope:request.scope.clone(),sections:Vec::new(),limitations:vec!["Detections and correlations are hypotheses; IOC presence alone does not prove malicious activity.".into(),"Analyst notes and verdicts reflect the data read during report generation. Source references identify original records.".into()]};
    match request.kind {
        ReportKind::Overview | ReportKind::Detection => {
            let mut query = request.scope.clone();
            query.cursor = None;
            query.limit = 100;
            let mut events = Vec::new();
            let mut total;
            loop {
                context.check()?;
                let page = db.query_events(&query)?;
                total = page.total;
                events.extend(
                    page.items
                        .into_iter()
                        .take(request.max_records as usize - events.len()),
                );
                context.progress(events.len() as u64, total)?;
                if events.len() >= request.max_records as usize {
                    break;
                }
                match page.next_cursor {
                    Some(id) => query.cursor = Some(id),
                    None => break,
                }
            }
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
                document.limitations.push(format!("This report includes at most{} matching events; {} additional matching events are outside the exported sample.",request.max_records,total-events.len() as u64));
            }
            let mut rows = Vec::new();
            if matches!(request.kind, ReportKind::Overview) {
                for event in &events {
                    rows.push(row(
                        format!("Event{} • {}", event.id, event.severity.as_str()),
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
                let ids = events
                    .iter()
                    .map(|e| e.id)
                    .collect::<std::collections::BTreeSet<_>>();
                let mut alert_query = AlertQuery {
                    limit: 100,
                    ..Default::default()
                };
                let mut examined = 0_u64;
                loop {
                    context.check()?;
                    let page = db.query_alerts(&alert_query)?;
                    for alert in page.items {
                        examined += 1;
                        if ids.contains(&alert.event_id) {
                            rows.push(row(
                                format!(
                                    "Alert{} • {} • {}",
                                    alert.id,
                                    alert.severity.as_str(),
                                    alert.status
                                ),
                                format!(
                                    "{}; confidence={}; notes={}; evidence={:?}",
                                    alert.title,
                                    alert.confidence,
                                    alert.notes,
                                    alert.evidence_event_ids
                                ),
                                Some(format!(
                                    "event:{} rule:{} v{}",
                                    alert.event_id, alert.rule_id, alert.rule_version
                                )),
                            ));
                            if rows.len() >= request.max_records as usize {
                                break;
                            }
                        }
                    }
                    if rows.len() >= request.max_records as usize || examined >= 100000 {
                        document.limitations.push("Alert review is bounded to100000 stored alerts and the configured output limit.".into());
                        break;
                    }
                    match page.next_cursor {
                        Some(id) => alert_query.cursor = Some(id),
                        None => break,
                    }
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
                context.check()?;
                let page = db.query_iocs(&query)?;
                total = page.total;
                for ioc in page.items {
                    rows.push(row(format!("{} • {}",ioc.kind,ioc.verdict),format!("{}; reputation={}; confidence={}; first_seen={}; last_seen={}; tags={}",ioc.value,ioc.reputation,ioc.confidence,ioc.first_seen,ioc.last_seen,ioc.tags.join(", ")),Some(format!("ioc:{}",ioc.id))));
                    if rows.len() >= request.max_records as usize {
                        break;
                    }
                }
                context.progress(rows.len() as u64, total)?;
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
        ReportKind::Investigation => {
            let id = request
                .investigation_id
                .as_deref()
                .ok_or_else(|| CoreError::Validation("Select an investigation".into()))?;
            let case = db.investigation_detail(id)?;
            let data = &case.investigation;
            document.sections.push(ReportSection {
                title: "Investigation".into(),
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
            document.sections.push(ReportSection {
                title: "Analyst notes".into(),
                rows: case
                    .notes
                    .iter()
                    .map(|v| {
                        row(
                            format!("{} at{}", v.analyst, v.created_at),
                            v.text.clone(),
                            Some(format!("note:{}", v.id)),
                        )
                    })
                    .collect(),
            });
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
            if case.artifacts_total > case.artifacts.len() as u64
                || case.notes_total > case.notes.len() as u64
            {
                document.limitations.push("Investigation details include the most recent100 attachments and100 notes; original records remain stored.".into());
            }
            context.progress(1, 1)?;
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
                document.limitations.push("Only100 custody operations are shown; full evidence manifest export includes all custody operations.".into());
            }
            context.progress(1, 1)?;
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
            context.progress(1, 1)?;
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
    context.check()?;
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
fn lines(document: &ReportDocument) -> Vec<String> {
    let mut lines = vec![
        document.title.clone(),
        format!(
            "Generated UTC: {} • Analyst: {}",
            document.generated_at, document.analyst
        ),
        format!(
            "Scope: {}",
            serde_json::to_string(&document.scope).unwrap_or_default()
        ),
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
    lines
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
            for line in lines(document) {
                for subline in line.lines() {
                    let chars = subline.chars().collect::<Vec<_>>();
                    if chars.is_empty() {
                        wrapped.push(String::new());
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
                    "PDF output exceeds64MiB; narrow the report".into(),
                ));
            }
            Ok(bytes)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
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
