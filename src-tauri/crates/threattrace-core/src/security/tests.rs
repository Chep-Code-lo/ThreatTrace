use super::{models::*, AnalysisService};
use crate::{models::*, Database, Result};
use rusqlite::params;
use std::time::Duration;

fn seed(db: &Database, n: i64) -> Result<()> {
    let mut db = db.connect()?;
    let tx = db.transaction()?;
    tx.execute_batch("INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at) VALUES('demo','synthetic','jsonl','completed',1,1)")?;
    {
        let mut insert=tx.prepare("INSERT INTO events(timestamp,ingested_at,severity,source,user,message,raw,fields,fingerprint,record_number,import_job_id) VALUES(?,1,'high','synthetic','fixture',?,?,'{}',?,?, 'demo')")?;
        for i in 1..=n {
            let text = if i < 5 || i == n {
                "login failed"
            } else {
                "benign test"
            };
            insert.execute(params![i, text, text, format!("{i:064x}"), i])?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[test]
fn paginated_rules_cover_all_versions_and_reject_stale_or_oversized_updates() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("db"))?;
    let mut rule = db.get_rule("tt-encoded-command")?;
    rule.enabled = false;
    for i in 0..101 {
        rule.id = format!("aa-{i:03}");
        db.save_rule(&rule)?;
    }
    let mut cursor = None;
    let mut ids = Vec::new();
    loop {
        let page = db.query_rules(cursor.as_deref())?;
        assert!(page.items.len() >= 25);
        ids.extend(page.items.into_iter().map(|r| r.definition.id));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(ids.len(), 116);
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(db.list_rules()?.len(), 116);
    rule.name = "changed".into();
    assert!(db.save_rule(&rule).is_ok());
    for version in 2..=12 {
        rule.version = version;
        rule.enabled = !rule.enabled;
        db.save_rule(&rule)?;
    }
    let history = db.rule_versions(&rule.id, None)?;
    assert_eq!(history.items[0].definition.version, 12);
    assert_eq!(
        db.rule_versions(&rule.id, history.next_cursor)?.items.len(),
        12
    );
    rule.version = 13;
    rule.references = vec!["a".repeat(2000); 20];
    assert!(db.save_rule(&rule).is_ok());
    seed(&db, 1100)?;
    db.analyze_event_ids(&[1100])?;
    let alerts = db.query_alerts(&AlertQuery::default())?;
    assert_eq!(alerts.total, 1);
    let a = &alerts.items[0];
    assert_eq!(a.evidence_event_ids, vec![1, 2, 3, 4, 1100]);
    let mut active = db.get_rule(&a.rule_id)?;
    active.version += 1;
    active.enabled = false;
    db.save_rule(&active)?;
    let original = db.get_alert(a.id)?;
    assert_eq!(original.rule.version, 1);
    assert!(original.rule.enabled);
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn analysis_job_scans_filtered_ids_and_cancels_without_duplicates() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("db"))?;
    seed(&db, 250)?;
    let service = AnalysisService::new(db.clone());
    let wait = |id: String| {
        let service = service.clone();
        async move {
            for _ in 0..1500 {
                let jobs = service.jobs()?;
                if let Some(job) = jobs
                    .into_iter()
                    .find(|j| j.id == id && j.finished_at.is_some())
                {
                    return Ok::<_, crate::CoreError>(job);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("Analysis job did not terminate")
        }
    };
    let scan = service.start(EventQuery::default()).await?;
    service.cancel(&scan.id)?;
    let cancelled = wait(scan.id).await?;
    assert_eq!(cancelled.status, "cancelled");
    let scan = service
        .start(EventQuery {
            query: "benign".into(),
            ..Default::default()
        })
        .await?;
    let finished = wait(scan.id).await?;
    assert_eq!(finished.status, "completed", "{:?}", finished.error);
    assert_eq!((finished.processed, finished.total), (245, 245));
    for _ in 0..2 {
        let scan = service
            .start(EventQuery {
                query: "login".into(),
                ..Default::default()
            })
            .await?;
        assert_eq!(wait(scan.id).await?.processed, 5);
    }
    assert_eq!(db.query_alerts(&AlertQuery::default())?.total, 1);
    Ok(())
}

#[test]
fn rule_counters_follow_committed_events_across_partial_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("counters.db"))?;
    seed(&db, 7)?;
    let ids = (1..=7).collect::<Vec<i64>>();
    let first = db.analyze_event_ids(&ids)?;
    assert_eq!(first.events, 7);
    assert!(first.alerts > 0);
    assert_eq!(db.analyze_event_ids(&ids)?.alerts, 0);
    let enabled = db
        .list_rules()?
        .into_iter()
        .filter(|r| r.definition.enabled)
        .collect::<Vec<_>>();
    assert!(enabled.iter().all(|r| r.executions == 14));
    assert_eq!(
        enabled.iter().map(|r| r.matches).sum::<u64>(),
        2 * first.alerts
    );
    assert_eq!(db.analyze_event_ids(&[1, 9999])?.events, 1);
    assert!(db.list_rules()?.iter().all(|r| r.executions >= 14));
    Ok(())
}

#[test]
fn indicator_exchange_is_atomic_bounded_and_preserves_sources() -> Result<()> {
    use super::IocBatch;
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("a.db"))?;
    let mut input = IocInput {
        kind: "domain".into(),
        value: "Example.TEST".into(),
        verdict: "suspicious".into(),
        reputation: "local assessment".into(),
        confidence: 70,
        tags: vec!["triage".into()],
        watchlist: true,
        source: "synthetic A".into(),
    };
    let first = db.upsert_ioc(&input)?;
    input.source = "synthetic B".into();
    db.upsert_ioc(&input)?;
    input.value = "second.test".into();
    input.watchlist = false;
    let second = db.upsert_ioc(&input)?;
    let query = IocQuery {
        watchlist: Some(true),
        ..Default::default()
    };
    let text = db.export_iocs_json(&query)?;
    let rows: Vec<IocInput> = serde_json::from_str(&text)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].source, "synthetic A");
    assert_eq!(rows[1].source, "synthetic B");
    assert_eq!(rows[0].value, "example.test");
    let file = dir.path().join("round-trip.json");
    assert_eq!(db.export_ioc_file(&query, &file)?, 2);
    let all_file = dir.path().join("all.json");
    assert_eq!(db.export_ioc_file(&IocQuery::default(), &all_file)?, 3);
    let _ = std::fs::read_to_string(&all_file)?;
    let other = Database::open(dir.path().join("b.db"))?;
    assert_eq!(IocBatch::read(&file)?.apply(&other)?, 2);
    assert_eq!(other.export_iocs_json(&query)?, text);
    assert_eq!(other.bulk_import_iocs(&rows)?, 2);
    assert_eq!(other.ioc_overview()?.total, 1);
    assert_eq!(other.get_ioc(1)?.sources.len(), 2);
    assert_eq!(other.ioc_overview()?.suspicious, 1);
    let mut invalid = input.clone();
    invalid.confidence = 101;
    assert!(other.bulk_import_iocs(&[input, invalid]).is_err());
    assert_eq!(other.ioc_overview()?.total, 1);
    assert!(db.set_watchlist(&[first.id, 999], false).is_err());
    assert!(db.ioc(first.id)?.watchlist);
    assert!(db.set_watchlist(&[second.id, second.id], true).is_ok());
    db.set_watchlist(&[first.id, second.id], true)?;
    assert_eq!(db.ioc_overview()?.watchlist, 2);
    for body in ["[]".to_string(), text + " trailing", "[{}]".into()] {
        std::fs::write(&file, &body)?;
        assert!(IocBatch::read(&file).is_err() || body == "[]", "{body}");
    }
    std::fs::write(&file, &serde_json::to_string(&vec![&rows[0]; 10_000])?)?;
    assert_eq!(IocBatch::read(&file)?.count(), 10_000);
    std::fs::File::create(&file)?.set_len(16 * 1024 * 1024 + 1)?;
    assert!(IocBatch::read(&file).is_err());
    Ok(())
}

#[test]
fn batched_analysis_matches_single_events_and_refreshes_regex_and_verdicts() -> Result<()> {
    use tokio_util::sync::CancellationToken;
    let dir = tempfile::tempdir()?;
    let one = Database::open(dir.path().join("one.db"))?;
    let grouped = Database::open(dir.path().join("many.db"))?;
    let ids = (1..=130).collect::<Vec<_>>();
    for db in [&one, &grouped] {
        seed(db, 130)?;
        db.connect()?.execute(
            "UPDATE events SET message=message||' Demo.Test 192.0.2.10'",
            [],
        )?;
        let mut rule = db.get_rule("tt-encoded-command")?;
        rule.id = "test-domain".into();
        rule.condition = RuleCondition::Field {
            field: "message".into(),
            operator: "regex".into(),
            value: r"demo\.test\b".into(),
        };
        db.save_rule(&rule)?;
    }
    // The comparison covers two complete write groups and a partial group.
    let start = chrono::Utc::now().timestamp_millis();
    for id in &ids {
        one.analyze_event_ids(&[*id])?;
    }
    let mut writer = grouped.import_writer()?;
    let token = CancellationToken::new();
    let result = grouped.analyze_import_ids(&mut writer.connection, &ids, &token)?;
    assert_eq!(result.events, 130);
    assert_eq!(result.alerts, 131);
    assert_eq!(result.iocs, 2);
    let end = chrono::Utc::now().timestamp_millis();
    let snapshot = |db: &Database| -> Result<Vec<String>> {
        let conn = db.connect()?;
        assert!(!conn
            .prepare("SELECT 1 FROM alerts WHERE created_at NOT BETWEEN ?1 AND ?2")?
            .exists([start, end])?);
        let mut rows = Vec::new();
        for query in [
            "SELECT json_array(id,event_id,rule_id,rule_version,severity,confidence,evidence_event_ids,status) FROM alerts ORDER BY id",
            "SELECT json_array(alert_id,ioc_id) FROM alert_iocs ORDER BY alert_id,ioc_id",
            "SELECT json_array(id,kind,value,verdict) FROM iocs ORDER BY id",
            "SELECT json_array(event_id,ioc_id,observed_at) FROM ioc_observations ORDER BY event_id,ioc_id",
            "SELECT json_array(id,executions,matches) FROM detection_rules ORDER BY id",
        ] {
            let mut stmt=conn.prepare(query)?;
            for row in stmt.query_map([],|r|r.get::<_,String>(0))? {rows.push(row?);}
        }
        Ok(rows)
    };
    assert_eq!(snapshot(&one)?, snapshot(&grouped)?);
    let repeated = grouped.analyze_import_ids(&mut writer.connection, &ids, &token)?;
    assert_eq!((repeated.alerts, repeated.iocs), (0, 0));
    let mut rule = grouped.get_rule("test-domain")?;
    rule.version += 1;
    rule.condition = RuleCondition::Field {
        field: "message".into(),
        operator: "regex".into(),
        value: "no matching address".into(),
    };
    grouped.save_rule(&rule)?;
    let counters = || {
        grouped
            .connect()?
            .query_row("SELECT sum(executions) FROM detection_rules", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(crate::CoreError::from)
    };
    let before = counters()?;
    assert!(grouped.analyze_event_ids(&[2, 1, 2]).is_ok());
    let mut repeated_ids = ids.clone();
    repeated_ids.push(1);
    assert!(grouped.analyze_event_ids(&repeated_ids).is_ok());
    assert!(counters()? >= before);
    assert_eq!(
        grouped
            .analyze_import_ids(&mut writer.connection, &[2, 1], &token)?
            .alerts,
        0
    );
    rule.version += 1;
    rule.condition = RuleCondition::MaliciousIoc { hash_only: false };
    grouped.save_rule(&rule)?;
    grouped.connect()?.execute(
        "UPDATE iocs SET verdict='malicious' WHERE value='192.0.2.10'",
        [],
    )?;
    grouped.analyze_import_ids(&mut writer.connection, &[1], &token)?;
    assert_eq!(
        writer.connection.query_row(
            "SELECT count(*) FROM alerts WHERE rule_id='test-domain' AND rule_version=3",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    assert_eq!(
        writer
            .connection
            .query_row("SELECT count(*) FROM ioc_observations", [], |r| r
                .get::<_, i64>(0))?,
        260
    );
    Ok(())
}

#[test]
fn failed_analysis_group_rolls_back_observations_alerts_and_counts_together() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("rollback"))?;
    seed(&db, 70)?;
    let conn = db.connect()?;
    conn.execute_batch(
        "UPDATE events SET message='fixture.test';
        CREATE TRIGGER fail_observation BEFORE INSERT ON ioc_observations WHEN NEW.event_id=67
        BEGIN SELECT RAISE(ABORT,'injected failure'); END;",
    )?;
    let ids = (1..=70).collect::<Vec<_>>();
    assert!(db.analyze_event_ids(&ids).is_err());
    assert_eq!(
        conn.query_row("SELECT count(*) FROM ioc_observations", [], |r| r
            .get::<_, i64>(0))?,
        64
    );
    assert_eq!(
        conn.query_row("SELECT max(executions) FROM detection_rules", [], |r| r
            .get::<_, i64>(0))?,
        64
    );
    conn.execute_batch("DROP TRIGGER fail_observation")?;
    db.analyze_event_ids(&ids)?;
    assert_eq!(
        conn.query_row("SELECT count(*) FROM ioc_observations", [], |r| r
            .get::<_, i64>(0))?,
        70
    );
    assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
    Ok(())
}
