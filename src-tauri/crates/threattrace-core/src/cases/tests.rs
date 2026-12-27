use super::{models::*, EvidenceService};
use crate::{models::*, Database};
use std::time::Duration;
fn input() -> InvestigationInput {
    InvestigationInput {
        title: "DEMO investigation".into(),
        description: "Recorded observations".into(),
        severity: Severity::High,
        status: InvestigationStatus::Investigating,
        assigned_analyst: "test analyst".into(),
        tags: vec!["fixture".into()],
        findings: String::new(),
        conclusion: String::new(),
        recommendations: String::new(),
    }
}
#[test]
fn case_notes_confirmation_and_artifact_validation() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("test.db")).unwrap();
    let case = db.create_investigation(&input()).unwrap();
    db.add_note(&NoteInput {
        investigation_id: case.id.clone(),
        analyst: "analyst".into(),
        text: "<script>recorded as text</script>".into(),
    })
    .unwrap();
    let detail = db.investigation_detail(&case.id).unwrap();
    assert_eq!(detail.notes.len(), 1);
    assert_eq!(detail.graph.nodes.len(), 1);
    assert!(db.delete_investigation(&case.id, false).is_err());
    assert!(db
        .link_artifact(
            &ArtifactLink {
                investigation_id: case.id.clone(),
                kind: ArtifactKind::Event,
                artifact_id: "1 OR1=1".into(),
                actor: "analyst".into()
            },
            false
        )
        .is_err());
    db.archive_investigation(&case.id, true).unwrap();
    assert_eq!(
        db.investigation(&case.id).unwrap().fields.status,
        InvestigationStatus::Archived
    );
    db.delete_investigation(&case.id, true).unwrap();
    assert_eq!(
        db.query_investigations(&InvestigationQuery::default())
            .unwrap()
            .total,
        0
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_workflow_hashes_preserves_original_and_detects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("test.db")).unwrap();
    let managed = dir.path().join("evidence");
    let service = EvidenceService::new(db.clone(), managed.clone());
    let case = db.create_investigation(&input()).unwrap();
    let source = dir.path().join("sample.bin");
    let original = b"DEMO forensic bytes\x00\xff";
    std::fs::write(&source, original).unwrap();
    let job = service
        .start(
            source.clone(),
            "sample.bin".into(),
            EvidenceInput {
                source: "fixture".into(),
                description: "Test evidence".into(),
                actor: "analyst".into(),
                investigation_id: Some(case.id.clone()),
            },
        )
        .await
        .unwrap();
    let done = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let job = db.get_job(&job.id).unwrap();
            if !matches!(job.status.as_str(), "pending" | "running") {
                break job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(done.status, "completed", "{:?}", done.error);
    let id = done.result.unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), original);
    assert!(service.verify(&id, "analyst").unwrap().valid);
    assert_eq!(
        db.investigation_detail(&case.id).unwrap().artifacts.len(),
        1
    );
    std::fs::write(managed.join(format!("{id}.bin")), b"changed").unwrap();
    assert!(!service.verify(&id, "analyst").unwrap().valid);
    assert!(db.evidence_detail(&id, "analyst").unwrap().custody_total >= 3);
    let output = dir.path().join("manifest.json");
    service.export_manifest(&id, "analyst", &output).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(value["evidence"]["id"], id);
    db.connect()
        .unwrap()
        .execute(
            "UPDATE evidence SET managed_filename='../../outside' WHERE id=?",
            [&id],
        )
        .unwrap();
    assert!(service.verify(&id, "analyst").is_err());
}
#[test]
fn correlation_rejects_oversized_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("test.db")).unwrap();
    assert!(db
        .correlate_events(&CorrelationRequest {
            scope: EventQuery::default(),
            fields: vec![CorrelationField::Host],
            window_ms: 300000,
            sequence: vec![],
            max_events: 2001
        })
        .is_err());
}
