CREATE TABLE investigations (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low','info')),
    status TEXT NOT NULL CHECK(status IN ('new','triage','investigating','analysis_complete','resolved','archived')),
    assigned_analyst TEXT NOT NULL, tags TEXT NOT NULL CHECK(json_valid(tags)),
    findings TEXT NOT NULL, conclusion TEXT NOT NULL, recommendations TEXT NOT NULL,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE INDEX idx_investigations_created ON investigations(created_at DESC,id DESC);
CREATE INDEX idx_investigations_status ON investigations(status,created_at DESC);
CREATE TABLE investigation_notes (
    id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    analyst TEXT NOT NULL, text TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX idx_investigation_notes_case ON investigation_notes(investigation_id,created_at DESC,id);
CREATE TABLE evidence (
    id TEXT PRIMARY KEY, original_filename TEXT NOT NULL, size INTEGER NOT NULL,
    sha256 TEXT NOT NULL, managed_filename TEXT NOT NULL UNIQUE,
    imported_at INTEGER NOT NULL, source TEXT NOT NULL, description TEXT NOT NULL,
    last_verified_at INTEGER, integrity INTEGER CHECK(integrity IN (0,1))
);
CREATE INDEX idx_evidence_imported ON evidence(imported_at DESC,id DESC);
CREATE TABLE evidence_custody (
    id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
    timestamp INTEGER NOT NULL, actor TEXT NOT NULL, operation TEXT NOT NULL, details TEXT NOT NULL
);
CREATE INDEX idx_evidence_custody_evidence ON evidence_custody(evidence_id,timestamp DESC,id);
CREATE TABLE investigation_events (
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE RESTRICT,
    attached_at INTEGER NOT NULL, PRIMARY KEY(investigation_id,event_id)
);
CREATE TABLE investigation_iocs (
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE RESTRICT,
    attached_at INTEGER NOT NULL, PRIMARY KEY(investigation_id,ioc_id)
);
CREATE TABLE investigation_alerts (
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE RESTRICT,
    attached_at INTEGER NOT NULL, PRIMARY KEY(investigation_id,alert_id)
);
CREATE TABLE investigation_evidence (
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
    attached_at INTEGER NOT NULL, PRIMARY KEY(investigation_id,evidence_id)
);
CREATE TABLE evidence_import_jobs (
    id TEXT PRIMARY KEY, name TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','running','completed','cancelled','failed')),
    bytes_read INTEGER NOT NULL, total_bytes INTEGER NOT NULL, started_at INTEGER NOT NULL,
    finished_at INTEGER, evidence_id TEXT REFERENCES evidence(id) ON DELETE RESTRICT, error TEXT
);
CREATE INDEX idx_evidence_jobs_started ON evidence_import_jobs(started_at DESC,id);
INSERT INTO schema_migrations(version,applied_at) VALUES(3,CAST(unixepoch('subsec')*1000 AS INTEGER));
PRAGMA user_version=3;
