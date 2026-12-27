CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);

CREATE TABLE import_jobs (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, format TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','running','completed','completed_with_errors','cancelled','failed')),
    processed INTEGER NOT NULL DEFAULT 0, imported INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
    bytes_read INTEGER NOT NULL DEFAULT 0, total_bytes INTEGER NOT NULL,
    started_at INTEGER NOT NULL, finished_at INTEGER, error TEXT
);
CREATE INDEX idx_import_jobs_started_at ON import_jobs(started_at DESC);

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    timestamp INTEGER,
    ingested_at INTEGER NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low','info')),
    source TEXT NOT NULL,
    event_type TEXT, host TEXT, user TEXT, source_ip TEXT, destination_ip TEXT,
    message TEXT NOT NULL,
    raw TEXT NOT NULL,
    fields TEXT NOT NULL CHECK(json_valid(fields)),
    fingerprint TEXT NOT NULL,
    record_number INTEGER NOT NULL,
    import_job_id TEXT NOT NULL REFERENCES import_jobs(id) ON DELETE RESTRICT
);
CREATE INDEX idx_events_timestamp ON events(timestamp, id);
CREATE INDEX idx_events_severity ON events(severity, id);
CREATE INDEX idx_events_source ON events(source, id);
CREATE INDEX idx_events_host ON events(host, timestamp);
CREATE INDEX idx_events_user ON events(user, timestamp);
CREATE INDEX idx_events_source_ip ON events(source_ip, timestamp);
CREATE INDEX idx_events_destination_ip ON events(destination_ip, timestamp);
CREATE INDEX idx_events_fingerprint ON events(fingerprint);
CREATE INDEX idx_events_import_job ON events(import_job_id, id);

CREATE VIRTUAL TABLE events_fts USING fts5(message, host, user, source, event_type, content='events', content_rowid='id', tokenize='unicode61');
CREATE TRIGGER events_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid,message,host,user,source,event_type) VALUES(new.id,new.message,new.host,new.user,new.source,new.event_type);
END;
CREATE TRIGGER events_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts,rowid,message,host,user,source,event_type) VALUES('delete',old.id,old.message,old.host,old.user,old.source,old.event_type);
END;
CREATE TRIGGER events_au AFTER UPDATE ON events BEGIN
    INSERT INTO events_fts(events_fts,rowid,message,host,user,source,event_type) VALUES('delete',old.id,old.message,old.host,old.user,old.source,old.event_type);
    INSERT INTO events_fts(rowid,message,host,user,source,event_type) VALUES(new.id,new.message,new.host,new.user,new.source,new.event_type);
END;

CREATE TABLE import_errors (
    id INTEGER PRIMARY KEY, import_job_id TEXT NOT NULL REFERENCES import_jobs(id) ON DELETE RESTRICT,
    record_number INTEGER NOT NULL, message TEXT NOT NULL, raw_excerpt TEXT NOT NULL
);
CREATE INDEX idx_import_errors_job ON import_errors(import_job_id, id);

CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, action TEXT NOT NULL,
    entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, details TEXT NOT NULL CHECK(json_valid(details))
);
CREATE INDEX idx_audit_logs_timestamp ON audit_logs(timestamp);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK(json_valid(value)));

INSERT INTO schema_migrations(version,applied_at) VALUES(1,CAST(unixepoch('subsec') * 1000 AS INTEGER));
PRAGMA user_version = 1;
