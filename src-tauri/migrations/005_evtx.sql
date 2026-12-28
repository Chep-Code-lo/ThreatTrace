-- Binary frames may reference names and templates elsewhere in the original chunk.
ALTER TABLE import_jobs ADD COLUMN source_sha256 TEXT CHECK(length(source_sha256) = 64);
ALTER TABLE import_jobs ADD COLUMN source_modified_at INTEGER;
CREATE TABLE evtx_records (
    event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    frame BLOB NOT NULL CHECK(length(frame) BETWEEN 28 AND 65536),
    parser TEXT NOT NULL
);
-- A skipped duplicate still attests to an occurrence in that particular file.
CREATE TABLE evtx_occurrences (
    import_job_id TEXT NOT NULL REFERENCES import_jobs(id) ON DELETE RESTRICT,
    record_number INTEGER NOT NULL CHECK(record_number > 0),
    event_id INTEGER NOT NULL REFERENCES evtx_records(event_id) ON DELETE CASCADE,
    file_offset INTEGER NOT NULL CHECK(file_offset >= 4608),
    PRIMARY KEY(import_job_id, record_number)
) WITHOUT ROWID;
CREATE INDEX idx_evtx_occurrences_event ON evtx_occurrences(event_id);
INSERT INTO schema_migrations(version,applied_at) VALUES(5,CAST(unixepoch('subsec') * 1000 AS INTEGER));
PRAGMA user_version = 5;
