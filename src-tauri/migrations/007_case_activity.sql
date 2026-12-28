-- Filter by case before applying the descending audit cursor.
CREATE INDEX idx_audit_entity ON audit_logs(entity_type,entity_id,id DESC);
INSERT INTO schema_migrations(version,applied_at) VALUES(7,CAST(unixepoch('subsec') * 1000 AS INTEGER));
PRAGMA user_version = 7;
