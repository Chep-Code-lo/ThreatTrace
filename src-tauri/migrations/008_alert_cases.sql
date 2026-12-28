-- Resolve historical observations to cases without rebuilding a transient reverse index.
CREATE INDEX idx_alert_cases ON investigation_alerts(alert_id,investigation_id);
INSERT INTO schema_migrations(version,applied_at) VALUES(8,CAST(unixepoch('subsec') * 1000 AS INTEGER));
PRAGMA user_version = 8;
