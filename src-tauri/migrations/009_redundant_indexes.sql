-- 001 already indexed these exact columns in the same order and collation.
-- Keep idx_events_user and idx_events_source_ip for the aggregation windows.
DROP INDEX idx_events_user_time;
DROP INDEX idx_events_source_ip_time;
INSERT INTO schema_migrations(version,applied_at) VALUES(9,CAST(unixepoch('subsec') * 1000 AS INTEGER));
PRAGMA user_version = 9;
