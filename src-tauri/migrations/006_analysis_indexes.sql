-- Cover the per-event IOC joins and typed detection windows.
CREATE INDEX idx_ioc_observations_event ON ioc_observations(event_id, ioc_id);
CREATE INDEX idx_events_user_time ON events(user, timestamp);
CREATE INDEX idx_events_source_ip_time ON events(source_ip, timestamp);
INSERT INTO schema_migrations(version,applied_at) VALUES(6,CAST(unixepoch('subsec') * 1000 AS INTEGER));
PRAGMA user_version = 6;
