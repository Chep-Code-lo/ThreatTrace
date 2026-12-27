CREATE TABLE attack_techniques(id TEXT PRIMARY KEY, name TEXT NOT NULL, parent_id TEXT, tactics TEXT NOT NULL CHECK(json_valid(tactics)), description TEXT NOT NULL, reference_urls TEXT NOT NULL CHECK(json_valid(reference_urls)), dataset_version TEXT NOT NULL);
CREATE TABLE attack_tactics(id TEXT PRIMARY KEY,name TEXT NOT NULL,short_name TEXT NOT NULL,dataset_version TEXT NOT NULL);
CREATE TABLE threat_feeds(id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL,enabled INTEGER NOT NULL,endpoint TEXT,timeout_seconds INTEGER NOT NULL,cache_minutes INTEGER NOT NULL,sync_interval_minutes INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'never_synced',records INTEGER NOT NULL DEFAULT 0,last_synced_at INTEGER,error TEXT);
CREATE TABLE feed_errors(id INTEGER PRIMARY KEY,feed_id TEXT NOT NULL REFERENCES threat_feeds(id) ON DELETE CASCADE,record_number INTEGER NOT NULL,message TEXT NOT NULL,raw_excerpt TEXT NOT NULL,created_at INTEGER NOT NULL);
CREATE INDEX feed_errors_feed ON feed_errors(feed_id,id);
CREATE TABLE provider_cache(provider_id TEXT NOT NULL REFERENCES threat_feeds(id) ON DELETE CASCADE,indicator TEXT NOT NULL,response TEXT NOT NULL CHECK(json_valid(response)),created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,PRIMARY KEY(provider_id,indicator));
INSERT INTO schema_migrations VALUES(4,CAST(unixepoch('subsec')*1000 AS INTEGER)); PRAGMA user_version=4;
