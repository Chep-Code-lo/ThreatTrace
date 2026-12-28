//! SQLite persistence with versioned migrations, FTS5, bounded pages and batch writes.
mod maintenance;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use chrono::Utc;
use rusqlite::{
    functions::FunctionFlags,
    params, params_from_iter,
    types::{Type, Value},
    Connection, OptionalExtension, Row, TransactionBehavior,
};
use serde::de::DeserializeOwned;

use crate::{models::*, query, CoreError, Result};

const MIGRATION: &str = include_str!("../../../migrations/001_initial.sql");
const SECURITY_MIGRATION: &str = include_str!("../../../migrations/002_security.sql");
const CASES_MIGRATION: &str = include_str!("../../../migrations/003_cases.sql");
const INTELLIGENCE_MIGRATION: &str = include_str!("../../../migrations/004_intelligence.sql");
const MIGRATIONS: &[&str] = &[
    MIGRATION,
    SECURITY_MIGRATION,
    CASES_MIGRATION,
    INTELLIGENCE_MIGRATION,
    include_str!("../../../migrations/005_evtx.sql"),
    include_str!("../../../migrations/006_analysis_indexes.sql"),
    include_str!("../../../migrations/007_case_activity.sql"),
    include_str!("../../../migrations/008_alert_cases.sql"),
    include_str!("../../../migrations/009_redundant_indexes.sql"),
];
/// Latest supported persistent schema. Backups from newer releases are rejected.
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;
pub(crate) const SUMMARY_COLUMNS: &str = "e.id,e.timestamp,e.ingested_at,e.severity,e.source,e.event_type,e.host,e.user,e.source_ip,e.destination_ip,substr(e.message,1,4096),e.import_job_id";
const PAGE_MAX: u32 = 100;
type Cache = HashMap<String, (Instant, Dashboard)>;
type HealthCache = Option<(Instant, bool, String, u32)>;

/// Connection lifetime protects snapshot replacement; heavy operations run on blocking workers.
pub(crate) struct ManagedConnection {
    connection: Connection,
    _guard: parking_lot::ArcRwLockReadGuard<parking_lot::RawRwLock, ()>,
}
impl std::ops::Deref for ManagedConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.connection
    }
}
impl std::ops::DerefMut for ManagedConnection {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }
}

/// Cloneable connection factory. Call its blocking operations from a blocking worker.
#[derive(Clone)]
pub struct Database {
    pub(crate) path: Arc<PathBuf>,
    pub(crate) maintenance: Arc<parking_lot::RwLock<()>>,
    dashboard_cache: Arc<Mutex<Cache>>,
    generation: Arc<AtomicU64>,
    health_cache: Arc<Mutex<HealthCache>>,
}

fn validation(message: &str) -> CoreError {
    CoreError::Validation(message.into())
}
fn check_migration_history(db: &Connection, version: u32) -> Result<()> {
    let valid: bool = db.query_row(
        "SELECT count(*)=?1 AND min(version)=1 AND max(version)=?1 FROM schema_migrations",
        [version],
        |row| row.get(0),
    )?;
    if !valid {
        return Err(validation(
            "The database migration history is inconsistent.",
        ));
    }
    Ok(())
}
fn sql_integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| validation("Integer exceeds SQLite's signed 64-bit range"))
}
fn unsigned(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(error))
    })
}
fn serialized<T: DeserializeOwned>(value: String, column: usize) -> rusqlite::Result<T> {
    serde_json::from_value(serde_json::Value::String(value)).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Text, Box::new(error))
    })
}
pub(crate) fn event_row(row: &Row<'_>) -> rusqlite::Result<EventSummary> {
    Ok(EventSummary {
        id: row.get(0)?,
        timestamp: row.get(1)?,
        ingested_at: row.get(2)?,
        severity: serialized(row.get(3)?, 3)?,
        source: row.get(4)?,
        event_type: row.get(5)?,
        host: row.get(6)?,
        user: row.get(7)?,
        source_ip: row.get(8)?,
        destination_ip: row.get(9)?,
        message: row.get(10)?,
        import_job_id: row.get(11)?,
    })
}
fn job_row(row: &Row<'_>) -> rusqlite::Result<ImportJob> {
    Ok(ImportJob {
        id: row.get(0)?,
        name: row.get(1)?,
        format: serialized(row.get(2)?, 2)?,
        status: serialized(row.get(3)?, 3)?,
        processed: unsigned(row, 4)?,
        imported: unsigned(row, 5)?,
        duplicates: unsigned(row, 6)?,
        failed: unsigned(row, 7)?,
        bytes_read: unsigned(row, 8)?,
        total_bytes: unsigned(row, 9)?,
        started_at: row.get(10)?,
        finished_at: row.get(11)?,
        error: row.get(12)?,
        source_sha256: row.get(13)?,
        source_modified_at: row.get(14)?,
    })
}
const JOB_COLUMNS: &str = "id,name,format,status,processed,imported,duplicates,failed,bytes_read,total_bytes,started_at,finished_at,error,source_sha256,source_modified_at";

/// Omitting the tautology enables SQLite's Count opcode. A cursor limits
/// only the returned page, never the total for the filter snapshot.
fn count_events(connection: &Connection, condition: &str, parameters: &[Value]) -> Result<u64> {
    let sql = if condition == " WHERE (1=1)" && parameters.is_empty() {
        "SELECT COUNT(*) FROM events".to_owned()
    } else {
        format!("SELECT COUNT(*) FROM events e{condition}")
    };
    Ok(
        connection.query_row(&sql, params_from_iter(parameters.iter()), |row| {
            unsigned(row, 0)
        })?,
    )
}

pub(crate) fn append_filters(
    sql: &mut String,
    values: &mut Vec<Value>,
    from: Option<i64>,
    to: Option<i64>,
    severities: &[Severity],
    source: Option<&str>,
) -> Result<()> {
    if matches!((from,to),(Some(start),Some(end)) if start > end) {
        return Err(validation("Start time must not be after end time"));
    }
    if severities.len() > 5 {
        return Err(validation("At most five severity filters are allowed"));
    }
    if let Some(source) = source {
        if source.len() > 256 {
            return Err(validation("Source filter exceeds 256 bytes"));
        }
        sql.push_str(" AND e.source = ?");
        values.push(Value::Text(source.into()));
    }
    if let Some(start) = from {
        sql.push_str(" AND e.timestamp >= ?");
        values.push(Value::Integer(start));
    }
    if let Some(end) = to {
        sql.push_str(" AND e.timestamp <= ?");
        values.push(Value::Integer(end));
    }
    if !severities.is_empty() {
        sql.push_str(" AND e.severity IN (");
        for (index, severity) in severities.iter().enumerate() {
            if index > 0 {
                sql.push(',');
            }
            sql.push('?');
            values.push(Value::Text(severity.as_str().into()));
        }
        sql.push(')');
    }
    Ok(())
}

impl Database {
    /// Open or create a local database, migrate atomically and recover interrupted imports.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let database = Self {
            path: Arc::new(path.to_path_buf()),
            maintenance: Arc::new(parking_lot::RwLock::new(())),
            dashboard_cache: Arc::new(Mutex::new(HashMap::new())),
            generation: Arc::new(AtomicU64::new(0)),
            health_cache: Arc::new(Mutex::new(None)),
        };
        let mut connection = database.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: u32 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(validation(
                "This database was created by a newer ThreatTrace version",
            ));
        }
        for migration in &MIGRATIONS[version as usize..] {
            transaction.execute_batch(migration)?;
        }
        check_migration_history(&transaction, SCHEMA_VERSION)?;
        let now = Utc::now().timestamp_millis();
        transaction.execute("INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) SELECT ?, 'job_interrupted', 'background_job', id, '{}' FROM background_jobs WHERE status IN ('pending','running')",[now])?;
        transaction.execute("UPDATE background_jobs SET status='failed',finished_at=?,error='Application stopped before the job completed. Committed artifacts are preserved.' WHERE status IN ('pending','running')",[now])?;
        transaction.execute("UPDATE threat_feeds SET status='failed',error='Local import interrupted. Committed batches are retained.' WHERE kind IN ('local_csv','local_json','stix') AND status='running'",[])?;
        transaction.execute("UPDATE evidence_import_jobs SET status='failed',finished_at=?,error='Application stopped before the evidence import completed.' WHERE status IN ('pending','running')",[now])?;
        transaction.execute("INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) SELECT ?, 'import_interrupted', 'import_job', id, '{}' FROM import_jobs WHERE status IN ('pending','running')",[now])?;
        transaction.execute("UPDATE import_jobs SET status='failed',finished_at=?,error='Application stopped before the import completed; committed batches are preserved.' WHERE status IN ('pending','running')",[now])?;
        transaction.commit()?;
        database.initialize_security()?;
        database.initialize_attack()?;
        Ok(database)
    }

    pub(crate) fn connect(&self) -> Result<ManagedConnection> {
        let guard = self.maintenance.read_arc_recursive();
        let connection = self.open_connection()?;
        Ok(ManagedConnection {
            connection,
            _guard: guard,
        })
    }

    // Call only while holding a shared connection guard or the exclusive restore guard.
    fn open_connection(&self) -> Result<Connection> {
        let connection = Connection::open(self.path.as_ref())?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
        connection.create_scalar_function(
            "tt_cidr_contains",
            2,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |context| {
                let address: Option<String> = context.get(0)?;
                let cidr: String = context.get(1)?;
                Ok(address
                    .as_deref()
                    .is_some_and(|address| query::cidr_contains(address, &cidr)))
            },
        )?;
        Ok(connection)
    }

    pub(crate) fn invalidate(&self) -> Result<()> {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.dashboard_cache
            .lock()
            .map_err(|_| CoreError::Worker("Dashboard cache lock is unavailable".into()))?
            .clear();
        Ok(())
    }

    /// Report integrity (cached up to 30 seconds) and current database plus WAL disk usage.
    pub fn status(&self) -> Result<DatabaseStatus> {
        let _guard = self.maintenance.read_recursive();
        let cached = self
            .health_cache
            .lock()
            .map_err(|_| CoreError::Worker("Database status cache lock is unavailable".into()))?
            .as_ref()
            .filter(|(created, _, _, _)| created.elapsed() < Duration::from_secs(30))
            .cloned();
        let (healthy, journal_mode, schema_version) =
            if let Some((_, healthy, journal_mode, schema_version)) = cached {
                (healthy, journal_mode, schema_version)
            } else {
                let connection = self.connect()?;
                let check: String =
                    connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
                let journal_mode: String =
                    connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
                let schema_version =
                    connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
                let healthy = check == "ok";
                *self.health_cache.lock().map_err(|_| {
                    CoreError::Worker("Database status cache lock is unavailable".into())
                })? = Some((
                    Instant::now(),
                    healthy,
                    journal_mode.clone(),
                    schema_version,
                ));
                (healthy, journal_mode, schema_version)
            };
        let mut wal_path = self.path.as_os_str().to_os_string();
        wal_path.push("-wal");
        let wal_bytes = match std::fs::metadata(PathBuf::from(wal_path)) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        let database_bytes = std::fs::metadata(self.path.as_ref())?.len() + wal_bytes;
        Ok(DatabaseStatus {
            healthy,
            journal_mode,
            schema_version,
            database_bytes,
        })
    }

    /// Query a bounded page using an immutable event-ID cursor. Raw fields are separate.
    pub fn query_events(&self, request: &EventQuery) -> Result<EventPage> {
        if request.limit > PAGE_MAX {
            return Err(validation("Event pages are limited to 100 records"));
        }
        self.event_page(request)
    }

    /// Single read snapshot for bounded report projections. IPC pages remain limited to 100.
    pub(crate) fn event_page(&self, request: &EventQuery) -> Result<EventPage> {
        if request.limit > 1000 {
            return Err(validation("Event summary limit exceeded"));
        }
        let limit = if request.limit == 0 {
            50
        } else {
            request.limit
        };
        if request.cursor.is_some_and(|cursor| cursor <= 0) {
            return Err(validation("Event cursor must be a positive ID"));
        }
        let compiled = query::compile(&request.query)?;
        let mut condition = format!(" WHERE ({})", compiled.sql);
        let mut parameters = compiled.parameters;
        append_filters(
            &mut condition,
            &mut parameters,
            request.from,
            request.to,
            &request.severity,
            request.source.as_deref(),
        )?;
        let connection = self.connect()?;
        let connection = connection.unchecked_transaction()?;
        let total = count_events(&connection, &condition, &parameters)?;
        let direction = match request.direction {
            SortDirection::Asc => "ASC",
            SortDirection::Desc => "DESC",
        };
        if let Some(cursor) = request.cursor {
            condition.push_str(match request.direction {
                SortDirection::Asc => " AND e.id > ?",
                SortDirection::Desc => " AND e.id < ?",
            });
            parameters.push(Value::Integer(cursor));
        }
        parameters.push(Value::Integer(i64::from(limit) + 1));
        let sql = format!(
            "SELECT {SUMMARY_COLUMNS} FROM events e{condition} ORDER BY e.id {direction} LIMIT ?"
        );
        let mut statement = connection.prepare_cached(&sql)?;
        let mut items = statement
            .query_map(params_from_iter(parameters.iter()), event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let has_more = items.len() > limit as usize;
        items.truncate(limit as usize);
        let next_cursor = if has_more {
            items.last().map(|event| event.id)
        } else {
            None
        };
        Ok(EventPage {
            items,
            next_cursor,
            total,
        })
    }

    /// Count a reanalysis scope once and freeze its high-water ID. Release
    /// each read statement before scheduling writes so the WAL can checkpoint.
    pub(crate) fn visit_analysis_ids(
        &self,
        request: &EventQuery,
        context: &crate::jobs::JobContext,
        mut visit: impl FnMut(&[i64]) -> Result<()>,
    ) -> Result<()> {
        let compiled = query::compile(&request.query)?;
        let mut condition = format!(" WHERE ({})", compiled.sql);
        let mut values = compiled.parameters;
        append_filters(
            &mut condition,
            &mut values,
            request.from,
            request.to,
            &request.severity,
            request.source.as_deref(),
        )?;
        let mut conn = self.connect()?;
        let cancel = context.cancellation.clone();
        conn.progress_handler(5000, Some(move || cancel.is_cancelled()))?;
        let scope = conn.query_row(
            &format!("SELECT count(*),coalesce(max(e.id),0) FROM events e{condition}"),
            params_from_iter(values.iter()),
            |row| Ok((unsigned(row, 0)?, row.get::<_, i64>(1)?)),
        );
        context.check()?;
        let (total, last) = scope?;
        context.progress(0, total)?;
        let mut page = conn.prepare(&format!(
            "SELECT e.id FROM events e{condition} AND e.id<=? AND e.id>? ORDER BY e.id LIMIT 100"
        ))?;
        values.push(Value::Integer(last));
        let mut cursor = 0;
        let mut processed = 0;
        while cursor < last {
            context.check()?;
            let after = Value::Integer(cursor);
            let ids = page
                .query_map(
                    params_from_iter(values.iter().chain(std::iter::once(&after))),
                    |r| r.get::<_, i64>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>();
            context.check()?;
            let ids = ids?;
            let Some(&next) = ids.last() else {
                return Err(validation("Analysis scope changed while scanning."));
            };
            cursor = next;
            visit(&ids)?;
            processed += ids.len() as u64;
            context.progress(processed, total)?;
        }
        context.check()
    }

    /// Stream a consistent filtered export through one prepared statement.
    /// Cursor and UI page size are ignored; scopes larger than one million records are rejected.
    pub fn visit_events_for_export(
        &self,
        request: &EventQuery,
        mut visitor: impl FnMut(EventSummary, u64, String) -> Result<()>,
    ) -> Result<u64> {
        let compiled = query::compile(&request.query)?;
        let mut condition = format!(" WHERE ({})", compiled.sql);
        let mut parameters = compiled.parameters;
        append_filters(
            &mut condition,
            &mut parameters,
            request.from,
            request.to,
            &request.severity,
            request.source.as_deref(),
        )?;
        let mut connection = self.connect()?;
        let transaction = connection.transaction()?;
        let total = count_events(&transaction, &condition, &parameters)?;
        if total > 1_000_000 {
            return Err(validation(
                "Export scope exceeds one million events; narrow the filters",
            ));
        }
        let direction = match request.direction {
            SortDirection::Asc => "ASC",
            SortDirection::Desc => "DESC",
        };
        let full_columns = SUMMARY_COLUMNS.replace("substr(e.message,1,4096)", "e.message");
        {
            let mut statement = transaction.prepare_cached(&format!("SELECT {full_columns},e.record_number,e.fingerprint FROM events e{condition} ORDER BY e.id {direction}"))?;
            let mut rows = statement.query(params_from_iter(parameters.iter()))?;
            while let Some(row) = rows.next()? {
                visitor(event_row(row)?, unsigned(row, 12)?, row.get(13)?)?;
            }
        }
        transaction.commit()?;
        Ok(total)
    }

    /// The interactive detail view can inspect exact EVTX bytes. Batch analysis
    /// and report generation never pay for the hex expansion.
    pub fn inspect_event(&self, id: i64) -> Result<EventDetail> {
        let _guard = self.maintenance.read_recursive();
        let mut detail = self.event_detail(id)?;
        detail.evtx = self.connect()?.query_row(
            "SELECT j.name,j.source_sha256,j.source_modified_at,CAST(o.file_offset AS TEXT),r.parser,hex(r.frame)
             FROM evtx_records r JOIN evtx_occurrences o ON o.event_id=r.event_id
             JOIN import_jobs j ON j.id=o.import_job_id
             WHERE r.event_id=? AND o.import_job_id=? AND o.record_number=?",
            params![id, detail.event.import_job_id, sql_integer(detail.record_number)?],
            |row| Ok(EvtxProvenance {
                source_name: row.get(0)?, source_sha256: row.get(1)?, source_modified_at: row.get(2)?,
                file_offset: row.get(3)?, parser: row.get(4)?, frame_hex: row.get(5)?,
            }),
        ).optional()?;
        Ok(detail)
    }

    /// Retrieve one bounded textual representation and its flexible attributes.
    pub fn event_detail(&self, id: i64) -> Result<EventDetail> {
        if id <= 0 {
            return Err(validation("Event ID must be positive"));
        }
        let connection = self.connect()?;
        let detail_columns = SUMMARY_COLUMNS.replace("substr(e.message,1,4096)", "e.message");
        let sql = format!("SELECT {detail_columns},e.raw,e.fields,e.record_number,e.fingerprint FROM events e WHERE e.id=?");
        let item = connection
            .query_row(&sql, [id], |row| {
                let fields_text: String = row.get(13)?;
                let fields = serde_json::from_str(&fields_text).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(13, Type::Text, Box::new(error))
                })?;
                let event = event_row(row)?;
                Ok(EventDetail {
                    evtx: None,
                    event,
                    raw: row.get(12)?,
                    fields,
                    record_number: unsigned(row, 14)?,
                    fingerprint: row.get(15)?,
                })
            })
            .optional()?;
        item.ok_or_else(|| CoreError::NotFound("Event does not exist".into()))
    }

    /// Bounded source aggregation for filters; high-cardinality source sets are capped.
    pub fn sources(&self) -> Result<Vec<SourceCount>> {
        let connection = self.connect()?;
        let mut statement = connection.prepare_cached("SELECT source,COUNT(*) FROM events GROUP BY source ORDER BY COUNT(*) DESC,source LIMIT 100")?;
        let result = statement
            .query_map([], |row| {
                Ok(SourceCount {
                    source: row.get(0)?,
                    count: unsigned(row, 1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }

    /// Real aggregate dashboard, cached for three seconds and invalidated by writes.
    pub fn dashboard(&self, filter: &DashboardFilter) -> Result<Dashboard> {
        let _guard = self.maintenance.read_recursive();
        let mut condition = " WHERE 1=1".to_string();
        let mut parameters = Vec::new();
        append_filters(
            &mut condition,
            &mut parameters,
            filter.from,
            filter.to,
            &filter.severity,
            filter.source.as_deref(),
        )?;
        let key = serde_json::to_string(filter)?;
        let generation = self.generation.load(Ordering::Acquire);
        {
            let cache = self
                .dashboard_cache
                .lock()
                .map_err(|_| CoreError::Worker("Dashboard cache lock is unavailable".into()))?;
            if let Some((_, value)) = cache
                .get(&key)
                .filter(|(created, _)| created.elapsed() < Duration::from_secs(3))
            {
                return Ok(value.clone());
            }
        }
        let connection = self.connect()?;
        let connection = connection.unchecked_transaction()?;
        let (total_events, unique_hosts) = connection.query_row(
            &format!("SELECT COUNT(*),COUNT(DISTINCT NULLIF(e.host,'')) FROM events e{condition}"),
            params_from_iter(parameters.iter()),
            |row| Ok((unsigned(row, 0)?, unsigned(row, 1)?)),
        )?;
        let total_imports =
            connection.query_row("SELECT COUNT(*) FROM import_jobs", [], |row| {
                unsigned(row, 0)
            })?;
        let mut statement = connection.prepare_cached(&format!(
            "SELECT e.severity,COUNT(*) FROM events e{condition} GROUP BY e.severity"
        ))?;
        let severity_counts = statement
            .query_map(params_from_iter(parameters.iter()), |row| {
                Ok(SeverityCount {
                    severity: serialized(row.get(0)?, 0)?,
                    count: unsigned(row, 1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut statement = connection.prepare_cached(&format!("SELECT e.source,COUNT(*) FROM events e{condition} GROUP BY e.source ORDER BY COUNT(*) DESC,e.source LIMIT 10"))?;
        let sources = statement
            .query_map(params_from_iter(parameters.iter()), |row| {
                Ok(SourceCount {
                    source: row.get(0)?,
                    count: unsigned(row, 1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut statement = connection.prepare_cached(&format!(
            "SELECT {SUMMARY_COLUMNS} FROM events e{condition} ORDER BY e.id DESC LIMIT 8"
        ))?;
        let recent_events = statement
            .query_map(params_from_iter(parameters.iter()), event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // At most 90 occupied UTC-day buckets. Unknown event times are omitted, never invented.
        let mut statement = connection.prepare_cached(&format!("SELECT (e.timestamp/86400000 - (e.timestamp < 0 AND e.timestamp%86400000 != 0))*86400000 AS bucket,COUNT(*) FROM events e{condition} AND e.timestamp IS NOT NULL GROUP BY bucket ORDER BY bucket DESC LIMIT 90"))?;
        let mut timeline = statement
            .query_map(params_from_iter(parameters.iter()), |row| {
                Ok(TimelineBucket {
                    timestamp: row.get(0)?,
                    count: unsigned(row, 1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        timeline.reverse();
        let dashboard = Dashboard {
            total_events,
            total_imports,
            unique_hosts,
            severity_counts,
            timeline,
            recent_events,
            sources,
            database: self.status()?,
        };
        let mut cache = self
            .dashboard_cache
            .lock()
            .map_err(|_| CoreError::Worker("Dashboard cache lock is unavailable".into()))?;
        if cache.len() >= 8 {
            cache.clear();
        }
        if self.generation.load(Ordering::Acquire) == generation {
            cache.insert(key, (Instant::now(), dashboard.clone()));
        }
        Ok(dashboard)
    }

    /// Persist the scope of a user-authorized event export without recording its filesystem path.
    pub fn record_export_audit(
        &self,
        request: &EventQuery,
        exported: u64,
        cancelled: bool,
    ) -> Result<()> {
        let connection = self.connect()?;
        let details =
            serde_json::json!({"scope":request, "exported":exported, "cancelled":cancelled})
                .to_string();
        connection.execute("INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,?, 'events', '', ?)", params![Utc::now().timestamp_millis(), if cancelled { "events_export_cancelled" } else { "events_exported" }, details])?;
        Ok(())
    }

    pub fn create_import_job(&self, job: &ImportJob) -> Result<()> {
        if job.id.len() > 64
            || job.id.is_empty()
            || job.name.len() > 256
            || job.total_bytes > i64::MAX as u64
        {
            return Err(validation("Import metadata exceeds its allowed bounds"));
        }
        let mut connection = self.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("INSERT INTO import_jobs(id,name,format,status,processed,imported,duplicates,failed,bytes_read,total_bytes,started_at,finished_at,error,source_sha256,source_modified_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",params![job.id,job.name,job.format.as_str(),job.status.as_str(),sql_integer(job.processed)?,sql_integer(job.imported)?,sql_integer(job.duplicates)?,sql_integer(job.failed)?,sql_integer(job.bytes_read)?,sql_integer(job.total_bytes)?,job.started_at,job.finished_at,job.error,job.source_sha256,job.source_modified_at])?;
        transaction.execute("INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,'import_started','import_job',?,'{}')",params![Utc::now().timestamp_millis(),job.id])?;
        transaction.commit()?;
        self.invalidate()
    }

    pub fn update_import_job(&self, job: &ImportJob) -> Result<()> {
        let mut connection = self.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_job(&transaction, job)?;
        transaction.commit()?;
        self.invalidate()
    }

    fn write_job(transaction: &rusqlite::Transaction<'_>, job: &ImportJob) -> Result<()> {
        let previous: String = transaction
            .query_row(
                "SELECT status FROM import_jobs WHERE id=?",
                [&job.id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Import job does not exist".into()))?;
        transaction.execute("UPDATE import_jobs SET status=?,processed=?,imported=?,duplicates=?,failed=?,bytes_read=?,finished_at=?,source_sha256=?,error=? WHERE id=?",params![job.status.as_str(),sql_integer(job.processed)?,sql_integer(job.imported)?,sql_integer(job.duplicates)?,sql_integer(job.failed)?,sql_integer(job.bytes_read)?,job.finished_at,job.source_sha256,job.error.as_deref().map(|value| value.chars().take(1024).collect::<String>()),job.id])?;
        if previous != job.status.as_str() {
            transaction.execute("INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,'import_status_changed','import_job',?,?)",params![Utc::now().timestamp_millis(),job.id,serde_json::json!({"status":job.status}).to_string()])?;
        }
        Ok(())
    }

    /// Retain the connection and its prepared statement cache for one import.
    /// No read or write transaction is held while waiting for the parser.
    pub(crate) fn import_writer(&self) -> Result<ImportWriter<'_>> {
        let connection = self.connect()?;
        connection.set_prepared_statement_cache_capacity(48);
        Ok(ImportWriter {
            db: self,
            connection,
        })
    }
}

mod evtx_writer;

pub(crate) struct ImportWriter<'db> {
    db: &'db Database,
    pub(crate) connection: ManagedConnection,
}

impl ImportWriter<'_> {
    /// The event rows, FTS triggers, record errors and history counters share one
    /// commit. Only publish the updated counters and IDs after that commit succeeds.
    pub(crate) fn commit_import_batch(
        &mut self,
        job: &mut ImportJob,
        events: &[NewEvent],
        errors: &[ImportRecordError],
        bytes_read: u64,
        dedup: bool,
        token: &tokio_util::sync::CancellationToken,
    ) -> Result<InsertOutcome> {
        if events.len().saturating_add(errors.len()) > 1000 || job.status != ImportStatus::Running {
            return Err(validation(
                "A running import can commit up to 1000 records per batch.",
            ));
        }
        let transaction = crate::timed!(
            StoreBegin,
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
        )?;
        let outcome = Database::write_events(&transaction, &job.id, events, dedup, Some(token))?;
        if token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        Database::write_errors(&transaction, &job.id, errors)?;
        let mut updated = job.clone();
        updated.processed += (events.len() + errors.len()) as u64;
        updated.imported += outcome.inserted;
        updated.duplicates += outcome.duplicates;
        updated.failed += errors.len() as u64;
        updated.bytes_read = bytes_read.min(job.total_bytes);
        Database::write_job(&transaction, &updated)?;
        if token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        crate::timed!(StoreCommit, transaction.commit())?;
        *job = updated;
        self.db.invalidate()?;
        Ok(outcome)
    }
}

impl Database {
    /// Insert one bounded batch transactionally. Optional dedup checks indexed fingerprints.
    pub fn insert_events(
        &self,
        job_id: &str,
        events: &[NewEvent],
        dedup: bool,
    ) -> Result<InsertOutcome> {
        let mut connection = self.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = Self::write_events(&transaction, job_id, events, dedup, None)?;
        transaction.commit()?;
        self.invalidate()?;
        Ok(outcome)
    }

    fn write_events(
        transaction: &rusqlite::Transaction<'_>,
        job_id: &str,
        events: &[NewEvent],
        dedup: bool,
        token: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<InsertOutcome> {
        if events.len() > 1000 {
            return Err(validation("Import batches are limited to 1000 records"));
        }
        for event in events {
            let strings = [
                Some(event.source.as_str()),
                event.event_type.as_deref(),
                event.host.as_deref(),
                event.user.as_deref(),
                event.source_ip.as_deref(),
                event.destination_ip.as_deref(),
            ];
            if strings.iter().flatten().any(|value| value.len() > 256) || event.source.is_empty() {
                return Err(validation(
                    "Typed event fields must be at most 256 bytes and source must not be empty",
                ));
            }
            if event.raw.len() > 1024 * 1024
                || event.message.len() > 1024 * 1024
                || event.fingerprint.len() != 64
                || !event
                    .fingerprint
                    .bytes()
                    .all(|character| character.is_ascii_hexdigit())
                || event.record_number == 0
                || event.record_number > i64::MAX as u64
            {
                return Err(validation("Event record exceeds its allowed bounds"));
            }
        }
        let mut outcome = InsertOutcome::default();
        let now = Utc::now().timestamp_millis();
        {
            let mut duplicate_statement = transaction
                .prepare_cached("SELECT id FROM events WHERE fingerprint=? ORDER BY id LIMIT 1")?;
            let mut insert = transaction.prepare_cached(&evtx_writer::SINGLE)?;
            for group in events.chunks(evtx_writer::WIDTH) {
                if let Some(token) = token {
                    if let Some(ids) = evtx_writer::try_group(
                        transaction,
                        &mut duplicate_statement,
                        group,
                        job_id,
                        now,
                        dedup,
                        token,
                    )? {
                        for (event, id) in group.iter().zip(ids) {
                            Self::write_occurrence(transaction, job_id, event, id, true)?;
                            outcome.inserted_ids.push(id);
                        }
                        outcome.inserted += group.len() as u64;
                        continue;
                    }
                }
                for event in group {
                    if token.is_some_and(|t| t.is_cancelled()) {
                        return Err(CoreError::Cancelled);
                    }
                    if dedup {
                        let existing = crate::timed!(
                            DuplicateCheck,
                            duplicate_statement
                                .query_row([&event.fingerprint], |row| row.get::<_, i64>(0))
                                .optional()
                        )?;
                        if let Some(id) = existing {
                            Self::write_occurrence(transaction, job_id, event, id, false)?;
                            outcome.duplicates += 1;
                            continue;
                        }
                    }
                    let fields = crate::timed!(FieldsEncode, serde_json::to_string(&event.fields))?;
                    if fields.len() > 2 * 1024 * 1024 {
                        return Err(validation("Flexible event fields exceed 2 MiB"));
                    }
                    crate::timed!(InsertWithIndexesAndFts, {
                        evtx_writer::bind(&mut insert, 0, event, &fields, job_id, now)?;
                        insert.raw_execute()
                    })?;
                    outcome.inserted += 1;
                    let id = transaction.last_insert_rowid();
                    Self::write_occurrence(transaction, job_id, event, id, true)?;
                    outcome.inserted_ids.push(id);
                }
            }
        }
        Ok(outcome)
    }

    fn write_occurrence(
        tx: &rusqlite::Transaction<'_>,
        job_id: &str,
        event: &NewEvent,
        id: i64,
        new: bool,
    ) -> Result<()> {
        #[cfg(feature = "import-profile")]
        let _timer = crate::profile::Stage::BinaryProvenance.start();
        if let Some(frame) = &event.evtx {
            if new {
                tx.prepare_cached("INSERT INTO evtx_records(event_id,frame,parser) VALUES(?,?,?)")?
                    .execute(params![id, frame.bytes, crate::import::EVTX_PARSER])?;
            }
            tx.prepare_cached("INSERT INTO evtx_occurrences(import_job_id,record_number,event_id,file_offset) VALUES(?,?,?,?)")?
                .execute(params![job_id, sql_integer(event.record_number)?, id, sql_integer(frame.file_offset)?])?;
        }
        Ok(())
    }

    pub fn record_import_errors(&self, job_id: &str, errors: &[ImportRecordError]) -> Result<()> {
        let mut connection = self.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_errors(&transaction, job_id, errors)?;
        transaction.commit()?;
        Ok(())
    }

    fn write_errors(
        transaction: &rusqlite::Transaction<'_>,
        job_id: &str,
        errors: &[ImportRecordError],
    ) -> Result<()> {
        if errors.len() > 1000 {
            return Err(validation("Error batches are limited to 1000 records"));
        }
        {
            let mut statement = transaction.prepare_cached("INSERT INTO import_errors(import_job_id,record_number,message,raw_excerpt) VALUES(?,?,?,?)")?;
            for error in errors {
                statement.execute(params![
                    job_id,
                    sql_integer(error.record_number)?,
                    error.message.chars().take(1024).collect::<String>(),
                    error.raw_excerpt.chars().take(1024).collect::<String>()
                ])?;
            }
        }
        Ok(())
    }

    pub fn list_import_jobs(&self, limit: u32) -> Result<Vec<ImportJob>> {
        if limit == 0 || limit > 100 {
            return Err(validation(
                "Import history pages must contain 1 to 100 jobs",
            ));
        }
        let connection = self.connect()?;
        let mut statement = connection.prepare_cached(&format!(
            "SELECT {JOB_COLUMNS} FROM import_jobs ORDER BY started_at DESC,id DESC LIMIT ?"
        ))?;
        let result = statement
            .query_map([limit], job_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }

    pub fn get_import_job(&self, id: &str) -> Result<ImportJob> {
        #[cfg(feature = "import-profile")]
        let _timer = crate::profile::Stage::ImportPoll.start();
        if id.len() > 64 {
            return Err(validation("Invalid import job ID"));
        }
        self.connect()?
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM import_jobs WHERE id=?"),
                [id],
                job_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Import job does not exist".into()))
    }

    pub fn list_import_errors(&self, job_id: &str, limit: u32) -> Result<Vec<ImportRecordError>> {
        if job_id.len() > 64 || limit == 0 || limit > 100 {
            return Err(validation(
                "Error history pages must contain 1 to 100 records",
            ));
        }
        let connection = self.connect()?;
        let mut statement = connection.prepare_cached("SELECT record_number,message,raw_excerpt FROM import_errors WHERE import_job_id=? ORDER BY id LIMIT ?")?;
        let result = statement
            .query_map(params![job_id, limit], |row| {
                Ok(ImportRecordError {
                    record_number: unsigned(row, 0)?,
                    message: row.get(1)?,
                    raw_excerpt: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::test_context;
    use tempfile::TempDir;
    fn setup() -> (TempDir, Database) {
        let dir = TempDir::new().unwrap();
        let database = Database::open(dir.path().join("test.db")).unwrap();
        database.create_import_job(&job()).unwrap();
        (dir, database)
    }
    #[test]
    fn export_audit_retains_exact_scope_and_cancellation_without_sql_execution() {
        let (_dir, database) = setup();
        let request = EventQuery {
            query: "host=\"x'; DROP TABLE events; --\"".into(),
            severity: vec![Severity::High],
            ..Default::default()
        };
        database.record_export_audit(&request, 12, false).unwrap();
        database.record_export_audit(&request, 0, true).unwrap();
        let connection = database.connect().unwrap();
        let details: String = connection
            .query_row(
                "SELECT details FROM audit_logs WHERE action='events_exported'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["scope"]["query"], request.query);
        assert_eq!(details["exported"], 12);
        let cancelled: i64 = connection
            .query_row(
                "SELECT count(*) FROM audit_logs WHERE action='events_export_cancelled'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cancelled, 1);
        assert_eq!(
            database.query_events(&EventQuery::default()).unwrap().total,
            0
        );
    }
    fn job() -> ImportJob {
        ImportJob {
            source_sha256: None,
            source_modified_at: None,
            id: "job-1".into(),
            name: "sample.jsonl".into(),
            format: ImportFormat::Jsonl,
            status: ImportStatus::Running,
            processed: 0,
            imported: 0,
            duplicates: 0,
            failed: 0,
            bytes_read: 0,
            total_bytes: 100,
            started_at: 1000,
            finished_at: None,
            error: None,
        }
    }
    fn event(number: u64) -> NewEvent {
        NewEvent {
            evtx: None,
            timestamp: Some(1700000000000 + number as i64),
            severity: Severity::High,
            source: "sysmon".into(),
            event_type: Some("process".into()),
            host: Some("workstation".into()),
            user: Some("analyst".into()),
            source_ip: Some("10.2.3.4".into()),
            destination_ip: None,
            message: format!("powershell execution {number}"),
            raw: format!("raw {number}"),
            fields: serde_json::json!({"pid":number}),
            fingerprint: format!("{number:064x}"),
            record_number: number,
        }
    }
    #[test]
    fn migrations_fts_and_actual_empty_dashboard() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("test.db")).unwrap();
        let dashboard = db.dashboard(&DashboardFilter::default()).unwrap();
        assert_eq!(dashboard.total_events, 0);
        assert!(dashboard.recent_events.is_empty());
        assert!(dashboard.database.healthy);
        assert_eq!(dashboard.database.schema_version, SCHEMA_VERSION);
        assert_eq!(dashboard.database.journal_mode, "wal");
    }
    #[test]
    fn upgrades_legacy_snapshots_and_rolls_back_incomplete_migration_chains() -> Result<()> {
        let dir = TempDir::new()?;
        let legacy = dir.path().join("legacy.ttbackup");
        let raw = Connection::open(&legacy)?;
        raw.execute_batch(MIGRATION)?;
        raw.execute("INSERT INTO settings VALUES('legacy','42')", [])?;
        drop(raw);
        let db = Database::open(dir.path().join("current.db"))?;
        db.restore_from(&legacy, &test_context(&db))?;
        assert_eq!(db.status()?.schema_version, SCHEMA_VERSION);
        assert_eq!(
            db.connect()?
                .query_row("SELECT value FROM settings WHERE key='legacy'", [], |r| {
                    r.get::<_, String>(0)
                })?,
            "42"
        );
        assert_eq!(
            db.list_rules()?.len(),
            crate::security::default_rules().len()
        );
        let raw = Connection::open(&legacy)?;
        assert_eq!(
            raw.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?,
            1
        );
        raw.execute_batch("CREATE TABLE investigations(id INTEGER PRIMARY KEY)")?;
        drop(raw);
        assert!(Database::open(&legacy).is_err());
        let raw = Connection::open(&legacy)?;
        assert_eq!(
            raw.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?,
            1
        );
        assert!(!raw.table_exists(None, "detection_rules")?);
        Ok(())
    }

    #[test]
    fn snapshot_round_trip_preserves_wal_fts_audit_and_invalidates_cached_counts() -> Result<()> {
        let (dir, db) = setup();
        let mut finished = job();
        finished.status = ImportStatus::Completed;
        finished.finished_at = Some(2000);
        db.update_import_job(&finished)?;
        let snapshot = dir.path().join("snapshot.ttbackup");
        let held = db.connect()?;
        db.insert_events("job-1", &[event(1)], false)?;
        held.execute_batch("INSERT INTO settings VALUES('ai','{\"enabled\":true}');
            INSERT INTO threat_feeds(id,name,kind,enabled,timeout_seconds,cache_minutes,sync_interval_minutes)
            VALUES('sample','sample','taxii',1,10,5,15);")?;
        db.backup_to(&snapshot, &test_context(&db))?;
        let original = std::fs::read(&snapshot)?;
        assert!(db.backup_to(&snapshot, &test_context(&db)).is_err());
        drop(held);
        db.insert_events("job-1", &[event(2)], false)?;
        assert_eq!(db.dashboard(&DashboardFilter::default())?.total_events, 2);
        db.restore_from(&snapshot, &test_context(&db))?;
        assert_eq!(std::fs::read(&snapshot)?, original);
        assert_eq!(db.dashboard(&DashboardFilter::default())?.total_events, 1);
        let connection = db.connect()?;
        assert_eq!(connection.query_row("SELECT count(*) FROM audit_logs WHERE action IN ('database_backup','database_restore')", [], |r|r.get::<_,u32>(0))?,2);
        assert!(
            !connection.query_row("SELECT enabled FROM threat_feeds", [], |r| r
                .get::<_, bool>(0))?
        );
        assert!(!connection.query_row(
            "SELECT json_extract(value,'$.enabled') FROM settings WHERE key='ai'",
            [],
            |r| r.get::<_, bool>(0)
        )?);
        drop(connection);
        let db = Database::open(db.path.as_ref())?;
        assert_eq!(
            db.query_events(&EventQuery {
                query: "powershell".into(),
                ..Default::default()
            })?
            .total,
            1
        );
        assert_eq!(db.event_detail(1)?.raw, "raw 1");
        assert_eq!(db.status()?.journal_mode, "wal");
        Ok(())
    }

    #[test]
    fn failed_or_cancelled_maintenance_preserves_live_data_and_destination() -> Result<()> {
        let (dir, db) = setup();
        let path = dir.path().join("sample.ttbackup");
        let context = test_context(&db);
        assert!(db.backup_to(&path, &context).is_err(), "active import");
        assert!(!path.exists());
        let mut finished = job();
        finished.status = ImportStatus::Completed;
        db.update_import_job(&finished)?;
        let cancelled = test_context(&db);
        cancelled.cancellation.cancel();
        assert!(matches!(
            db.backup_to(&path, &cancelled),
            Err(CoreError::Cancelled)
        ));
        assert!(!path.exists());
        db.backup_to(&path, &context)?;
        db.insert_events("job-1", &[event(1)], false)?;
        assert!(matches!(
            db.restore_from(&path, &cancelled),
            Err(CoreError::Cancelled)
        ));
        for sql in [
            "PRAGMA user_version=999",
            "CREATE TRIGGER unexpected AFTER INSERT ON events BEGIN SELECT 1; END",
            "DELETE FROM schema_migrations WHERE version=2",
            "PRAGMA foreign_keys=OFF; INSERT INTO import_errors VALUES(1,'absent',1,'error','')",
        ] {
            let bad = dir.path().join("invalid.ttbackup");
            std::fs::copy(&path, &bad)?;
            Connection::open(&bad)?.execute_batch(sql)?;
            assert!(db.restore_from(&bad, &context).is_err(), "{sql}");
        }
        std::fs::write(&path, b"invalid data")?;
        assert!(db.restore_from(&path, &context).is_err());
        assert_eq!(db.event_detail(1)?.raw, "raw 1");
        assert!(db.status()?.healthy);
        Ok(())
    }
    #[test]
    fn persist_dedup_and_filter() {
        let (_dir, db) = setup();
        assert_eq!(
            db.insert_events("job-1", &[event(1), event(2)], true)
                .unwrap()
                .inserted,
            2
        );
        assert_eq!(
            db.insert_events("job-1", &[event(1)], true)
                .unwrap()
                .duplicates,
            1
        );
        assert_eq!(
            db.insert_events("job-1", &[event(1)], false)
                .unwrap()
                .inserted,
            1
        );
        let page = db
            .query_events(&EventQuery {
                query: "powershell AND source_ip:10.0.0.0/8 AND host:work*".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 3);
        assert_eq!(page.items.len(), 3);
        assert_eq!(db.event_detail(1).unwrap().fields["pid"], 1);
        assert_eq!(
            db.dashboard(&DashboardFilter::default())
                .unwrap()
                .total_events,
            3
        );
        assert_eq!(
            db.dashboard(&DashboardFilter {
                severity: vec![Severity::Critical],
                ..Default::default()
            })
            .unwrap()
            .total_events,
            0
        );
    }
    #[test]
    fn cursor_pages_are_stable_and_bounded() {
        let (_dir, db) = setup();
        db.insert_events("job-1", &(1..=5).map(event).collect::<Vec<_>>(), false)
            .unwrap();
        let first = db
            .query_events(&EventQuery {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            first.items.iter().map(|event| event.id).collect::<Vec<_>>(),
            vec![5, 4]
        );
        let second = db
            .query_events(&EventQuery {
                cursor: first.next_cursor,
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            second
                .items
                .iter()
                .map(|event| event.id)
                .collect::<Vec<_>>(),
            vec![3, 2]
        );
        let third = db
            .query_events(&EventQuery {
                cursor: second.next_cursor,
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(third.items[0].id, 1);
        assert_eq!(third.next_cursor, None);
        assert!(db
            .query_events(&EventQuery {
                limit: 101,
                ..Default::default()
            })
            .is_err());
    }
    #[test]
    fn injection_is_literal_and_fts_is_not_executable() {
        let (_dir, db) = setup();
        db.insert_events("job-1", &[event(1)], false).unwrap();
        assert_eq!(
            db.query_events(&EventQuery {
                query: "host=\"'; DROP TABLE events; --\"".into(),
                ..Default::default()
            })
            .unwrap()
            .total,
            0
        );
        assert_eq!(
            db.query_events(&EventQuery {
                query: "\"powershell OR bogus\"".into(),
                ..Default::default()
            })
            .unwrap()
            .total,
            0
        );
        assert_eq!(db.query_events(&EventQuery::default()).unwrap().total, 1);
    }
    #[test]
    fn recovery_and_error_history_are_persistent() {
        let (dir, db) = setup();
        db.insert_events("job-1", &[event(1)], false).unwrap();
        db.record_import_errors(
            "job-1",
            &[ImportRecordError {
                record_number: 2,
                message: "Malformed JSON".into(),
                raw_excerpt: "{".into(),
            }],
        )
        .unwrap();
        let reopened = Database::open(dir.path().join("test.db")).unwrap();
        assert_eq!(
            reopened.get_import_job("job-1").unwrap().status,
            ImportStatus::Failed
        );
        assert_eq!(
            reopened.query_events(&EventQuery::default()).unwrap().total,
            1
        );
        assert_eq!(
            reopened.list_import_errors("job-1", 100).unwrap()[0].record_number,
            2
        );
        assert!(reopened
            .insert_events("nonexistent-job", &[event(2)], false)
            .is_err());
    }
    #[test]
    fn failed_progress_update_rolls_back_only_the_current_import_batch() -> Result<()> {
        let (dir, db) = setup();
        let mut job = job();
        let first = db.import_writer()?.commit_import_batch(
            &mut job,
            &[event(1), event(1)],
            &[],
            40,
            true,
            &Default::default(),
        )?;
        assert_eq!(first.inserted_ids.len(), 1);
        assert_eq!((job.processed, job.imported, job.duplicates), (2, 1, 1));
        db.connect()?.execute_batch(
            "CREATE TRIGGER reject_progress BEFORE UPDATE OF processed ON import_jobs
             WHEN new.processed>2 BEGIN SELECT RAISE(ABORT, 'test interrupted batch'); END;",
        )?;
        let error = ImportRecordError {
            record_number: 4,
            message: "Invalid record".into(),
            raw_excerpt: "{".into(),
        };
        assert!(db
            .import_writer()?
            .commit_import_batch(
                &mut job,
                &[event(3)],
                &[error],
                85,
                true,
                &Default::default()
            )
            .is_err());
        assert_eq!(
            (job.processed, job.imported, job.failed, job.bytes_read),
            (2, 1, 0, 40)
        );
        let reopened = Database::open(dir.path().join("test.db"))?;
        let saved = reopened.get_import_job(&job.id)?;
        assert_eq!(saved.status, ImportStatus::Failed);
        assert_eq!(
            (
                saved.processed,
                saved.imported,
                saved.duplicates,
                saved.bytes_read
            ),
            (2, 1, 1, 40)
        );
        assert!(reopened.list_import_errors(&job.id, 100)?.is_empty());
        assert_eq!(
            reopened
                .query_events(&EventQuery {
                    query: "powershell".into(),
                    ..Default::default()
                })?
                .total,
            1
        );
        Ok(())
    }
    #[test]
    fn batch_rolls_back_when_a_record_is_invalid() {
        let (_dir, db) = setup();
        let mut oversized = event(2);
        oversized.raw = "x".repeat(1024 * 1024 + 1);
        assert!(db
            .insert_events("job-1", &[event(1), oversized], false)
            .is_err());
        assert_eq!(db.query_events(&EventQuery::default()).unwrap().total, 0);
    }
    #[test]
    fn export_stream_has_full_messages_and_ignores_cursor_and_page() {
        let (_dir, db) = setup();
        let mut first = event(1);
        first.message = "message ".repeat(1000);
        db.insert_events("job-1", &[first.clone(), event(2), event(3)], false)
            .unwrap();
        let mut ids = Vec::new();
        let count = db
            .visit_events_for_export(
                &EventQuery {
                    query: "host:workstation".into(),
                    cursor: Some(2),
                    limit: 1,
                    direction: SortDirection::Asc,
                    ..Default::default()
                },
                |event, record_number, fingerprint| {
                    assert_eq!(event.id as u64, record_number);
                    assert_eq!(fingerprint, format!("{record_number:064x}"));
                    if event.id == 1 {
                        assert_eq!(event.message, first.message);
                    }
                    ids.push(event.id);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(ids, vec![1, 2, 3]);
        assert_eq!(db.event_detail(1).unwrap().event.message, first.message);
        assert_eq!(
            db.query_events(&EventQuery {
                direction: SortDirection::Asc,
                ..Default::default()
            })
            .unwrap()
            .items[0]
                .message
                .len(),
            4096
        );
    }
    #[test]
    fn aggregate_cache_invalidates_and_missing_times_remain_absent() {
        let (_dir, db) = setup();
        assert_eq!(
            db.dashboard(&DashboardFilter::default())
                .unwrap()
                .total_events,
            0
        );
        let mut first = event(1);
        first.timestamp = None;
        db.insert_events("job-1", &[first], false).unwrap();
        let dashboard = db.dashboard(&DashboardFilter::default()).unwrap();
        assert_eq!(dashboard.total_events, 1);
        assert!(dashboard.timeline.is_empty());
        assert_eq!(
            db.query_events(&EventQuery {
                from: Some(0),
                ..Default::default()
            })
            .unwrap()
            .total,
            0
        );
        assert!(db
            .dashboard(&DashboardFilter {
                from: Some(2),
                to: Some(1),
                ..Default::default()
            })
            .is_err());
    }
}
