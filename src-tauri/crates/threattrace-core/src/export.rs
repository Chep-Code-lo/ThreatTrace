//! Streaming event CSV export. Untrusted cells cannot become spreadsheet formulas.
use crate::{models::EventQuery, CoreError, Database, Result};
use std::{
    io::Write,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

/// Prefix potentially executable spreadsheet cells, including leading whitespace/control characters.
pub fn safe_csv_cell(value: &str) -> String {
    let trimmed = value
        .trim_start_matches(|character: char| character.is_whitespace() || character.is_control());
    if trimmed.starts_with(['=', '+', '-', '@']) || value.starts_with(['\t', '\r', '\n']) {
        format!("'{value}")
    } else {
        value.to_owned()
    }
}

/// Export a filtered cursor sequence using a safe temporary file and atomic destination replacement.
/// A 1,000,000-record limit bounds resource use; larger scopes must be split with filters.
pub fn export_events_csv(
    database: &Database,
    filter: &EventQuery,
    destination: &Path,
) -> Result<u64> {
    export_events_csv_cancellable(database, filter, destination, &AtomicBool::new(false))
}

/// Cancel without replacing the destination or retaining temporary data.
pub fn export_events_csv_cancellable(
    database: &Database,
    filter: &EventQuery,
    destination: &Path,
    cancelled: &AtomicBool,
) -> Result<u64> {
    let parent = destination
        .parent()
        .ok_or_else(|| CoreError::Validation("Choose an export directory.".into()))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    let exported = {
        let mut writer = csv::Writer::from_writer(temporary.as_file_mut());
        writer.write_record([
            "id",
            "timestamp_utc",
            "ingested_at_utc",
            "severity",
            "source",
            "event_type",
            "host",
            "user",
            "source_ip",
            "destination_ip",
            "message",
            "import_job_id",
            "record_number",
            "sha256_fingerprint",
        ])?;
        let exported =
            database.visit_events_for_export(filter, |event, record_number, fingerprint| {
                if cancelled.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                let utc = |time| {
                    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(time)
                        .map(|value| value.to_rfc3339())
                        .unwrap_or_default()
                };
                let values = [
                    event.id.to_string(),
                    event.timestamp.map(utc).unwrap_or_default(),
                    utc(event.ingested_at),
                    event.severity.as_str().to_owned(),
                    event.source,
                    event.event_type.unwrap_or_default(),
                    event.host.unwrap_or_default(),
                    event.user.unwrap_or_default(),
                    event.source_ip.unwrap_or_default(),
                    event.destination_ip.unwrap_or_default(),
                    event.message,
                    event.import_job_id,
                    record_number.to_string(),
                    fingerprint,
                ];
                writer.write_record(values.iter().map(|value| safe_csv_cell(value)))?;
                Ok(())
            })?;
        writer.flush()?;
        exported
    };
    temporary.as_file_mut().flush()?;
    temporary.as_file().sync_all()?;
    if cancelled.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }
    temporary
        .persist(destination)
        .map_err(|error| CoreError::Io(error.error))?;
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formula_and_control_prefixes_are_neutralized() {
        for value in [
            "=1+1",
            "+SUM(A1)",
            "-2+3",
            "@evil",
            "  =CMD()",
            "\tvalue",
            "\rvalue",
            "\u{0000}=1",
        ] {
            assert!(safe_csv_cell(value).starts_with('\''), "{value:?}");
        }
        assert_eq!(
            safe_csv_cell("normal,quoted\"value"),
            "normal,quoted\"value"
        );
        assert_eq!(safe_csv_cell("10.0.0.1"), "10.0.0.1");
    }

    #[test]
    fn cancellation_preserves_destination_and_cleans_temporary_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database = Database::open(directory.path().join("test.db"))?;
        let destination = directory.path().join("export.csv");
        std::fs::write(&destination, "original")?;
        assert!(matches!(
            export_events_csv_cancellable(
                &database,
                &EventQuery::default(),
                &destination,
                &AtomicBool::new(true)
            ),
            Err(CoreError::Cancelled)
        ));
        assert_eq!(std::fs::read_to_string(destination)?, "original");
        assert!(!std::fs::read_dir(directory.path())?
            .filter_map(std::result::Result::ok)
            .any(|item| item.file_name().to_string_lossy().starts_with(".tmp")));
        Ok(())
    }
}
