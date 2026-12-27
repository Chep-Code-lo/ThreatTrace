fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "get_dashboard",
            "query_events",
            "get_event",
            "list_sources",
            "get_database_status",
            "backup_database",
            "select_database_backup",
            "restore_database",
            "get_database_job",
            "cancel_database_job",
            "select_import_files",
            "preview_import",
            "start_import",
            "cancel_import",
            "list_import_jobs",
            "list_import_errors",
            "export_events",
            "cancel_export",
        ]),
    ))
    .unwrap_or_else(|error| {
        eprintln!("Tauri configuration failed: {error}");
        std::process::exit(1)
    });
}
