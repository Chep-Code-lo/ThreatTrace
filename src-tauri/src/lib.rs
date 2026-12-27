//! ThreatTrace desktop host. Offline services have no network or shell permissions.
mod commands;
mod maintenance;
mod services;

use services::DesktopService;
use tauri::{Emitter, Manager, WindowEvent};
use threattrace_core::Database;
use tracing_subscriber::EnvFilter;

/// Start the desktop application with app-local persistence and restrictive IPC capabilities.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_directory = app.path().app_local_data_dir()?;
            // Debug-only isolation for repeatable native smoke tests; never exposed through IPC.
            #[cfg(debug_assertions)]
            let data_directory = std::env::var_os("THREATTRACE_DEV_DATA_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or(data_directory);
            std::fs::create_dir_all(&data_directory)?;
            let data_directory = data_directory.canonicalize()?;
            let logs = data_directory.join("logs");
            std::fs::create_dir_all(&logs)?;
            let appender = tracing_appender::rolling::RollingFileAppender::builder()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix("threattrace")
                .filename_suffix("log")
                .max_log_files(7)
                .build(logs)?;
            let (writer, guard) = tracing_appender::non_blocking(appender);
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .with_writer(writer)
                .try_init()
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            app.manage(guard);
            let database = Database::open(data_directory.join("threattrace.db"))?;
            app.manage(DesktopService::new(database, data_directory));
            tracing::info!(
                version = env!("CARGO_PKG_VERSION"),
                "ThreatTrace started; offline core active"
            );
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) = event {
                let service = window.state::<DesktopService>().inner().clone();
                let paths = paths.clone();
                let window = window.clone();
                tauri::async_runtime::spawn(async move {
                    match service
                        .clone()
                        .blocking(move |_| service.register_files(paths))
                        .await
                    {
                        Ok(selected) => {
                            if let Err(error) = window.emit("import-files-selected", selected) {
                                tracing::warn!(?error, "Could not deliver file selection");
                            }
                        }
                        Err(error) => {
                            let safe = threattrace_core::error::AppError::from(error);
                            if let Err(error) = window.emit("import-files-error", safe) {
                                tracing::warn!(?error, "Could not deliver file error");
                            }
                        }
                    }
                });
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard,
            commands::query_events,
            commands::get_event,
            commands::list_sources,
            commands::get_database_status,
            maintenance::backup_database,
            maintenance::select_database_backup,
            maintenance::restore_database,
            maintenance::get_database_job,
            maintenance::cancel_database_job,
            commands::select_import_files,
            commands::preview_import,
            commands::start_import,
            commands::cancel_import,
            commands::list_import_jobs,
            commands::list_import_errors,
            commands::export_events,
            commands::cancel_export,
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        eprintln!("ThreatTrace could not start: {error}");
        std::process::exit(1);
    }
}
