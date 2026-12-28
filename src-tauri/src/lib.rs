//! ThreatTrace desktop host. Offline services have no network or shell permissions.
mod attack;
mod commands;
mod correlation;
mod detection;
mod evidence;
mod feeds;
mod indicators;
mod investigations;
mod maintenance;
mod redteam;
mod reports;
mod services;
mod workspace;

use services::DesktopService;
use tauri::{Emitter, Manager, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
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
            // Startup recovery must never mark another live instance's jobs as interrupted.
            let (data_directory, guard) = match workspace::acquire(&data_directory) {
                Ok(workspace) => workspace,
                Err(error) => {
                    let message = if error.kind() == std::io::ErrorKind::WouldBlock {
                        "This workspace is already open. Use the running ThreatTrace window or close it before trying again."
                    } else {
                        "ThreatTrace could not secure the workspace. Check the application data directory permissions and support for file locking."
                    };
                    eprintln!("{message} ({:?})", error.kind());
                    if let Some(window) = app.get_webview_window("main") {
                        window.hide()?;
                    }
                    let handle = app.handle().clone();
                    app.dialog()
                        .message(message)
                        .title("ThreatTrace workspace unavailable")
                        .kind(MessageDialogKind::Warning)
                        .show(move |_| handle.exit(1));
                    return Ok(());
                }
            };
            app.manage(guard);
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
                    EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| EnvFilter::new("info"))
                        .add_directive("evtx=off".parse()?),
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
                let Some(service) = window.try_state::<DesktopService>() else {
                    // A second launch can be waiting for the workspace warning to close.
                    return;
                };
                let service = service.inner().clone();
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
            redteam::redteam_sql,
            redteam::redteam_read_file,
            redteam::redteam_write_file,
            redteam::redteam_list_dir,
            redteam::redteam_run_command,
            redteam::redteam_http,
            reports::preview_report,
            reports::export_report,
            reports::report_jobs,
            reports::cancel_report_job,
            feeds::select_feed_file,
            feeds::import_local_feed,
            feeds::local_feeds,
            feeds::local_feed_errors,
            feeds::feed_jobs,
            feeds::cancel_feed_job,
            attack::attack_matrix,
            attack::attack_technique,
            evidence::query_evidence,
            evidence::inspect_evidence,
            evidence::select_evidence_file,
            evidence::acquire_evidence,
            evidence::verify_evidence,
            evidence::evidence_jobs,
            evidence::cancel_evidence_job,
            evidence::export_evidence,
            investigations::query_investigations,
            investigations::get_investigation,
            investigations::save_investigation,
            investigations::add_case_note,
            investigations::link_case_artifact,
            investigations::case_activity,
            correlation::start_correlation,
            correlation::correlation_status,
            correlation::cancel_correlation,
            correlation::correlation_page,
            indicators::ioc_overview,
            indicators::query_iocs,
            indicators::get_ioc,
            indicators::save_ioc,
            indicators::set_watchlist,
            indicators::select_ioc_file,
            indicators::import_ioc_file,
            indicators::export_ioc_file,
            detection::detection_overview,
            detection::query_rules,
            detection::rule_versions,
            detection::save_detection_rule,
            detection::query_alerts,
            detection::get_alert,
            detection::review_alert,
            detection::start_analysis,
            detection::analysis_status,
            detection::cancel_analysis,
            commands::get_dashboard,
            commands::query_events,
            commands::get_event,
            commands::list_sources,
            commands::get_database_status,
            maintenance::backup_workspace,
            maintenance::select_workspace_backup,
            maintenance::restore_workspace,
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
