//! Explicit IPC contracts. Validation and business operations live in services/core.
use crate::services::{dialog_path, DesktopService, FileSelection};
use serde::Serialize;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use threattrace_core::{error::AppError, models::*, CoreError};

type IpcResult<T> = std::result::Result<T, AppError>;

#[tauri::command]
pub async fn get_dashboard(
    state: State<'_, DesktopService>,
    filter: DashboardFilter,
) -> IpcResult<Dashboard> {
    state
        .blocking(move |db| db.dashboard(&filter))
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn query_events(
    state: State<'_, DesktopService>,
    request: EventQuery,
) -> IpcResult<EventPage> {
    state
        .blocking(move |db| db.query_events(&request))
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn get_event(state: State<'_, DesktopService>, id: i64) -> IpcResult<EventDetail> {
    state
        .blocking(move |db| db.inspect_event(id))
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn list_sources(state: State<'_, DesktopService>) -> IpcResult<Vec<SourceCount>> {
    state.blocking(|db| db.sources()).await.map_err(Into::into)
}
#[tauri::command]
pub async fn get_database_status(state: State<'_, DesktopService>) -> IpcResult<DatabaseStatus> {
    state.blocking(|db| db.status()).await.map_err(Into::into)
}
#[tauri::command]
pub async fn select_import_files(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> IpcResult<Vec<FileSelection>> {
    let _permit = state.dialog_permit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Select security log files")
        .add_filter(
            "Security logs",
            &[
                "json", "jsonl", "ndjson", "csv", "tsv", "log", "txt", "syslog", "xml", "evtx",
            ],
        )
        .add_filter("All files", &["*"])
        .pick_files(move |files| {
            let _ = sender.send(files);
        });
    let files = receiver
        .await
        .map_err(|_| CoreError::Worker("File dialog closed unexpectedly".into()))?;
    drop(_permit);
    let paths = files
        .unwrap_or_default()
        .into_iter()
        .map(dialog_path)
        .collect::<threattrace_core::Result<Vec<_>>>()?;
    let service = state.inner().clone();
    state
        .blocking(move |_| service.register_files(paths))
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn preview_import(
    state: State<'_, DesktopService>,
    selection_id: String,
    options: ImportOptions,
) -> IpcResult<ImportPreview> {
    state
        .preview_import(selection_id, options)
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn start_import(
    state: State<'_, DesktopService>,
    selection_id: String,
    options: ImportOptions,
) -> IpcResult<ImportJob> {
    state
        .start_import(selection_id, options)
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn cancel_import(state: State<'_, DesktopService>, job_id: String) -> IpcResult<()> {
    state.cancel_import(&job_id).map_err(Into::into)
}
#[tauri::command]
pub async fn list_import_jobs(state: State<'_, DesktopService>) -> IpcResult<Vec<ImportJob>> {
    state
        .blocking(|db| db.list_import_jobs(100))
        .await
        .map_err(Into::into)
}
#[tauri::command]
pub async fn list_import_errors(
    state: State<'_, DesktopService>,
    job_id: String,
) -> IpcResult<Vec<ImportRecordError>> {
    state
        .blocking(move |db| db.list_import_errors(&job_id, 100))
        .await
        .map_err(Into::into)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub exported: u64,
    pub cancelled: bool,
}

#[tauri::command]
pub async fn cancel_export(state: State<'_, DesktopService>) -> IpcResult<()> {
    state.cancel_export().map_err(Into::into)
}

#[tauri::command]
pub async fn export_events(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
    request: EventQuery,
) -> IpcResult<ExportResult> {
    let _permit = state.dialog_permit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Export matching events")
        .set_file_name("threattrace-events.csv")
        .add_filter("CSV", &["csv"])
        .save_file(move |file| {
            let _ = sender.send(file);
        });
    let selected = receiver
        .await
        .map_err(|_| CoreError::Worker("Save dialog closed unexpectedly".into()))?;
    drop(_permit);
    let Some(selected) = selected else {
        return Ok(ExportResult {
            exported: 0,
            cancelled: true,
        });
    };
    let path = dialog_path(selected)?;
    let service = state.inner().clone();
    match state
        .blocking(move |db| service.export_csv(&db, &request, &path))
        .await
    {
        Ok(exported) => Ok(ExportResult {
            exported,
            cancelled: false,
        }),
        Err(CoreError::Cancelled) => Ok(ExportResult {
            exported: 0,
            cancelled: true,
        }),
        Err(error) => Err(error.into()),
    }
}
