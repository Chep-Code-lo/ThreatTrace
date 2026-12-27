//! Native paths remain in the host. A restore needs a distinct, single-use selection.
use crate::services::{dialog_path, DesktopService, FileSelection};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use threattrace_core::{error::AppError, jobs::BackgroundJob, CoreError};

type IpcResult<T> = std::result::Result<T, AppError>;

#[tauri::command]
pub async fn backup_database(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> IpcResult<Option<BackgroundJob>> {
    let _permit = state.dialog_permit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Save database backup")
        .set_file_name(format!(
            "threattrace-{}.ttbackup",
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        ))
        .add_filter("ThreatTrace backup", &["ttbackup"])
        .save_file(move |file| {
            let _ = sender.send(file);
        });
    let Some(file) = receiver
        .await
        .map_err(|_| CoreError::Worker("Backup dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    Ok(Some(state.start_backup(dialog_path(file)?).await?))
}

#[tauri::command]
pub async fn select_database_backup(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> IpcResult<Option<FileSelection>> {
    let _permit = state.dialog_permit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose database backup")
        .add_filter("ThreatTrace backup", &["ttbackup", "db", "sqlite"])
        .pick_file(move |file| {
            let _ = sender.send(file);
        });
    let Some(file) = receiver
        .await
        .map_err(|_| CoreError::Worker("Backup dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    let path = dialog_path(file)?;
    let service = state.inner().clone();
    Ok(Some(
        state.blocking(move |_| service.select_backup(path)).await?,
    ))
}

#[tauri::command]
pub async fn restore_database(
    state: State<'_, DesktopService>,
    selection_id: String,
    confirmed: bool,
) -> IpcResult<BackgroundJob> {
    Ok(state.start_restore(selection_id, confirmed).await?)
}

#[tauri::command]
pub async fn get_database_job(
    state: State<'_, DesktopService>,
) -> IpcResult<Option<BackgroundJob>> {
    let service = state.inner().clone();
    Ok(state.blocking(move |_| service.database_job()).await?)
}

#[tauri::command]
pub async fn cancel_database_job(
    state: State<'_, DesktopService>,
    job_id: String,
) -> IpcResult<()> {
    Ok(state.cancel_database_job(&job_id)?)
}
