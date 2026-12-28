//! Native paths remain in the host. A restore needs a distinct, single-use selection.
use crate::services::{dialog_path, BackupScope, DesktopService, FileSelection};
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
    save(app, window, state, BackupScope::Database).await
}
#[tauri::command]
pub async fn backup_workspace(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> IpcResult<Option<BackgroundJob>> {
    save(app, window, state, BackupScope::Workspace).await
}
async fn save(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
    scope: BackupScope,
) -> IpcResult<Option<BackgroundJob>> {
    let (title, ext) = match scope {
        BackupScope::Database => ("Save database backup", "ttbackup"),
        BackupScope::Workspace => ("Save full workspace backup", "ttworkspace"),
    };
    let _permit = state.dialog_permit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title(title)
        .set_file_name(format!(
            "threattrace-{}.{ext}",
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        ))
        .add_filter("ThreatTrace backup", &[ext])
        .save_file(move |file| {
            let _ = sender.send(file);
        });
    let Some(file) = receiver
        .await
        .map_err(|_| CoreError::Worker("Backup dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    Ok(Some(state.start_backup(dialog_path(file)?, scope).await?))
}

#[tauri::command]
pub async fn select_database_backup(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> IpcResult<Option<FileSelection>> {
    choose(app, window, state, BackupScope::Database).await
}
#[tauri::command]
pub async fn select_workspace_backup(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> IpcResult<Option<FileSelection>> {
    choose(app, window, state, BackupScope::Workspace).await
}
async fn choose(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
    scope: BackupScope,
) -> IpcResult<Option<FileSelection>> {
    let (title, ext): (&str, &[&str]) = match scope {
        BackupScope::Database => ("Choose database backup", &["ttbackup", "db", "sqlite"]),
        BackupScope::Workspace => ("Choose full workspace backup", &["ttworkspace"]),
    };
    let _permit = state.dialog_permit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title(title)
        .add_filter("ThreatTrace backup", ext)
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
        state
            .blocking(move |_| service.select_backup(path, scope))
            .await?,
    ))
}

#[tauri::command]
pub async fn restore_database(
    state: State<'_, DesktopService>,
    selection_id: String,
    confirmed: bool,
) -> IpcResult<BackgroundJob> {
    Ok(state
        .start_restore(BackupScope::Database, selection_id, confirmed)
        .await?)
}

#[tauri::command]
pub async fn restore_workspace(
    state: State<'_, DesktopService>,
    selection_id: String,
    confirmed: bool,
) -> IpcResult<BackgroundJob> {
    Ok(state
        .start_restore(BackupScope::Workspace, selection_id, confirmed)
        .await?)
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
