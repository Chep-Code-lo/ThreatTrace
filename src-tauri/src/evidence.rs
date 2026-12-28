//! Native evidence grants are distinct from event, indicator and restore grants.
use crate::services::{dialog_path, DesktopService, FileSelection};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use threattrace_core::{cases::models::*, error::AppError, jobs::BackgroundJob, CoreError};
type Reply<T> = Result<T, AppError>;
#[tauri::command]
pub async fn query_evidence(
    state: State<'_, DesktopService>,
    request: EvidenceQuery,
) -> Reply<EvidencePage> {
    Ok(state
        .blocking(move |db| db.query_evidence(&request))
        .await?)
}
#[tauri::command]
pub async fn inspect_evidence(
    state: State<'_, DesktopService>,
    id: String,
    actor: String,
) -> Reply<EvidenceInspection> {
    state.ensure_database_available()?;
    let service = state.evidence.clone();
    Ok(state
        .blocking(move |_| service.inspect(&id, &actor))
        .await?)
}
#[tauri::command]
pub async fn select_evidence_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> Reply<Option<FileSelection>> {
    let _permit = state.dialog_permit()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Select original evidence")
        .pick_file(move |file| {
            let _ = tx.send(file);
        });
    let Some(file) = rx
        .await
        .map_err(|_| CoreError::Worker("Evidence dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    let path = dialog_path(file)?;
    let service = state.inner().clone();
    Ok(Some(
        state
            .blocking(move |_| service.select_evidence(path))
            .await?,
    ))
}
#[tauri::command]
pub async fn acquire_evidence(
    state: State<'_, DesktopService>,
    selection_id: String,
    request: EvidenceInput,
) -> Reply<BackgroundJob> {
    Ok(state.acquire_evidence(selection_id, request).await?)
}
#[tauri::command]
pub async fn verify_evidence(
    state: State<'_, DesktopService>,
    id: String,
    actor: String,
) -> Reply<BackgroundJob> {
    state.ensure_database_available()?;
    Ok(state.evidence.start_verify(id, actor).await?)
}
#[tauri::command]
pub async fn evidence_jobs(state: State<'_, DesktopService>) -> Reply<Vec<BackgroundJob>> {
    let service = state.evidence.clone();
    Ok(state.blocking(move |_| service.jobs()).await?)
}
#[tauri::command]
pub async fn cancel_evidence_job(state: State<'_, DesktopService>, job_id: String) -> Reply<()> {
    Ok(state.evidence.cancel(&job_id)?)
}
#[tauri::command]
pub async fn export_evidence(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
    id: String,
    actor: String,
    manifest: bool,
) -> Reply<Option<BackgroundJob>> {
    state.ensure_database_available()?;
    let _permit = state.dialog_permit()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (title, name, ext) = if manifest {
        ("Export custody manifest", "evidence-manifest.json", "json")
    } else {
        ("Export verified evidence", "verified-evidence.bin", "bin")
    };
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title(title)
        .set_file_name(name)
        .add_filter(title, &[ext])
        .save_file(move |file| {
            let _ = tx.send(file);
        });
    let Some(file) = rx
        .await
        .map_err(|_| CoreError::Worker("Export dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    let path = dialog_path(file)?;
    let service = state.inner().clone();
    let path = state
        .blocking(move |_| {
            service.validate_export_destination(&path)?;
            if !path
                .extension()
                .is_some_and(|v| v.eq_ignore_ascii_case(ext))
                || path.try_exists()?
            {
                return Err(CoreError::Validation(format!(
                    "Choose a new .{ext} filename."
                )));
            }
            Ok(path)
        })
        .await?;
    state.ensure_database_available()?;
    Ok(Some(
        state
            .evidence
            .start_export(id, actor, path, manifest)
            .await?,
    ))
}
