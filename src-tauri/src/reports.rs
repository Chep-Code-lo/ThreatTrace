//! Reports use a native destination for each export. No paths are accepted over IPC.
use crate::services::{dialog_path, DesktopService};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use threattrace_core::{
    error::AppError,
    intelligence::{
        self,
        models::{ReportDocument, ReportRequest},
    },
    jobs::BackgroundJob,
    CoreError,
};
type Reply<T> = Result<T, AppError>;

fn validate(request: &ReportRequest) -> Reply<()> {
    intelligence::validate_report(request)?;
    if request.draft.is_some() {
        return Err(
            CoreError::Validation("Draft text is unavailable in desktop reports.".into()).into(),
        );
    }
    Ok(())
}

#[tauri::command]
pub async fn preview_report(
    state: State<'_, DesktopService>,
    request: ReportRequest,
) -> Reply<ReportDocument> {
    validate(&request)?;
    state.ensure_database_available()?;
    Ok(state
        .blocking(move |db| intelligence::preview_report(&db, request))
        .await?)
}

#[tauri::command]
pub async fn export_report(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
    request: ReportRequest,
) -> Reply<Option<BackgroundJob>> {
    validate(&request)?;
    let _permit = state.dialog_permit()?;
    let ext = request.format.extension();
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Save a new ThreatTrace report")
        .add_filter("ThreatTrace report", &[ext])
        .set_file_name(format!("threattrace-report.{ext}"))
        .save_file(move |file| {
            let _ = tx.send(file);
        });
    let Some(file) = rx
        .await
        .map_err(|_| CoreError::Worker("Report dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    let path = dialog_path(file)?;
    let service = state.inner().clone();
    let path = state
        .blocking(move |_| {
            service.validate_export_destination(&path)?;
            if path.try_exists()? {
                return Err(CoreError::Validation(
                    "Choose a new filename. Existing files are preserved.".into(),
                ));
            }
            Ok(path)
        })
        .await?;
    state.ensure_database_available()?;
    Ok(Some(state.intelligence.start_report(request, path).await?))
}

#[tauri::command]
pub async fn report_jobs(state: State<'_, DesktopService>) -> Reply<Vec<BackgroundJob>> {
    let service = state.intelligence.clone();
    Ok(state.blocking(move |_| service.report_jobs()).await?)
}

#[tauri::command]
pub async fn cancel_report_job(state: State<'_, DesktopService>, job_id: String) -> Reply<()> {
    Ok(state.intelligence.cancel_report(&job_id)?)
}
