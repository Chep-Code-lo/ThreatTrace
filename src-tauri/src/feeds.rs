//! Local feed imports only. No credential or remote synchronization commands.
use crate::services::{dialog_path, DesktopService, FileSelection};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use threattrace_core::{
    error::AppError,
    intelligence::models::{Feed, FeedError},
    jobs::BackgroundJob,
    CoreError,
};
type Reply<T> = Result<T, AppError>;
#[tauri::command]
pub async fn select_feed_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> Reply<Option<FileSelection>> {
    let _permit = state.dialog_permit()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose local intelligence feed")
        .add_filter("Local feed", &["csv", "json", "stix"])
        .pick_file(move |file| {
            let _ = tx.send(file);
        });
    let Some(file) = rx
        .await
        .map_err(|_| CoreError::Worker("Feed dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    let path = dialog_path(file)?;
    let service = state.inner().clone();
    Ok(Some(
        state.blocking(move |_| service.select_feed(path)).await?,
    ))
}
#[tauri::command]
pub async fn import_local_feed(
    state: State<'_, DesktopService>,
    selection_id: String,
    kind: String,
    name: String,
) -> Reply<BackgroundJob> {
    Ok(state.import_feed(selection_id, kind, name).await?)
}
#[tauri::command]
pub async fn local_feeds(state: State<'_, DesktopService>) -> Reply<Vec<Feed>> {
    Ok(state.blocking(|db| db.local_feed_history()).await?)
}
#[tauri::command]
pub async fn local_feed_errors(
    state: State<'_, DesktopService>,
    id: String,
) -> Reply<Vec<FeedError>> {
    Ok(state
        .blocking(move |db| {
            let feed = db.feed(&id)?;
            if !matches!(
                feed.config.kind.as_str(),
                "local_json" | "local_csv" | "stix"
            ) || feed.config.endpoint.is_some()
            {
                return Err(CoreError::Validation("Select a local source.".into()));
            }
            db.feed_errors(&id)
        })
        .await?)
}
#[tauri::command]
pub async fn feed_jobs(state: State<'_, DesktopService>) -> Reply<Vec<BackgroundJob>> {
    let service = state.intelligence.clone();
    Ok(state.blocking(move |_| service.feed_jobs()).await?)
}
#[tauri::command]
pub async fn cancel_feed_job(state: State<'_, DesktopService>, job_id: String) -> Reply<()> {
    Ok(state.intelligence.cancel_feed(&job_id)?)
}
