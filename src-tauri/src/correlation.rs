//! Scoped local correlation. Only individual result pages are sent to the WebView.
use crate::services::DesktopService;
use tauri::State;
use threattrace_core::{
    cases::models::{CorrelationPage, CorrelationRequest},
    error::AppError,
    jobs::BackgroundJob,
};
type Reply<T> = Result<T, AppError>;
#[tauri::command]
pub async fn start_correlation(
    state: State<'_, DesktopService>,
    request: CorrelationRequest,
) -> Reply<BackgroundJob> {
    state.ensure_database_available()?;
    Ok(state.correlation.start(request).await?)
}
#[tauri::command]
pub async fn correlation_status(state: State<'_, DesktopService>) -> Reply<Option<BackgroundJob>> {
    let service = state.correlation.clone();
    Ok(state.blocking(move |_| service.latest()).await?)
}
#[tauri::command]
pub async fn cancel_correlation(state: State<'_, DesktopService>, job_id: String) -> Reply<()> {
    Ok(state.correlation.cancel(&job_id)?)
}
#[tauri::command]
pub async fn correlation_page(
    state: State<'_, DesktopService>,
    job_id: String,
    group_offset: u32,
    timeline_offset: u32,
    group: Option<String>,
) -> Reply<CorrelationPage> {
    Ok(state
        .blocking(move |db| {
            db.correlation_page(&job_id, group_offset, timeline_offset, group.as_deref())
        })
        .await?)
}
