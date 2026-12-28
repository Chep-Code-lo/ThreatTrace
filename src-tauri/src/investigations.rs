//! Case operations use typed entity identifiers and never accept SQL or paths.
use crate::services::DesktopService;
use tauri::State;
use threattrace_core::{cases::models::*, error::AppError};
type Reply<T> = Result<T, AppError>;

#[tauri::command]
pub async fn query_investigations(
    state: State<'_, DesktopService>,
    request: InvestigationQuery,
) -> Reply<InvestigationPage<InvestigationSummary>> {
    Ok(state
        .blocking(move |db| db.case_summaries(&request))
        .await?)
}
#[tauri::command]
pub async fn get_investigation(
    state: State<'_, DesktopService>,
    id: String,
) -> Reply<InvestigationDetail> {
    Ok(state
        .blocking(move |db| db.investigation_detail(&id))
        .await?)
}
#[tauri::command]
pub async fn save_investigation(
    state: State<'_, DesktopService>,
    id: Option<String>,
    request: InvestigationInput,
) -> Reply<Investigation> {
    state.ensure_database_available()?;
    Ok(state
        .blocking(move |db| match id {
            Some(id) => db.update_investigation(&id, &request),
            None => db.create_investigation(&request),
        })
        .await?)
}
#[tauri::command]
pub async fn add_case_note(
    state: State<'_, DesktopService>,
    request: NoteInput,
) -> Reply<AnalystNote> {
    state.ensure_database_available()?;
    Ok(state.blocking(move |db| db.add_note(&request)).await?)
}
#[tauri::command]
pub async fn link_case_artifact(
    state: State<'_, DesktopService>,
    request: ArtifactLink,
    remove: bool,
) -> Reply<()> {
    state.ensure_database_available()?;
    Ok(state
        .blocking(move |db| db.link_artifact(&request, remove))
        .await?)
}
#[tauri::command]
pub async fn case_activity(
    state: State<'_, DesktopService>,
    id: String,
    cursor: Option<i64>,
) -> Reply<ActivityPage> {
    Ok(state
        .blocking(move |db| db.case_activity(&id, cursor))
        .await?)
}
