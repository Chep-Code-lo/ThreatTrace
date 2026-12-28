//! Read-only access to the bundled ATT&CK dataset and local matches.
use crate::services::DesktopService;
use tauri::State;
use threattrace_core::{
    error::AppError,
    intelligence::models::{AttackCoverage, TechniqueDetail},
    models::DashboardFilter,
};

#[tauri::command]
pub async fn attack_matrix(
    state: State<'_, DesktopService>,
    filter: DashboardFilter,
) -> Result<AttackCoverage, AppError> {
    Ok(state.blocking(move |db| db.attack_matrix(&filter)).await?)
}
#[tauri::command]
pub async fn attack_technique(
    state: State<'_, DesktopService>,
    id: String,
    filter: DashboardFilter,
    cursor: Option<i64>,
) -> Result<TechniqueDetail, AppError> {
    Ok(state
        .blocking(move |db| db.technique_detail(&id, &filter, cursor))
        .await?)
}
