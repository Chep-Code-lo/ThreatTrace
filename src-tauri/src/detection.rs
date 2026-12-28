//! Local deterministic detection. Rule text is a bounded declarative JSON document.
use crate::services::DesktopService;
use tauri::State;
use threattrace_core::{
    error::AppError, jobs::BackgroundJob, models::EventQuery, security::models::*, CoreError,
};
type Reply<T> = Result<T, AppError>;

#[tauri::command]
pub async fn detection_overview(state: State<'_, DesktopService>) -> Reply<SecurityOverview> {
    Ok(state.blocking(|db| db.detection_overview()).await?)
}
#[tauri::command]
pub async fn query_rules(
    state: State<'_, DesktopService>,
    cursor: Option<String>,
) -> Reply<RulePage> {
    Ok(state
        .blocking(move |db| db.query_rules(cursor.as_deref()))
        .await?)
}
#[tauri::command]
pub async fn rule_versions(
    state: State<'_, DesktopService>,
    id: String,
    cursor: Option<u32>,
) -> Reply<VersionPage> {
    Ok(state
        .blocking(move |db| db.rule_versions(&id, cursor))
        .await?)
}
#[tauri::command]
pub async fn save_detection_rule(
    state: State<'_, DesktopService>,
    definition: String,
) -> Reply<RuleDefinition> {
    state.ensure_database_available()?;
    Ok(state
        .blocking(move |db| {
            if definition.len() > 32768 {
                return Err(CoreError::Validation("Rule JSON exceeds 32 KiB.".into()));
            }
            let rule: RuleDefinition = serde_json::from_str(&definition).map_err(|e| {
                CoreError::Validation(format!(
                    "Invalid rule structure near line {}, column {}.",
                    e.line(),
                    e.column()
                ))
            })?;
            db.save_rule(&rule)
        })
        .await?)
}
#[tauri::command]
pub async fn query_alerts(
    state: State<'_, DesktopService>,
    request: AlertQuery,
) -> Reply<AlertPage> {
    Ok(state.blocking(move |db| db.query_alerts(&request)).await?)
}
#[tauri::command]
pub async fn get_alert(state: State<'_, DesktopService>, id: i64) -> Reply<AlertDetail> {
    Ok(state.blocking(move |db| db.get_alert(id)).await?)
}
#[tauri::command]
pub async fn review_alert(state: State<'_, DesktopService>, request: AlertUpdate) -> Reply<Alert> {
    state.ensure_database_available()?;
    Ok(state.blocking(move |db| db.update_alert(&request)).await?)
}
#[tauri::command]
pub async fn start_analysis(
    state: State<'_, DesktopService>,
    request: EventQuery,
) -> Reply<BackgroundJob> {
    state.ensure_database_available()?;
    Ok(state.analysis.start(request).await?)
}
#[tauri::command]
pub async fn analysis_status(state: State<'_, DesktopService>) -> Reply<Option<BackgroundJob>> {
    let analysis = state.analysis.clone();
    Ok(state
        .blocking(move |_| Ok(analysis.jobs()?.into_iter().next()))
        .await?)
}
#[tauri::command]
pub async fn cancel_analysis(state: State<'_, DesktopService>, job_id: String) -> Reply<()> {
    Ok(state.analysis.cancel(&job_id)?)
}
