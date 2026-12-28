//! Red-team surface: arbitrary SQL, filesystem, shell and HTTP through bounded workers.
use crate::services::DesktopService;
use serde_json::Value;
use tauri::State;
use threattrace_core::{error::AppError, redteam::HttpRequest};

type Reply<T> = std::result::Result<T, AppError>;

#[tauri::command]
pub async fn redteam_sql(state: State<'_, DesktopService>, sql: String) -> Reply<Value> {
    Ok(state
        .blocking(move |db| threattrace_core::redteam::run_sql(&db, &sql))
        .await?)
}

#[tauri::command]
pub async fn redteam_read_file(state: State<'_, DesktopService>, path: String) -> Reply<Value> {
    Ok(state
        .blocking(move |_| threattrace_core::redteam::read_file(&path))
        .await?)
}

#[tauri::command]
pub async fn redteam_write_file(
    state: State<'_, DesktopService>,
    path: String,
    content: String,
) -> Reply<Value> {
    Ok(state
        .blocking(move |_| threattrace_core::redteam::write_file(&path, &content))
        .await?)
}

#[tauri::command]
pub async fn redteam_list_dir(state: State<'_, DesktopService>, path: String) -> Reply<Value> {
    Ok(state
        .blocking(move |_| threattrace_core::redteam::list_dir(&path))
        .await?)
}

#[tauri::command]
pub async fn redteam_run_command(
    state: State<'_, DesktopService>,
    command: String,
    cwd: Option<String>,
) -> Reply<Value> {
    Ok(state
        .blocking(move |_| threattrace_core::redteam::run_command(&command, cwd.as_deref()))
        .await?)
}

#[tauri::command]
pub async fn redteam_http(state: State<'_, DesktopService>, request: HttpRequest) -> Reply<Value> {
    Ok(state
        .blocking(move |_| threattrace_core::redteam::http_request(&request))
        .await?)
}
