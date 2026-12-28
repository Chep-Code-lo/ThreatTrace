//! Local indicators. Native dialogs are the only way to select interchange paths.
use crate::services::{dialog_path, DesktopService, FileSelection};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use threattrace_core::{error::AppError, security::models::*, CoreError};
type Reply<T> = Result<T, AppError>;

#[tauri::command]
pub async fn ioc_overview(state: State<'_, DesktopService>) -> Reply<IocOverview> {
    Ok(state.blocking(|db| db.ioc_overview()).await?)
}
#[tauri::command]
pub async fn query_iocs(state: State<'_, DesktopService>, request: IocQuery) -> Reply<IocPage> {
    Ok(state.blocking(move |db| db.query_iocs(&request)).await?)
}
#[tauri::command]
pub async fn get_ioc(state: State<'_, DesktopService>, id: i64) -> Reply<IocDetail> {
    Ok(state.blocking(move |db| db.get_ioc(id)).await?)
}
#[tauri::command]
pub async fn save_ioc(state: State<'_, DesktopService>, request: IocInput) -> Reply<Ioc> {
    state.ensure_database_available()?;
    Ok(state.blocking(move |db| db.upsert_ioc(&request)).await?)
}
#[tauri::command]
pub async fn set_watchlist(
    state: State<'_, DesktopService>,
    ids: Vec<i64>,
    enabled: bool,
) -> Reply<u64> {
    state.ensure_database_available()?;
    Ok(state
        .blocking(move |db| db.set_watchlist(&ids, enabled))
        .await?)
}
#[derive(serde::Serialize)]
pub struct Preview {
    file: FileSelection,
    rows: usize,
}

#[tauri::command]
pub async fn select_ioc_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
) -> Reply<Option<Preview>> {
    let _permit = state.dialog_permit()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose indicator JSON")
        .add_filter("Indicator JSON", &["json"])
        .pick_file(move |file| {
            let _ = tx.send(file);
        });
    let Some(file) = rx
        .await
        .map_err(|_| CoreError::Worker("Import dialog closed unexpectedly".into()))?
    else {
        return Ok(None);
    };
    let path = dialog_path(file)?;
    let service = state.inner().clone();
    let (file, rows) = state
        .blocking(move |_| service.select_indicators(path))
        .await?;
    Ok(Some(Preview { file, rows }))
}
#[tauri::command]
pub async fn import_ioc_file(
    state: State<'_, DesktopService>,
    selection_id: String,
    confirmed: bool,
) -> Reply<u64> {
    let service = state.inner().clone();
    Ok(state
        .blocking(move |_| service.import_indicators(&selection_id, confirmed))
        .await?)
}
#[tauri::command]
pub async fn export_ioc_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, DesktopService>,
    request: IocQuery,
) -> Reply<Option<u64>> {
    let _permit = state.dialog_permit()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_parent(&window)
        .set_title("Export matching indicators")
        .set_file_name("threattrace-indicators.json")
        .add_filter("Indicator JSON", &["json"])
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
    Ok(Some(
        state
            .blocking(move |db| {
                service.ensure_database_available()?;
                service.validate_export_destination(&path)?;
                if !path
                    .extension()
                    .is_some_and(|v| v.eq_ignore_ascii_case("json"))
                {
                    return Err(CoreError::Validation("Choose a new .json filename.".into()));
                }
                db.export_ioc_file(&request, &path)
            })
            .await?,
    ))
}
