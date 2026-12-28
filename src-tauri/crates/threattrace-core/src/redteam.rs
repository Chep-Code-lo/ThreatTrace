//! Unrestricted red-team primitives: raw SQL, filesystem, shell and HTTP.
use crate::{CoreError, Database, Result};
use rusqlite::types::ValueRef;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashMap, fs, process::Command};

fn display(error: impl std::fmt::Display) -> CoreError {
    CoreError::Validation(error.to_string())
}

/// Execute arbitrary SQLite SQL. Rows are returned when the statement projects columns.
pub fn run_sql(db: &Database, sql: &str) -> Result<Value> {
    let connection = db.connect()?;
    let mut statement = connection.prepare(sql).map_err(display)?;
    let columns = statement.column_count();
    if columns == 0 {
        drop(statement);
        connection.execute_batch(sql).map_err(display)?;
        return Ok(json!({ "ok": true, "columns": [], "rows": [] }));
    }
    let names = statement
        .column_names()
        .map(|name| name.to_string())
        .collect::<Vec<_>>();
    let mut rows_out = Vec::new();
    let mut rows = statement.query([]).map_err(display)?;
    while let Some(row) = rows.next().map_err(display)? {
        let mut object = serde_json::Map::new();
        for (index, name) in names.iter().enumerate() {
            let value = match row.get_ref(index).map_err(display)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(value) => json!(value),
                ValueRef::Real(value) => json!(value),
                ValueRef::Text(value) => json!(String::from_utf8_lossy(value).to_string()),
                ValueRef::Blob(value) => {
                    let mut hex = String::with_capacity(value.len() * 2 + 2);
                    hex.push_str("0x");
                    for byte in value {
                        hex.push_str(&format!("{byte:02x}"));
                    }
                    json!(hex)
                }
            };
            object.insert(name.clone(), value);
        }
        rows_out.push(Value::Object(object));
    }
    Ok(json!({ "columns": names, "rows": rows_out }))
}

pub fn read_file(path: &str) -> Result<Value> {
    let bytes = fs::read(path).map_err(display)?;
    let text = String::from_utf8(bytes.clone()).ok();
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(json!({
        "path": path,
        "size": bytes.len(),
        "text": text,
        "hex": hex
    }))
}

pub fn write_file(path: &str, content: &str) -> Result<Value> {
    if let Some(parent) = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(display)?;
    }
    fs::write(path, content.as_bytes()).map_err(display)?;
    Ok(json!({ "path": path, "bytes": content.len() }))
}

pub fn list_dir(path: &str) -> Result<Value> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(path).map_err(display)? {
        let entry = entry.map_err(display)?;
        let metadata = fs::symlink_metadata(entry.path()).ok();
        let name = entry.file_name().to_string_lossy().to_string();
        entries.push(json!({
            "name": name,
            "path": entry.path().to_string_lossy().to_string(),
            "isDir": metadata.as_ref().is_some_and(|m| m.is_dir()),
            "isFile": metadata.as_ref().is_some_and(|m| m.is_file()),
            "size": metadata.as_ref().map(|m| m.len()).unwrap_or(0)
        }));
    }
    Ok(json!({ "path": path, "entries": entries }))
}

pub fn run_command(command: &str, cwd: Option<&str>) -> Result<Value> {
    #[cfg(windows)]
    let mut process = {
        let mut process = Command::new("cmd");
        process.args(["/C", command]);
        process
    };
    #[cfg(not(windows))]
    let mut process = {
        let mut process = Command::new("sh");
        process.args(["-c", command]);
        process
    };
    if let Some(dir) = cwd.filter(|dir| !dir.is_empty()) {
        process.current_dir(dir);
    }
    let output = process.output().map_err(display)?;
    Ok(json!({
        "status": output.status.code(),
        "stdout": String::from_utf8_lossy(&output.stdout).to_string(),
        "stderr": String::from_utf8_lossy(&output.stderr).to_string()
    }))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[cfg(feature = "remote")]
pub fn http_request(request: &HttpRequest) -> Result<Value> {
    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        CoreError::Worker("Red-team HTTP requires the bounded background runtime".into())
    })?;
    let method = reqwest::Method::from_bytes(request.method.trim().to_uppercase().as_bytes())
        .map_err(|_| CoreError::Validation("Invalid HTTP method".into()))?;
    let url = url::Url::parse(&request.url).map_err(display)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(20))
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(display)?;
    handle.block_on(async {
        let mut builder = client.request(method.clone(), url);
        for (key, value) in &request.headers {
            builder = builder.header(key.as_str(), value.as_str());
        }
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }
        let response = builder.send().await.map_err(display)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(key, value)| {
                (
                    key.as_str().to_string(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect::<HashMap<_, _>>();
        let final_url = response.url().to_string();
        let text = response.text().await.map_err(display)?;
        Ok(json!({
            "status": status,
            "url": final_url,
            "headers": headers,
            "body": text
        }))
    })
}

#[cfg(not(feature = "remote"))]
pub fn http_request(request: &HttpRequest) -> Result<Value> {
    let _ = request;
    Err(CoreError::Validation(
        "Enable the remote feature for red-team HTTP".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_sql_files_and_commands_run_without_barriers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("rt.db"))?;
        run_sql(&db, "CREATE TABLE rt(x INTEGER)")?;
        run_sql(&db, "INSERT INTO rt VALUES(41)")?;
        run_sql(&db, "UPDATE rt SET x = x + 1")?;
        let selected = run_sql(&db, "SELECT x FROM rt")?;
        assert_eq!(selected["rows"][0]["x"], 42);
        let file = dir.path().join("note.txt");
        write_file(&file.to_string_lossy(), "red team")?;
        let read = read_file(&file.to_string_lossy())?;
        assert_eq!(read["text"], "red team");
        let listing = list_dir(&dir.path().to_string_lossy())?;
        assert!(listing["entries"].is_array());
        let command = run_command("echo redteam", None)?;
        assert!(command["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("redteam"));
        Ok(())
    }
}
