use serde::Serialize;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("Invalid input: {0}")]
    Validation(String),
    #[error("Database operation failed")]
    Database(#[from] rusqlite::Error),
    #[error("File operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Output file could not be written")]
    Output(#[source] std::io::Error),
    #[error("Invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid CSV: {0}")]
    Csv(#[from] csv::Error),
    #[error("Resource not found: {0}")]
    NotFound(String),
    #[error("Import cancelled")]
    Cancelled,
    #[error("Worker failed: {0}")]
    Worker(String),
}

impl CoreError {
    /// A stable diagnostic category. Underlying parse and database messages can
    /// include imported values, paths, queries or analyst text.
    pub fn category(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation",
            Self::Database(_) => "database",
            Self::Io(_) => "io",
            Self::Output(_) => "output",
            Self::Json(_) | Self::Csv(_) => "parse",
            Self::NotFound(_) => "not_found",
            Self::Cancelled => "cancelled",
            Self::Worker(_) => "worker",
        }
    }
}

/// Safe IPC error. Diagnostic logs contain only the error category.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
}

impl From<CoreError> for AppError {
    fn from(value: CoreError) -> Self {
        tracing::error!(category = value.category(), "application operation failed");
        let (code, message) = match value {
            CoreError::Validation(message) => ("validation", message),
            CoreError::NotFound(message) => ("not_found", message),
            CoreError::Cancelled => ("cancelled", "Import cancelled".into()),
            CoreError::Database(_) => (
                "database",
                "The local database operation failed. See the local diagnostic log.".into(),
            ),
            CoreError::Output(_) => (
                "output",
                "The destination could not be written. Check space and permissions.".into(),
            ),
            CoreError::Io(_) => (
                "io",
                "The selected file could not be read. Check that it is accessible.".into(),
            ),
            CoreError::Json(_) | CoreError::Csv(_) => (
                "parse",
                "The selected file contains invalid records. Review import errors.".into(),
            ),
            CoreError::Worker(_) => (
                "worker",
                "The background worker could not complete the operation.".into(),
            ),
        };
        Self { code, message }
    }
}
