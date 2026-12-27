//! Portable offline application services; no WebView or network dependency.
pub mod cases;
pub mod db;
pub mod error;
pub mod export;
pub mod import;
pub mod intelligence;
pub mod jobs;
pub mod models;
pub mod query;
pub mod security;

pub use db::Database;
pub use error::{CoreError, Result};
