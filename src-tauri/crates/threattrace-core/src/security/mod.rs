//! Offline detection, IOC extraction and persistent security workflows.
mod engine;
mod ioc;
pub mod models;
mod repository;
mod rules;
pub use engine::AnalysisService;
pub use ioc::{extract_iocs, normalize_ioc};
pub use rules::{default_rules, test_rule, validate_rule};
