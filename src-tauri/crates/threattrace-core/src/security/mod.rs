//! Offline detection, IOC extraction and persistent security workflows.
mod engine;
mod exchange;
pub use exchange::IocBatch;
mod ioc;
pub mod models;
mod repository;
mod rules;
pub use engine::AnalysisService;
pub(crate) use ioc::validate_input as validate_ioc_input;
pub use ioc::{extract_iocs, normalize_ioc};
pub use rules::{default_rules, test_rule, validate_rule};
#[cfg(test)]
mod tests;
