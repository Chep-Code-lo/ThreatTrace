//! Offline investigations, evidence custody and evidence-based correlation hypotheses.
mod correlation;
mod evidence;
pub mod models;
mod repository;
pub use correlation::CorrelationService;
pub use evidence::EvidenceService;
pub(crate) use evidence::{check_evidence_directory, evidence_path, validate_managed_name};
#[cfg(test)]
mod tests;
