//! AI can only return draft text after review of a single-use, expiring payload grant.
use super::{feeds::validate_endpoint, models::*};
use crate::{
    jobs::{BackgroundJob, JobContext, JobService},
    CoreError, Database, Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
pub trait AiAdapter: Send + Sync {
    fn generate(
        &self,
        config: &AiConfig,
        purpose: &str,
        payload: &str,
        context: &JobContext,
    ) -> Result<String>;
}
pub struct DisabledAdapter;
impl AiAdapter for DisabledAdapter {
    fn generate(&self, _: &AiConfig, _: &str, _: &str, _: &JobContext) -> Result<String> {
        Err(CoreError::Validation(
            "AI is disabled or unavailable in this build".into(),
        ))
    }
}
#[derive(Clone)]
struct Grant {
    preview: AiPreview,
    config: AiConfig,
}
#[derive(Clone)]
pub struct AiService {
    db: Database,
    jobs: JobService,
    grants: Arc<Mutex<HashMap<String, Grant>>>,
}
pub fn validate_config(config: &AiConfig) -> Result<()> {
    if !matches!(config.provider.as_str(), "ollama" | "openai_compatible")
        || config.model.len() > 128
        || config.model.chars().any(char::is_control)
        || !(1..=60).contains(&config.timeout_seconds)
    {
        return Err(CoreError::Validation("Invalid AI configuration".into()));
    }
    validate_endpoint(&config.endpoint)?;
    if config.enabled && (!cfg!(feature = "remote") || config.model.trim().is_empty()) {
        return Err(CoreError::Validation(
            "Enabling AI requires the optional adapter build and a model name".into(),
        ));
    }
    Ok(())
}
pub fn credential_configured() -> bool {
    #[cfg(feature = "remote")]
    {
        super::remote::credential_configured("ai")
    }
    #[cfg(not(feature = "remote"))]
    {
        false
    }
}
pub fn set_credential(secret: &str) -> Result<()> {
    #[cfg(feature = "remote")]
    {
        super::remote::set_credential("ai", secret)
    }
    #[cfg(not(feature = "remote"))]
    {
        let _ = secret;
        Err(CoreError::Validation(
            "AI adapters are unavailable in this build".into(),
        ))
    }
}
impl AiService {
    pub fn new(db: Database) -> Self {
        Self {
            jobs: JobService::new(db.clone()),
            db,
            grants: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    pub fn active_count(&self) -> Result<usize> {
        self.jobs.active_count()
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.jobs.cancel(id)
    }
    pub fn set_credential(&self, secret: &str) -> Result<()> {
        set_credential(secret)?;
        self.grants
            .lock()
            .map_err(|_| CoreError::Worker("AI review state unavailable".into()))?
            .clear();
        Ok(())
    }
    pub fn jobs(&self) -> Result<Vec<BackgroundJob>> {
        self.db.list_jobs(Some("ai"))
    }
    pub fn prepare(&self, request: &AiRequest) -> Result<AiPreview> {
        if request.instructions.len() > 4096
            || !matches!(
                request.purpose.as_str(),
                "alert_summary"
                    | "event_explanation"
                    | "ioc_explanation"
                    | "investigation_summary"
                    | "report_draft"
                    | "search_assistance"
            )
        {
            return Err(CoreError::Validation(
                "Invalid AI purpose or instructions".into(),
            ));
        }
        let config = self.db.settings()?.ai;
        validate_config(&config)?;
        if !config.enabled {
            return Err(CoreError::Validation(
                "Enable an optional AI adapter before preparing a request".into(),
            ));
        }
        let number = || {
            request
                .artifact_id
                .parse::<i64>()
                .map_err(|_| CoreError::Validation("Choose a single valid artifact".into()))
        };
        let artifact =
            match request.artifact_kind.as_str() {
                "event" => {
                    let mut event = self.db.event_detail(number()?)?.event;
                    event.message = crate::import::truncate_utf8(&event.message, 4096).into();
                    serde_json::to_value(event)?
                }
                "alert" => serde_json::to_value(self.db.alert(number()?)?)?,
                "ioc" => serde_json::to_value(self.db.ioc(number()?)?)?,
                "investigation" => {
                    serde_json::to_value(self.db.investigation_detail(&request.artifact_id)?)?
                }
                "none" if request.purpose == "search_assistance" => serde_json::Value::Null,
                _ => return Err(CoreError::Validation(
                    "AI accepts only a selected event, alert, IOC, investigation or search text"
                        .into(),
                )),
            };
        let data=serde_json::json!({"purpose":request.purpose,"instructions":request.instructions,"selectedArtifact":artifact,"limits":"Text is advisory, may be truncated, and cannot establish missing evidence or confirmed threats."}).to_string();
        let mut payload = crate::import::truncate_utf8(&data, 32768).to_owned();
        if data.len() > 32768 {
            payload.push_str("\n[Payload truncated at32KiB. Do not infer omitted information.]");
        }
        let now = chrono::Utc::now().timestamp_millis();
        let preview = AiPreview {
            token: uuid::Uuid::new_v4().to_string(),
            purpose: request.purpose.clone(),
            provider: config.provider.clone(),
            endpoint: config.endpoint.clone(),
            model: config.model.clone(),
            sha256: format!("{:x}", Sha256::digest(payload.as_bytes())),
            payload,
            expires_at: now + 900000,
        };
        let mut grants = self
            .grants
            .lock()
            .map_err(|_| CoreError::Worker("AI review state unavailable".into()))?;
        grants.retain(|_, g| g.preview.expires_at >= now);
        if grants.len() >= 32 {
            return Err(CoreError::Validation(
                "Too many pending AI payloads; allow old previews to expire".into(),
            ));
        }
        grants.insert(
            preview.token.clone(),
            Grant {
                preview: preview.clone(),
                config,
            },
        );
        Ok(preview)
    }
    pub async fn send(&self, token: String, consent: bool) -> Result<BackgroundJob> {
        if !consent {
            return Err(CoreError::Validation(
                "Review the exact payload and confirm sending it to the displayed AI endpoint"
                    .into(),
            ));
        }
        let grant = self
            .grants
            .lock()
            .map_err(|_| CoreError::Worker("AI review state unavailable".into()))?
            .remove(&token)
            .ok_or_else(|| {
                CoreError::Validation(
                    "Prepare a new AI preview; this token is missing or has already been used"
                        .into(),
                )
            })?;
        if grant.preview.expires_at < chrono::Utc::now().timestamp_millis() {
            return Err(CoreError::Validation(
                "The reviewed AI payload expired".into(),
            ));
        }
        let current = self.db.settings()?.ai;
        if !current.enabled {
            return Err(CoreError::Validation("AI has been disabled".into()));
        }
        if current != grant.config {
            return Err(CoreError::Validation(
                "AI configuration changed; review a new payload before sending".into(),
            ));
        }
        let db = self.db.clone();
        self.jobs.start("ai",format!("AI advisory: {}",grant.preview.purpose),1,move|context|{context.check()?;db.record_platform_audit("ai_payload_sent","ai",serde_json::json!({"purpose":grant.preview.purpose,"sha256":grant.preview.sha256,"endpoint":grant.preview.endpoint,"model":grant.preview.model,"consent":true}))?;#[cfg(feature="remote")] let text=super::remote::HttpAiAdapter.generate(&grant.config,&grant.preview.purpose,&grant.preview.payload,&context)?;#[cfg(not(feature="remote"))] let text=DisabledAdapter.generate(&grant.config,&grant.preview.purpose,&grant.preview.payload,&context)?;context.progress(1,1)?;Ok(text)}).await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_configuration_is_default_and_endpoint_validation_is_strict() {
        assert!(!AiConfig::default().enabled);
        let mut config = AiConfig {
            endpoint: "http://remote.example".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
        config.endpoint = "https://user:secret@example.com".into();
        assert!(validate_config(&config).is_err());
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("test.db")).unwrap();
        let service = AiService::new(db);
        assert!(service
            .prepare(&AiRequest {
                purpose: "search_assistance".into(),
                artifact_kind: "none".into(),
                artifact_id: String::new(),
                instructions: "find failed login".into()
            })
            .is_err());
    }
}
