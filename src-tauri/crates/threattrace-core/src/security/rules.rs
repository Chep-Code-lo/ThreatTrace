use super::models::*;
use crate::{models::Severity, CoreError, Result};
use serde_json::Value;
use std::{borrow::Cow, collections::HashMap};

/// A snapshot lasts one import batch or one explicitly requested rescan.
/// Cap retained regex programs independently of the number of local rules.
#[derive(Default)]
pub(super) struct Patterns(HashMap<String, Option<regex::Regex>>);

fn compile(value: &str, insensitive: bool) -> std::result::Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(value)
        .case_insensitive(insensitive)
        .size_limit(1024 * 1024)
        .dfa_size_limit(1024 * 1024)
        .build()
}

impl Patterns {
    pub(super) fn validate(&mut self, rule: &RuleDefinition) -> Result<()> {
        validate_with(rule, self)
    }
}
pub fn field<'a>(event: &'a Value, name: &str) -> Option<&'a Value> {
    if let Some(value) = event.get(name) {
        return Some(value);
    }
    let mut current = event;
    for key in name.split('.') {
        current = current.get(key)?;
    }
    Some(current)
}
pub fn validate_rule(rule: &RuleDefinition) -> Result<()> {
    validate_with(rule, &mut Patterns::default())
}
fn validate_with(rule: &RuleDefinition, patterns: &mut Patterns) -> Result<()> {
    if rule.id.is_empty()
        || rule.id.len() > 128
        || !rule
            .id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
        || rule.name.is_empty()
        || rule.name.len() > 256
        || rule.description.len() > 8192
        || rule.confidence > 100
        || rule.version == 0
        || rule.tags.len() > 32
        || rule.attack.len() > 32
        || rule.references.len() > 32
        || rule.references.iter().any(|v| v.len() > 2048)
        || rule.tags.iter().any(|v| v.len() > 128)
        || rule.attack.iter().any(|v| v.len() > 16)
        || rule.log_source.as_ref().is_some_and(|v| v.len() > 256)
    {
        return Err(CoreError::Validation(
            "Rule metadata exceeds its allowed limits".into(),
        ));
    }
    fn check(
        condition: &RuleCondition,
        depth: usize,
        count: &mut usize,
        patterns: &mut Patterns,
    ) -> Result<()> {
        *count += 1;
        if depth > 16 || *count > 128 {
            return Err(CoreError::Validation(
                "Rule conditions exceed complexity limits".into(),
            ));
        }
        match condition {
            RuleCondition::All { conditions } | RuleCondition::Any { conditions } => {
                if conditions.is_empty() {
                    return Err(CoreError::Validation(
                        "Boolean conditions cannot be empty".into(),
                    ));
                }
                for item in conditions {
                    check(item, depth + 1, count, patterns)?;
                }
            }
            RuleCondition::Not { condition } => check(condition, depth + 1, count, patterns)?,
            RuleCondition::Field {
                field,
                operator,
                value,
            } => {
                if field.is_empty()
                    || field.len() > 128
                    || value.len() > 4096
                    || !matches!(
                        operator.as_str(),
                        "contains"
                            | "equals"
                            | "starts_with"
                            | "ends_with"
                            | "exists"
                            | "regex"
                            | "gt"
                            | "gte"
                            | "lt"
                            | "lte"
                    )
                {
                    return Err(CoreError::Validation("Invalid field condition".into()));
                }
                if operator == "regex" && !patterns.0.contains_key(value) {
                    // Preserve legacy admission limits. Unicode case folding can
                    // make the matching program larger than the validated one.
                    compile(value, false).map_err(|_| {
                        CoreError::Validation("Invalid or oversized regular expression".into())
                    })?;
                    if patterns.0.len() < 8 {
                        // A matching program over budget was a non-match before caching.
                        patterns.0.insert(value.clone(), compile(value, true).ok());
                    }
                }
            }
            RuleCondition::MaliciousIoc { .. } => {}
        }
        Ok(())
    }
    check(&rule.condition, 0, &mut 0, patterns)?;
    if serde_json::to_vec(rule)?.len() > 32 * 1024 {
        return Err(CoreError::Validation(
            "A serialized rule cannot exceed 32 KiB.".into(),
        ));
    }
    if let Some(aggregation) = &rule.aggregation {
        if !matches!(
            aggregation.group_by.as_str(),
            "host" | "user" | "sourceIp" | "source_ip"
        ) || !(2..=1000).contains(&aggregation.threshold)
            || !(1000..=86400000).contains(&aggregation.window_ms)
        {
            return Err(CoreError::Validation(
                "Aggregation requires a typed group, threshold2–1000 and window1s–24h".into(),
            ));
        }
    }
    Ok(())
}
fn matches(
    condition: &RuleCondition,
    event: &Value,
    malicious: bool,
    malicious_hash: bool,
) -> bool {
    Patterns::default().matches(condition, event, malicious, malicious_hash)
}

impl Patterns {
    pub(super) fn matches(
        &self,
        condition: &RuleCondition,
        event: &Value,
        malicious: bool,
        malicious_hash: bool,
    ) -> bool {
        match condition {
            RuleCondition::All { conditions } => conditions
                .iter()
                .all(|v| self.matches(v, event, malicious, malicious_hash)),
            RuleCondition::Any { conditions } => conditions
                .iter()
                .any(|v| self.matches(v, event, malicious, malicious_hash)),
            RuleCondition::Not { condition } => {
                !self.matches(condition, event, malicious, malicious_hash)
            }
            RuleCondition::MaliciousIoc { hash_only } => {
                if *hash_only {
                    malicious_hash
                } else {
                    malicious
                }
            }
            RuleCondition::Field {
                field: name,
                operator,
                value,
            } => {
                let actual = field(event, name);
                if operator == "exists" {
                    return actual.is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
                }
                let text = actual
                    .map(|v| {
                        v.as_str()
                            .map(Cow::Borrowed)
                            .unwrap_or_else(|| Cow::Owned(v.to_string()))
                    })
                    .unwrap_or_default();
                match operator.as_str() {
                    "contains" | "equals" | "starts_with" | "ends_with" => {
                        let lhs = text.to_lowercase();
                        let rhs = value.to_lowercase();
                        match operator.as_str() {
                            "contains" => lhs.contains(&rhs),
                            "equals" => lhs == rhs,
                            "starts_with" => lhs.starts_with(&rhs),
                            _ => lhs.ends_with(&rhs),
                        }
                    }
                    "regex" => match self.0.get(value) {
                        Some(regex) => regex.as_ref().is_some_and(|r| r.is_match(&text)),
                        None => compile(value, true).is_ok_and(|regex| regex.is_match(&text)),
                    },
                    "gt" | "gte" | "lt" | "lte" => {
                        match (text.parse::<f64>(), value.parse::<f64>()) {
                            (Ok(a), Ok(b)) if a.is_finite() && b.is_finite() => {
                                match operator.as_str() {
                                    "gt" => a > b,
                                    "gte" => a >= b,
                                    "lt" => a < b,
                                    _ => a <= b,
                                }
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                }
            }
        }
    }
}
pub fn test_rule(request: &RuleTestRequest) -> Result<RuleTestResult> {
    validate_rule(&request.rule)?;
    if serde_json::to_vec(&request.event)?.len() > 1024 * 1024 {
        return Err(CoreError::Validation(
            "Rule test events are limited to1MiB".into(),
        ));
    }
    Ok(RuleTestResult{matched:matches(&request.rule.condition,&request.event,false,false),limitations:vec!["Single-event testing cannot confirm aggregation thresholds or reputation-backed IOC matches.".into()]})
}
fn contains(field: &str, value: &str) -> RuleCondition {
    RuleCondition::Field {
        field: field.into(),
        operator: "contains".into(),
        value: value.into(),
    }
}
pub fn default_rules() -> Vec<RuleDefinition> {
    let specs = [
        (
            "process-execution",
            "Script interpreter execution",
            "powershell.exe",
            "T1059",
        ),
        (
            "suspicious-powershell",
            "PowerShell download indicator",
            "downloadstring",
            "T1059.001",
        ),
        (
            "encoded-command",
            "Encoded command indicator",
            "-encodedcommand",
            "T1059.001",
        ),
        (
            "parent-child",
            "Office launching a command interpreter",
            "winword.exe",
            "T1204.002",
        ),
        (
            "persistence",
            "Registry Run key modification",
            "currentversion\\run",
            "T1547.001",
        ),
        (
            "scheduled-task",
            "Scheduled task creation",
            "schtasks",
            "T1053.005",
        ),
        (
            "suspicious-service",
            "Service creation indicator",
            "sc.exe create",
            "T1543.003",
        ),
        (
            "authentication-anomaly",
            "Disabled-account authentication failure",
            "disabled account",
            "T1078",
        ),
        (
            "repeated-failed-login",
            "Repeated failed logins",
            "failed",
            "T1110",
        ),
        (
            "network-anomaly",
            "Network scanning indicator",
            "port scan",
            "T1046",
        ),
        (
            "dns-anomaly",
            "DNS tunneling indicator",
            "dns tunnel",
            "T1071.004",
        ),
        (
            "known-malicious-ioc",
            "Known malicious indicator match",
            "",
            "T1071",
        ),
        (
            "malicious-hash",
            "Known malicious file hash match",
            "",
            "T1204.002",
        ),
        (
            "suspicious-file",
            "Credential dump file activity",
            "lsass.dmp",
            "T1003.001",
        ),
        (
            "lateral-movement",
            "Remote service execution indicator",
            "psexec",
            "T1021",
        ),
    ];
    specs.iter().map(|(id,name,needle,attack)|RuleDefinition{id:format!("tt-{id}"),name:(*name).into(),description:"Deterministic investigation hypothesis based on observed log content. Analyst review is required; this is not a confirmed incident.".into(),enabled:true,severity:if *id=="process-execution"{Severity::Low}else{Severity::High},confidence:if *id=="process-execution"{40}else{70},log_source:None,condition:if needle.is_empty(){RuleCondition::MaliciousIoc{hash_only:*id=="malicious-hash"}}else if *id=="parent-child"{RuleCondition::All{conditions:vec![RuleCondition::Any{conditions:vec![contains("parent_process",needle),contains("parentProcess",needle)]},RuleCondition::Any{conditions:vec![contains("message","powershell"),contains("message","cmd.exe")]}]}}else{contains("message",needle)},aggregation:if *id=="repeated-failed-login"{Some(Aggregation{group_by:"user".into(),threshold:5,window_ms:300000})}else{None},tags:vec![(*id).into()],attack:vec![(*attack).into()],references:vec![format!("https://attack.mitre.org/techniques/{}/",attack.replace('.',"/"))],version:1}).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn every_default_rule_has_positive_and_negative_fixture() {
        for rule in default_rules() {
            validate_rule(&rule).unwrap();
            let positive = match &rule.condition {
                RuleCondition::Field { value, .. } => {
                    json!({"message":format!("Observed {value}" )})
                }
                RuleCondition::All { .. } => {
                    json!({"message":"powershell.exe","parent_process":"winword.exe"})
                }
                _ => json!({"message":"IOC fixture"}),
            };
            assert!(
                matches(&rule.condition, &positive, true, true),
                "{}",
                rule.id
            );
            assert!(
                !matches(
                    &rule.condition,
                    &json!({"message":"ordinary application startup"}),
                    false,
                    false
                ),
                "{}",
                rule.id
            );
        }
    }
    #[test]
    fn bounded_conditions_and_regex() {
        let mut rule = default_rules().remove(0);
        rule.condition = RuleCondition::Field {
            field: "message".into(),
            operator: "regex".into(),
            value: "(".into(),
        };
        assert!(validate_rule(&rule).is_err());
        assert!(!matches(
            &RuleCondition::Field {
                field: "value".into(),
                operator: "gt".into(),
                value: "1".into()
            },
            &json!({"value":"NaN"}),
            false,
            false
        ));
    }
}
