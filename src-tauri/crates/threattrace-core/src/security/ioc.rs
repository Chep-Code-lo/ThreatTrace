use super::models::IocInput;
use crate::{CoreError, Result};
use regex::Regex;
use std::{collections::BTreeSet, net::IpAddr, sync::LazyLock};
static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://[^\s<>"'\\]+"#)
        .unwrap_or_else(|_| unreachable!("static URL expression"))
});
static HASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
        .unwrap_or_else(|_| unreachable!("static hash expression"))
});
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")
        .unwrap_or_else(|_| unreachable!("static domain expression"))
});
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,63}\b")
        .unwrap_or_else(|_| unreachable!("static email expression"))
});
static WINDOWS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b[a-z]:\\[^\r\n"'<>|]+"#)
        .unwrap_or_else(|_| unreachable!("static path expression"))
});
fn invalid() -> CoreError {
    CoreError::Validation("The indicator type or value is invalid".into())
}
pub fn normalize_ioc(kind: &str, value: &str) -> Result<String> {
    let value = value.trim().trim_end_matches(['.', ',', ';', ')', ']']);
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    match kind {
        "ipv4" | "ipv6" => {
            let address: IpAddr = value.parse().map_err(|_| invalid())?;
            if (kind == "ipv4") != address.is_ipv4() {
                return Err(invalid());
            }
            Ok(address.to_string())
        }
        "domain" => {
            let domain = url::Host::parse(value).map_err(|_| invalid())?;
            let domain = match domain {
                url::Host::Domain(domain) => domain,
                _ => return Err(invalid()),
            };
            if domain.len() > 253
                || !domain.contains('.')
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|v| v.is_ascii_alphanumeric() || v == b'-')
                })
            {
                return Err(invalid());
            }
            Ok(domain.to_lowercase())
        }
        "url" => {
            let mut url = url::Url::parse(value).map_err(|_| invalid())?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(invalid());
            }
            url.set_fragment(None);
            let _ = url.set_username("");
            let _ = url.set_password(None);
            Ok(url.to_string())
        }
        "md5" | "sha1" | "sha256" => {
            let length = match kind {
                "md5" => 32,
                "sha1" => 40,
                _ => 64,
            };
            if value.len() != length || !value.bytes().all(|v| v.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            Ok(value.to_lowercase())
        }
        "email" => {
            let (local, domain) = value.rsplit_once('@').ok_or_else(invalid)?;
            if local.is_empty()
                || local.len() > 64
                || value.len() > 254
                || !EMAIL.is_match(value)
                || local.contains([' ', '"'])
            {
                return Err(invalid());
            }
            Ok(format!(
                "{}@{}",
                local.to_lowercase(),
                normalize_ioc("domain", domain)?
            ))
        }
        "file_path" => {
            if !(value.starts_with('/')
                || value.starts_with("\\\\")
                || (value.len() > 3
                    && value.as_bytes()[1] == b':'
                    && matches!(value.as_bytes()[2], b'\\' | b'/')))
            {
                return Err(invalid());
            }
            Ok(value.to_owned())
        }
        _ => Err(invalid()),
    }
}
pub fn validate_input(input: &IocInput) -> Result<String> {
    if input.confidence > 100
        || !matches!(
            input.verdict.as_str(),
            "malicious" | "suspicious" | "benign" | "unknown" | "needs_review"
        )
        || input.reputation.len() > 1024
        || input.source.trim().is_empty()
        || input.source.chars().any(char::is_control)
        || input.source.len() > 256
        || input.tags.len() > 32
        || input.tags.iter().any(|v| v.is_empty() || v.len() > 128)
    {
        return Err(CoreError::Validation("Invalid IOC metadata".into()));
    }
    normalize_ioc(&input.kind, &input.value)
}
pub fn extract_iocs(text: &str) -> Vec<(String, String)> {
    let mut result = BTreeSet::new();
    let mut add = |kind: &str, value: &str| {
        if result.len() < 256 {
            if let Ok(value) = normalize_ioc(kind, value) {
                result.insert((kind.to_owned(), value));
            }
        }
    };
    for value in URL.find_iter(text) {
        add("url", value.as_str());
    }
    for value in EMAIL.find_iter(text) {
        add("email", value.as_str());
    }
    for value in DOMAIN.find_iter(text) {
        add("domain", value.as_str());
    }
    for value in HASH.find_iter(text) {
        add(
            match value.len() {
                32 => "md5",
                40 => "sha1",
                _ => "sha256",
            },
            value.as_str(),
        );
    }
    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '=' | '{' | '}' | '(' | ')' | ',' | ';' | '[' | ']'
            )
    }) {
        let token = token.trim_matches('.');
        if let Ok(address) = token.parse::<IpAddr>() {
            add(if address.is_ipv4() { "ipv4" } else { "ipv6" }, token);
        }
    }
    for value in WINDOWS.find_iter(text) {
        add("file_path", value.as_str().trim_end_matches([',', ';']));
    }
    for token in text.split_whitespace() {
        if token.starts_with('/') && !token.contains("://") {
            add("file_path", token.trim_matches(['"', '\'', ',', ';']));
        }
    }
    result.into_iter().collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalization_and_unknowns_are_distinct() {
        assert_eq!(
            normalize_ioc("domain", "Example.COM").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_ioc("ipv6", "2001:0db8::1").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_ioc("url", "https://user:secret@example.com/path#fragment").unwrap(),
            "https://example.com/path"
        );
        assert!(normalize_ioc("ipv4", "999.1.2.3").is_err());
        assert!(normalize_ioc("domain", "-invalid.example").is_err());
        assert!(normalize_ioc("md5", "bad").is_err());
    }
    #[test]
    fn extracts_all_supported_indicators_without_verdict() {
        let input = format!(
            r#"192.0.2.1 2001:db8::1 EXAMPLE.com https://example.com/a user@example.com {} {} {} C:\Windows\Temp\file.exe /var/log/auth.log"#,
            "a".repeat(32),
            "b".repeat(40),
            "c".repeat(64)
        );
        let values = extract_iocs(&input);
        for kind in [
            "ipv4",
            "ipv6",
            "domain",
            "url",
            "email",
            "md5",
            "sha1",
            "sha256",
            "file_path",
        ] {
            assert!(values.iter().any(|(v, _)| v == kind), "{kind}");
        }
    }
}
