use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// OWASP-style finding categories, matching the vulnerability coverage table
/// in Product.md.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Injection,
    BrokenAuthentication,
    SensitiveDataExposure,
    BrokenAccessControl,
    SecurityMisconfiguration,
    Xss,
    Ssrf,
    Infrastructure,
    ApiSecurity,
    SupplyChain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub target: String,
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub reproduction: Vec<String>,
    pub discovered_at: DateTime<Utc>,
}

impl Finding {
    pub fn new(
        target: impl Into<String>,
        category: Category,
        severity: Severity,
        title: impl Into<String>,
        evidence: impl Into<String>,
        reproduction: Vec<String>,
    ) -> Self {
        Finding {
            id: Uuid::new_v4(),
            target: target.into(),
            category,
            severity,
            title: title.into(),
            evidence: evidence.into(),
            reproduction,
            discovered_at: Utc::now(),
        }
    }
}
