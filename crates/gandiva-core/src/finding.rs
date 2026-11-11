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

/// Triage state for a finding, set by an operator from the dashboard and
/// persisted. Defaults to `New` so older findings.json files still load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Triage {
    #[default]
    New,
    Acknowledged,
    FalsePositive,
    Fixed,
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
    /// CVSS 3.1 base score (0.0–10.0). Defaults to a severity-derived
    /// baseline so older findings.json files (written before this field
    /// existed) still deserialize and still render a score.
    #[serde(default)]
    pub cvss: Option<f32>,
    /// Associated CVE identifiers, when a check maps to known CVEs.
    #[serde(default)]
    pub cve: Vec<String>,
    /// Remediation guidance for the technical report.
    #[serde(default)]
    pub remediation: Option<String>,
    /// Operator triage state (acknowledged / false-positive / fixed).
    #[serde(default)]
    pub triage: Triage,
}

impl Severity {
    /// A representative CVSS 3.1 base score for a severity band, used when a
    /// finding has no explicit score. Mirrors the standard qualitative
    /// severity rating scale.
    pub fn cvss_baseline(self) -> f32 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 3.1,
            Severity::Medium => 5.4,
            Severity::High => 7.5,
            Severity::Critical => 9.3,
        }
    }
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
            cvss: None,
            cve: Vec::new(),
            remediation: None,
            triage: Triage::default(),
        }
    }

    /// Sets an explicit CVSS base score (builder style).
    pub fn with_cvss(mut self, score: f32) -> Self {
        self.cvss = Some(score);
        self
    }

    /// Attaches CVE identifiers (builder style).
    pub fn with_cve(mut self, cve: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.cve = cve.into_iter().map(Into::into).collect();
        self
    }

    /// Attaches remediation guidance (builder style).
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    /// The finding's CVSS score, falling back to the severity baseline when
    /// no explicit score was set.
    pub fn cvss_score(&self) -> f32 {
        self.cvss.unwrap_or_else(|| self.severity.cvss_baseline())
    }
}
