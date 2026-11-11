//! Pure vulnerability detectors.
//!
//! Each detector is a pure function from observed response facts to zero or
//! more [`Finding`]s. Keeping them free of I/O means every detector is unit
//! testable without a live target, and the [`crate::agents::vulnscan`] agent
//! is reduced to "fetch, then run detectors over what came back". Active
//! probes that require a crafted request (CORS origin reflection, open
//! redirect, reflected XSS) still live in the agent, but delegate their
//! verdict to the pure analyzers here.

use std::collections::HashMap;
use std::sync::OnceLock;

use gandiva_core::{Category, Finding, Severity};
use regex::Regex;

/// Everything a passive detector needs from a single HTTP response. Built by
/// the agent from a real `reqwest::Response`; constructed directly in tests.
#[derive(Debug, Clone, Default)]
pub struct ResponseFacts {
    pub target: String,
    pub status: u16,
    /// Header names are lowercased; multi-valued headers are joined with ", ".
    pub headers: HashMap<String, String>,
    /// Raw `Set-Cookie` header values, one per cookie (not folded together).
    pub set_cookies: Vec<String>,
    pub body: String,
}

impl ResponseFacts {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

const SECURITY_HEADERS: &[&str] = &[
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
    "referrer-policy",
];

/// Missing standard security response headers. Low severity, but a useful
/// posture signal and the basis for several real hardening recommendations.
pub fn detect_missing_security_headers(facts: &ResponseFacts) -> Vec<Finding> {
    let missing: Vec<&str> = SECURITY_HEADERS
        .iter()
        .filter(|h| !facts.headers.contains_key(**h))
        .copied()
        .collect();
    if missing.is_empty() {
        return vec![];
    }
    vec![Finding::new(
        facts.target.clone(),
        Category::SecurityMisconfiguration,
        Severity::Low,
        "Missing security headers",
        format!("Response is missing: {}", missing.join(", ")),
        vec![format!(
            "GET {} and inspect response headers",
            facts.target
        )],
    )
    .with_remediation(
        "Add the missing headers at the web server or application layer (e.g. a          Content-Security-Policy and X-Content-Type-Options: nosniff).",
    )]
}

/// Session/auth cookies set without `HttpOnly`, `Secure`, or `SameSite`.
/// Reported once per offending cookie so the evidence names the cookie.
pub fn detect_insecure_cookies(facts: &ResponseFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    for raw in &facts.set_cookies {
        let lower = raw.to_ascii_lowercase();
        let name = raw.split('=').next().unwrap_or("<unknown>").trim();
        let mut missing = Vec::new();
        if !lower.contains("httponly") {
            missing.push("HttpOnly");
        }
        if !lower.contains("secure") {
            missing.push("Secure");
        }
        if !lower.contains("samesite") {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            findings.push(
                Finding::new(
                    facts.target.clone(),
                    Category::SecurityMisconfiguration,
                    Severity::Low,
                    format!("Cookie '{name}' missing security flags"),
                    format!("Set-Cookie '{name}' is missing: {}", missing.join(", ")),
                    vec![format!(
                        "GET {} and inspect the Set-Cookie header",
                        facts.target
                    )],
                )
                .with_remediation(
                    "Set the HttpOnly, Secure, and SameSite attributes on session cookies.",
                ),
            );
        }
    }
    findings
}

/// Version-bearing server banners (`Server`, `X-Powered-By`) that aid an
/// attacker's CVE matching. Only flagged when the banner carries a digit,
/// i.e. a version — a bare "nginx" is not reported.
pub fn detect_banner_disclosure(facts: &ResponseFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    for header in ["server", "x-powered-by"] {
        if let Some(value) = facts.header(header) {
            if value.chars().any(|c| c.is_ascii_digit()) {
                findings.push(Finding::new(
                    facts.target.clone(),
                    Category::SecurityMisconfiguration,
                    Severity::Info,
                    "Version information disclosure",
                    format!("'{header}' header reveals version: {value}"),
                    vec![format!("GET {} and read the '{header}' header", facts.target)],
                )
                .with_remediation(
                    "Suppress version tokens in server/framework banners (e.g. server_tokens off).",
                ));
            }
        }
    }
    findings
}

fn secret_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            (
                "AWS access key id",
                Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
            ),
            (
                "Google API key",
                Regex::new(r"AIza[0-9A-Za-z_\-]{35}").unwrap(),
            ),
            (
                "Slack token",
                Regex::new(r"xox[baprs]-[0-9A-Za-z-]{10,}").unwrap(),
            ),
            (
                "Private key block",
                Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----").unwrap(),
            ),
            (
                "JSON Web Token",
                Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
                    .unwrap(),
            ),
        ]
    })
}

/// High-confidence secret material leaked in a response body or headers:
/// cloud keys, private-key PEM blocks, JWTs. Deliberately narrow, structured
/// patterns to keep the false-positive rate low.
pub fn detect_exposed_secrets(facts: &ResponseFacts) -> Vec<Finding> {
    let header_blob = facts
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let haystacks = [
        ("response body", &facts.body),
        ("response headers", &header_blob),
    ];

    let mut findings = Vec::new();
    for (label, kind) in secret_patterns() {
        for (where_, hay) in haystacks {
            if kind.is_match(hay) {
                findings.push(Finding::new(
                    facts.target.clone(),
                    Category::SensitiveDataExposure,
                    Severity::High,
                    format!("Exposed secret: {label}"),
                    format!("A value matching '{label}' was found in the {where_}."),
                    vec![format!(
                        "GET {} and search the {where_} for the leaked value",
                        facts.target
                    )],
                )
                .with_remediation(
                    "Remove the secret from the response, rotate it immediately, and audit for misuse.",
                ));
                break; // one finding per secret type is enough
            }
        }
    }
    findings
}

/// Apache/nginx-style automatic directory listings, which expose file names
/// that are usually not meant to be enumerable.
pub fn detect_directory_listing(facts: &ResponseFacts) -> Vec<Finding> {
    let body = &facts.body;
    if body.contains("Index of /") && body.contains("Parent Directory")
        || body.contains("<title>Index of")
    {
        return vec![Finding::new(
            facts.target.clone(),
            Category::SecurityMisconfiguration,
            Severity::Medium,
            "Directory listing enabled",
            "Server returned an automatic directory index listing file names.",
            vec![format!(
                "GET {} and observe the directory index",
                facts.target
            )],
        )
        .with_remediation(
            "Disable automatic directory indexing (e.g. autoindex off / Options -Indexes).",
        )];
    }
    vec![]
}

/// CORS verdict for a probe that sent `origin_sent`. Flags the two dangerous
/// cases: the origin reflected back verbatim, or `*`, while credentials are
/// also allowed. `acao`/`acac` are the response's
/// `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials`.
pub fn detect_cors_misconfig(
    target: &str,
    origin_sent: &str,
    acao: Option<&str>,
    acac: Option<&str>,
) -> Vec<Finding> {
    let Some(acao) = acao else { return vec![] };
    let credentials = acac.is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let reflects = acao == origin_sent;
    let wildcard = acao == "*";

    if (reflects || wildcard) && credentials {
        vec![Finding::new(
            target,
            Category::SecurityMisconfiguration,
            Severity::High,
            "Permissive CORS policy with credentials",
            format!(
                "Access-Control-Allow-Origin='{acao}' together with \
                 Access-Control-Allow-Credentials=true lets an attacker-controlled \
                 origin read authenticated responses."
            ),
            vec![format!(
                "Send `Origin: {origin_sent}` to {target} and inspect the \
                 Access-Control-Allow-* response headers"
            )],
        )
        .with_remediation(
            "Never combine a reflected/`*` Access-Control-Allow-Origin with              Access-Control-Allow-Credentials: true; allow-list specific trusted origins.",
        )]
    } else if reflects {
        vec![Finding::new(
            target,
            Category::SecurityMisconfiguration,
            Severity::Low,
            "CORS reflects arbitrary origin",
            format!("Access-Control-Allow-Origin reflects the request origin '{origin_sent}'."),
            vec![format!("Send `Origin: {origin_sent}` to {target}")],
        )]
    } else {
        vec![]
    }
}

/// Open-redirect verdict: true when `location` sends the client to the
/// externally-controlled `probe_host` supplied in the request.
pub fn detect_open_redirect(
    target: &str,
    probe_host: &str,
    location: Option<&str>,
) -> Vec<Finding> {
    let Some(location) = location else {
        return vec![];
    };
    let points_offsite = location.starts_with(&format!("http://{probe_host}"))
        || location.starts_with(&format!("https://{probe_host}"))
        || location.starts_with(&format!("//{probe_host}"));
    if points_offsite {
        vec![Finding::new(
            target,
            Category::BrokenAccessControl,
            Severity::Medium,
            "Open redirect",
            format!("A redirect parameter sent the client to the external host '{probe_host}'."),
            vec![format!(
                "Request {target} with a redirect parameter set to //{probe_host} and follow the Location header"
            )],
        )
        .with_remediation(
            "Validate redirect targets against an allow-list of internal paths/hosts.",
        )]
    } else {
        vec![]
    }
}

/// Reflected-input verdict for a unique `marker` echoed into the response
/// body. `confirmed` distinguishes a raw reflection (unconfirmed, Medium)
/// from an exploit-replayed one.
pub fn detect_reflected_marker(
    target: &str,
    marker: &str,
    body: &str,
    request_desc: &str,
) -> Vec<Finding> {
    if body.contains(marker) {
        vec![Finding::new(
            target,
            Category::Xss,
            Severity::Medium,
            "Reflected input via query parameter (unconfirmed)",
            format!("Marker '{marker}' reflected in response body"),
            vec![request_desc.to_string()],
        )]
    } else {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts_with_headers(pairs: &[(&str, &str)]) -> ResponseFacts {
        ResponseFacts {
            target: "http://localhost:3000".into(),
            status: 200,
            headers: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn reports_each_missing_security_header_once() {
        let facts = facts_with_headers(&[("x-frame-options", "DENY")]);
        let findings = detect_missing_security_headers(&facts);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("content-security-policy"));
        assert!(!findings[0].evidence.contains("x-frame-options"));
    }

    #[test]
    fn no_finding_when_all_security_headers_present() {
        let facts = facts_with_headers(&[
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("content-security-policy", "default-src 'self'"),
            ("strict-transport-security", "max-age=63072000"),
            ("referrer-policy", "no-referrer"),
        ]);
        assert!(detect_missing_security_headers(&facts).is_empty());
    }

    #[test]
    fn flags_cookie_missing_flags() {
        let mut facts = facts_with_headers(&[]);
        facts.set_cookies = vec!["session=abc; Path=/".into()];
        let findings = detect_insecure_cookies(&facts);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("session"));
        assert!(findings[0].evidence.contains("HttpOnly"));
        assert!(findings[0].evidence.contains("Secure"));
        assert!(findings[0].evidence.contains("SameSite"));
    }

    #[test]
    fn hardened_cookie_not_flagged() {
        let mut facts = facts_with_headers(&[]);
        facts.set_cookies = vec!["session=abc; HttpOnly; Secure; SameSite=Strict".into()];
        assert!(detect_insecure_cookies(&facts).is_empty());
    }

    #[test]
    fn banner_with_version_disclosed_bare_name_not() {
        let versioned = facts_with_headers(&[("server", "Apache/2.4.49")]);
        assert_eq!(detect_banner_disclosure(&versioned).len(), 1);
        let bare = facts_with_headers(&[("server", "nginx")]);
        assert!(detect_banner_disclosure(&bare).is_empty());
    }

    #[test]
    fn detects_aws_key_and_private_key_in_body() {
        let mut facts = facts_with_headers(&[]);
        facts.body = "config: AKIAIOSFODNN7EXAMPLE and -----BEGIN RSA PRIVATE KEY-----".into();
        let findings = detect_exposed_secrets(&facts);
        let titles: Vec<_> = findings.iter().map(|f| f.title.clone()).collect();
        assert!(titles.iter().any(|t| t.contains("AWS")));
        assert!(titles.iter().any(|t| t.contains("Private key")));
        assert!(findings.iter().all(|f| f.severity == Severity::High));
    }

    #[test]
    fn no_secret_in_clean_body() {
        let mut facts = facts_with_headers(&[]);
        facts.body = "<html>hello world</html>".into();
        assert!(detect_exposed_secrets(&facts).is_empty());
    }

    #[test]
    fn detects_directory_listing() {
        let mut facts = facts_with_headers(&[]);
        facts.body = "<title>Index of /uploads</title><a>Parent Directory</a>".into();
        assert_eq!(detect_directory_listing(&facts).len(), 1);
    }

    #[test]
    fn cors_reflected_with_credentials_is_high() {
        let findings = detect_cors_misconfig(
            "http://localhost:3000",
            "https://evil.example",
            Some("https://evil.example"),
            Some("true"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn cors_reflected_without_credentials_is_low() {
        let findings = detect_cors_misconfig(
            "http://localhost:3000",
            "https://evil.example",
            Some("https://evil.example"),
            None,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn cors_locked_down_not_flagged() {
        let findings = detect_cors_misconfig(
            "http://localhost:3000",
            "https://evil.example",
            Some("https://trusted.example"),
            Some("true"),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn open_redirect_offsite_flagged() {
        let findings = detect_open_redirect(
            "http://localhost:3000",
            "gandiva-redirect.example",
            Some("https://gandiva-redirect.example/"),
        );
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn open_redirect_onsite_not_flagged() {
        let findings = detect_open_redirect(
            "http://localhost:3000",
            "gandiva-redirect.example",
            Some("/dashboard"),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn reflected_marker_detected() {
        let findings = detect_reflected_marker(
            "http://localhost:3000",
            "<gandiva-xss-check>",
            "echo: <gandiva-xss-check>",
            "GET /?q=<gandiva-xss-check>",
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::Xss);
    }
}
