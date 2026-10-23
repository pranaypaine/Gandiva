use std::sync::Arc;

use async_trait::async_trait;
use gandiva_core::{Category, EngagementState, Finding, Severity};
use gandiva_model::{ChatMessage, ChatRequest, ModelBackend};
use tracing::info;

use crate::agent::{Agent, AgentOutcome};
use crate::guard::enforce_scope;
use crate::http::http_client;
use crate::target::parse_target;

const XSS_MARKER: &str = "<gandiva-xss-check>";
const SECURITY_HEADERS: &[&str] = &[
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
];
const CRED_PAIRS: &[(&str, &str)] = &[
    ("admin@juice-sh.op", "admin123"),
    ("admin@example.com", "admin"),
];

/// Runs a small number of real, concrete checks against the target.
/// Consults a `ModelBackend` to decide whether each check should run, given
/// what recon discovered, but the checks themselves are real HTTP requests.
pub struct VulnScanAgent {
    http: reqwest::Client,
    model: Arc<dyn ModelBackend>,
}

impl VulnScanAgent {
    pub fn new(model: Arc<dyn ModelBackend>) -> Self {
        VulnScanAgent {
            http: http_client(),
            model,
        }
    }

    async fn should_run(&self, state: &EngagementState, check: &str) -> bool {
        let prompt = format!(
            "Recon found open ports {:?} and headers {:?}. Should the vuln scanner run the '{check}' check? Respond 'run' or 'skip'.",
            state.recon.open_ports, state.recon.http_headers
        );
        let request = ChatRequest {
            messages: vec![ChatMessage::user(prompt)],
        };
        match self.model.complete(request).await {
            Ok(resp) => resp.content.trim().eq_ignore_ascii_case("run"),
            Err(_) => true,
        }
    }

    fn check_security_headers(&self, state: &mut EngagementState) {
        if !state.recon.http_reachable {
            return;
        }
        let missing: Vec<&str> = SECURITY_HEADERS
            .iter()
            .filter(|h| !state.recon.http_headers.contains_key(**h))
            .copied()
            .collect();
        if !missing.is_empty() {
            state.add_finding(Finding::new(
                state.target.clone(),
                Category::SecurityMisconfiguration,
                Severity::Low,
                "Missing security headers",
                format!("Response is missing: {}", missing.join(", ")),
                vec![format!("GET {} and inspect response headers", state.target)],
            ));
        }
    }

    async fn check_reflected_xss(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        let mut url = parsed.url.clone();
        url.query_pairs_mut().append_pair("q", XSS_MARKER);

        if let Ok(resp) = self.http.get(url.clone()).send().await {
            if let Ok(body) = resp.text().await {
                if body.contains(XSS_MARKER) {
                    state.add_finding(Finding::new(
                        state.target.clone(),
                        Category::Xss,
                        Severity::Medium,
                        "Reflected XSS via query parameter (unconfirmed)",
                        format!("Marker '{XSS_MARKER}' reflected in response body"),
                        vec![format!("GET {url}")],
                    ));
                }
            }
        }
        Ok(())
    }

    async fn check_default_creds(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        let login_url = parsed.url.join("/rest/user/login")?;
        for (email, password) in CRED_PAIRS {
            let body = serde_json::json!({ "email": email, "password": password });
            if let Ok(resp) = self.http.post(login_url.clone()).json(&body).send().await {
                if resp.status().is_success() {
                    state.add_finding(Finding::new(
                        state.target.clone(),
                        Category::BrokenAuthentication,
                        Severity::Critical,
                        "Default credentials accepted",
                        format!("Login succeeded with default credentials '{email}'"),
                        vec![format!("POST {login_url} with email={email}")],
                    ));
                    break;
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Agent for VulnScanAgent {
    fn name(&self) -> &'static str {
        "vulnscan"
    }

    async fn step(&mut self, state: &mut EngagementState) -> anyhow::Result<AgentOutcome> {
        if self.should_run(state, "security-headers").await {
            self.check_security_headers(state);
        }
        if self.should_run(state, "reflected-xss").await {
            self.check_reflected_xss(state).await?;
        }
        if self.should_run(state, "default-creds").await {
            self.check_default_creds(state).await?;
        }

        info!(findings = state.findings.len(), "vulnscan complete");
        Ok(AgentOutcome::Continue)
    }
}
