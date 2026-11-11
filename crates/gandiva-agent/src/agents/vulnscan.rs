use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use gandiva_core::{Category, EngagementState, Finding, Severity};
use gandiva_model::{ChatMessage, ChatRequest, ModelBackend};
use reqwest::header::ORIGIN;
use tracing::info;

use crate::agent::{Agent, AgentOutcome};
use crate::detectors::{self, ResponseFacts};
use crate::guard::enforce_scope;
use crate::http::http_client;
use crate::target::{parse_target, ParsedTarget};

const XSS_MARKER: &str = "<gandiva-xss-check>";
const CORS_PROBE_ORIGIN: &str = "https://gandiva-cors-probe.example";
const REDIRECT_PROBE_HOST: &str = "gandiva-redirect.example";
/// Common sensitive paths that should never be world-readable. Probed with a
/// plain GET; a 200 that looks like the real file (not a SPA catch-all) is
/// reported.
const SENSITIVE_PATHS: &[(&str, &str)] = &[
    (".env", "environment file"),
    (".git/config", "git repository config"),
    (".aws/credentials", "AWS credentials file"),
    ("config.json", "application config"),
    ("backup.sql", "database backup"),
];
const REDIRECT_PARAMS: &[&str] = &["redirect", "url", "next", "returnUrl", "return_to"];
const CRED_PAIRS: &[(&str, &str)] = &[
    ("admin@juice-sh.op", "admin123"),
    ("admin@example.com", "admin"),
];

/// Runs a set of real, concrete checks against the target. Consults a
/// `ModelBackend` to decide whether each check should run, given what recon
/// discovered, but the verdicts themselves come from pure detectors in
/// [`crate::detectors`] fed by real HTTP responses.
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
            Ok(resp) => {
                let verdict = resp.content.trim();
                // Default to running unless the model clearly says skip, so a
                // chatty model never silently disables a check.
                !verdict.eq_ignore_ascii_case("skip")
            }
            Err(_) => true,
        }
    }

    /// Fetches the target root once and returns the facts every passive
    /// detector shares, avoiding one request per detector.
    async fn fetch_facts(&self, parsed: &ParsedTarget) -> anyhow::Result<ResponseFacts> {
        let resp = self.http.get(parsed.url.clone()).send().await?;
        let status = resp.status().as_u16();

        let mut headers: HashMap<String, String> = HashMap::new();
        let mut set_cookies: Vec<String> = Vec::new();
        for (name, value) in resp.headers().iter() {
            let key = name.as_str().to_ascii_lowercase();
            let val = value.to_str().unwrap_or("").to_string();
            if key == "set-cookie" {
                set_cookies.push(val);
            } else {
                headers
                    .entry(key)
                    .and_modify(|existing| {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }
        }

        let body = resp.text().await.unwrap_or_default();
        Ok(ResponseFacts {
            target: parsed.url.to_string(),
            status,
            headers,
            set_cookies,
            body,
        })
    }

    /// Passive checks: one fetch, many pure detectors over the response.
    async fn run_passive(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        let facts = match self.fetch_facts(&parsed).await {
            Ok(facts) => facts,
            Err(_) => return Ok(()), // unreachable host: no findings, not a scan failure
        };

        let mut found = Vec::new();
        found.extend(detectors::detect_missing_security_headers(&facts));
        found.extend(detectors::detect_insecure_cookies(&facts));
        found.extend(detectors::detect_banner_disclosure(&facts));
        found.extend(detectors::detect_exposed_secrets(&facts));
        found.extend(detectors::detect_directory_listing(&facts));
        for finding in found {
            state.add_finding(finding);
        }
        Ok(())
    }

    async fn check_reflected_xss(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        let mut url = parsed.url.clone();
        url.query_pairs_mut().append_pair("q", XSS_MARKER);

        if let Ok(resp) = self.http.get(url.clone()).send().await {
            if let Ok(body) = resp.text().await {
                for finding in detectors::detect_reflected_marker(
                    &state.target,
                    XSS_MARKER,
                    &body,
                    &format!("GET {url}"),
                ) {
                    state.add_finding(finding);
                }
            }
        }
        Ok(())
    }

    /// Sends a cross-origin `Origin` header and judges the CORS response.
    async fn check_cors(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        if let Ok(resp) = self
            .http
            .get(parsed.url.clone())
            .header(ORIGIN, CORS_PROBE_ORIGIN)
            .send()
            .await
        {
            let acao = resp
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let acac = resp
                .headers()
                .get("access-control-allow-credentials")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            for finding in detectors::detect_cors_misconfig(
                &state.target,
                CORS_PROBE_ORIGIN,
                acao.as_deref(),
                acac.as_deref(),
            ) {
                state.add_finding(finding);
            }
        }
        Ok(())
    }

    /// Tries common redirect parameters pointing at an external host and
    /// checks whether the server issues an off-site redirect. Does not follow
    /// the redirect.
    async fn check_open_redirect(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        let no_redirect = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        for param in REDIRECT_PARAMS {
            let mut url = parsed.url.clone();
            url.query_pairs_mut()
                .append_pair(param, &format!("https://{REDIRECT_PROBE_HOST}/"));
            if let Ok(resp) = no_redirect.get(url.clone()).send().await {
                let location = resp.headers().get("location").and_then(|v| v.to_str().ok());
                let findings =
                    detectors::detect_open_redirect(&state.target, REDIRECT_PROBE_HOST, location);
                if !findings.is_empty() {
                    for finding in findings {
                        state.add_finding(finding);
                    }
                    break; // one confirmed open redirect is enough
                }
            }
        }
        Ok(())
    }

    /// Probes a short list of sensitive paths. Flags a 200 whose body looks
    /// like the real artifact, guarding against SPA catch-all routes that
    /// return 200 + HTML for everything.
    async fn check_sensitive_paths(&self, state: &mut EngagementState) -> anyhow::Result<()> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        for (path, label) in SENSITIVE_PATHS {
            let url = match parsed.url.join(path) {
                Ok(url) => url,
                Err(_) => continue,
            };
            if let Ok(resp) = self.http.get(url.clone()).send().await {
                if !resp.status().is_success() {
                    continue;
                }
                let body = resp.text().await.unwrap_or_default();
                // A SPA catch-all usually returns an HTML document; real
                // config/secret files do not start with "<".
                let looks_like_html = body.trim_start().starts_with('<');
                if !body.is_empty() && !looks_like_html {
                    state.add_finding(Finding::new(
                        state.target.clone(),
                        Category::SensitiveDataExposure,
                        Severity::High,
                        format!("Exposed {label}"),
                        format!("'{path}' is publicly readable and returned non-HTML content."),
                        vec![format!("GET {url}")],
                    )
                    .with_remediation(
                        "Remove the file from the web root or block it at the server; rotate any \
                         secrets it contained.",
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
                    )
                    .with_cvss(9.8)
                    .with_remediation(
                        "Remove or rotate default/seed accounts and enforce a strong password policy.",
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
        if !state.recon.http_reachable {
            info!("target not HTTP-reachable; skipping vuln checks");
            return Ok(AgentOutcome::Continue);
        }

        if self.should_run(state, "passive").await {
            self.run_passive(state).await?;
        }
        if self.should_run(state, "reflected-xss").await {
            self.check_reflected_xss(state).await?;
        }
        if self.should_run(state, "cors").await {
            self.check_cors(state).await?;
        }
        if self.should_run(state, "open-redirect").await {
            self.check_open_redirect(state).await?;
        }
        if self.should_run(state, "sensitive-paths").await {
            self.check_sensitive_paths(state).await?;
        }
        if self.should_run(state, "default-creds").await {
            self.check_default_creds(state).await?;
        }

        info!(findings = state.findings.len(), "vulnscan complete");
        Ok(AgentOutcome::Continue)
    }
}
