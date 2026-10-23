use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use gandiva_core::EngagementState;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info};

use crate::agent::{Agent, AgentOutcome};
use crate::guard::enforce_scope;
use crate::http::http_client;
use crate::target::parse_target;

const CANDIDATE_PORTS: &[u16] = &[21, 22, 80, 443, 3000, 8080, 8443];
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

/// Real TCP connect scan over a small port list plus an HTTP banner/header
/// fingerprint against the target.
pub struct ReconAgent {
    http: reqwest::Client,
}

impl ReconAgent {
    pub fn new() -> Self {
        ReconAgent {
            http: http_client(),
        }
    }
}

impl Default for ReconAgent {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Agent for ReconAgent {
    fn name(&self) -> &'static str {
        "recon"
    }

    async fn step(&mut self, state: &mut EngagementState) -> anyhow::Result<AgentOutcome> {
        let parsed = parse_target(&state.target)?;
        enforce_scope(&state.scope, &parsed.host_for_scope())?;

        let mut open_ports = Vec::new();
        for &port in CANDIDATE_PORTS {
            let addr = format!("{}:{}", parsed.host, port);
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr)).await {
                Ok(Ok(_)) => {
                    debug!(port, "port open");
                    open_ports.push(port);
                }
                _ => debug!(port, "port closed or filtered"),
            }
        }

        let mut headers = HashMap::new();
        let mut server_banner = None;
        let mut http_reachable = false;
        if let Ok(resp) = self.http.get(parsed.url.clone()).send().await {
            http_reachable = true;
            for (name, value) in resp.headers() {
                if let Ok(v) = value.to_str() {
                    headers.insert(name.as_str().to_ascii_lowercase(), v.to_string());
                }
            }
            server_banner = headers.get("server").cloned();
        }

        info!(
            open_ports = ?open_ports,
            server_banner = ?server_banner,
            http_reachable,
            "recon complete"
        );

        state.recon.open_ports = open_ports;
        state.recon.http_headers = headers;
        state.recon.server_banner = server_banner;
        state.recon.http_reachable = http_reachable;

        Ok(AgentOutcome::Continue)
    }
}
