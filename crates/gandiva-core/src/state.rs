use std::collections::HashMap;

use crate::finding::Finding;
use crate::scope::Scope;

#[derive(Debug, Clone, Default)]
pub struct ReconData {
    pub open_ports: Vec<u16>,
    pub http_headers: HashMap<String, String>,
    pub server_banner: Option<String>,
    /// Whether the HTTP fingerprint request actually got a response. Checks
    /// that depend on response headers must gate on this — an empty
    /// `http_headers` map is otherwise indistinguishable from "host
    /// unreachable", which would otherwise fabricate findings against dead
    /// hosts (the common case once targets can be expanded from a CIDR
    /// block).
    pub http_reachable: bool,
}

/// Mutable state threaded through the agent pipeline. Each agent reads what
/// prior agents discovered and appends its own results.
#[derive(Debug, Clone)]
pub struct EngagementState {
    pub target: String,
    pub scope: Scope,
    pub recon: ReconData,
    pub findings: Vec<Finding>,
}

impl EngagementState {
    pub fn new(target: impl Into<String>, scope: Scope) -> Self {
        EngagementState {
            target: target.into(),
            scope,
            recon: ReconData::default(),
            findings: Vec::new(),
        }
    }

    pub fn add_finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }
}
