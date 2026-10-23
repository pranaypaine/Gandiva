use std::fs;
use std::path::PathBuf;

use async_trait::async_trait;
use gandiva_core::{build_attack_graph, render_markdown, EngagementState, FindingsStore};
use tracing::info;

use crate::agent::{Agent, AgentOutcome};

/// Persists findings to the findings store and renders them into a Markdown
/// report (executive summary + technical detail + a per-target attack-path
/// section). The campaign-level aggregate report/graph across all targets is
/// built separately by the caller (see `gandiva-agent::campaign`).
pub struct ReportAgent {
    findings_path: PathBuf,
    report_path: PathBuf,
}

impl ReportAgent {
    pub fn new(findings_path: PathBuf, report_path: PathBuf) -> Self {
        ReportAgent {
            findings_path,
            report_path,
        }
    }
}

#[async_trait]
impl Agent for ReportAgent {
    fn name(&self) -> &'static str {
        "report"
    }

    async fn step(&mut self, state: &mut EngagementState) -> anyhow::Result<AgentOutcome> {
        let mut store = FindingsStore::load_or_create(&self.findings_path)?;
        for finding in &state.findings {
            store.add(finding.clone());
        }
        store.save()?;

        let graph = build_attack_graph(std::slice::from_ref(state));
        let markdown = render_markdown(store.all(), Some(&graph));
        if let Some(parent) = self.report_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.report_path, markdown)?;

        info!(
            findings_path = %self.findings_path.display(),
            report_path = %self.report_path.display(),
            "report written"
        );

        Ok(AgentOutcome::Continue)
    }
}
