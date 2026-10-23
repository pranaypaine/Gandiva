use std::path::PathBuf;
use std::sync::Arc;

use gandiva_model::ModelBackend;

use crate::agent::Agent;
use crate::agents::{ExploitAgent, ReconAgent, ReportAgent, VulnScanAgent};

/// Builds the standard recon -> vulnscan -> exploit -> report pipeline.
/// Factored out so the CLI's single-target path and `campaign::run_campaign`
/// build pipelines identically.
pub fn build_pipeline(
    model: Arc<dyn ModelBackend>,
    findings_path: PathBuf,
    report_path: PathBuf,
) -> Vec<Box<dyn Agent>> {
    vec![
        Box::new(ReconAgent::new()),
        Box::new(VulnScanAgent::new(model)),
        Box::new(ExploitAgent::new()),
        Box::new(ReportAgent::new(findings_path, report_path)),
    ]
}
