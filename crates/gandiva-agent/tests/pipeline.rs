//! End-to-end test of the recon -> vulnscan -> exploit -> report pipeline
//! against a real local target.
//!
//! Requires the Juice Shop container from `docker/docker-compose.yml`:
//!   docker compose -f docker/docker-compose.yml up -d
//! Then run with:
//!   cargo test -p gandiva-agent --test pipeline -- --ignored

use std::sync::Arc;

use gandiva_agent::agents::{ExploitAgent, ReconAgent, ReportAgent, VulnScanAgent};
use gandiva_agent::{Agent, Orchestrator};
use gandiva_core::{EngagementState, Scope};
use gandiva_model::{ModelBackend, StubModelBackend};

#[tokio::test]
#[ignore = "requires the Juice Shop container on 127.0.0.1:3000"]
async fn pipeline_finds_and_reports_against_live_target() {
    let dir = std::env::temp_dir().join(format!("gandiva-pipeline-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let findings_path = dir.join("findings.json");
    let report_path = dir.join("report.md");

    let scope = Scope::parse("127.0.0.1,localhost");
    let mut state = EngagementState::new("http://127.0.0.1:3000", scope);

    let model: Arc<dyn ModelBackend> = Arc::new(StubModelBackend::with_responses(vec!["run"]));
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(ReconAgent::new()),
        Box::new(VulnScanAgent::new(model)),
        Box::new(ExploitAgent::new()),
        Box::new(ReportAgent::new(findings_path.clone(), report_path.clone())),
    ];

    let mut orchestrator = Orchestrator::new(agents);
    orchestrator
        .run(&mut state)
        .await
        .expect("pipeline should run end-to-end");

    assert!(
        !state.findings.is_empty(),
        "expected at least one finding against the Juice Shop target"
    );
    assert!(report_path.exists(), "report.md should have been written");

    let report = std::fs::read_to_string(&report_path).unwrap();
    assert!(report.contains("# Gandiva Engagement Report"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn pipeline_blocks_out_of_scope_target() {
    let scope = Scope::parse("127.0.0.1,localhost");
    let mut state = EngagementState::new("http://example.com", scope);

    let model: Arc<dyn ModelBackend> = Arc::new(StubModelBackend::with_responses(vec!["run"]));
    let report_dir =
        std::env::temp_dir().join(format!("gandiva-oos-test-{}", uuid::Uuid::new_v4()));
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(ReconAgent::new()),
        Box::new(VulnScanAgent::new(model)),
        Box::new(ExploitAgent::new()),
        Box::new(ReportAgent::new(
            report_dir.join("findings.json"),
            report_dir.join("report.md"),
        )),
    ];

    let mut orchestrator = Orchestrator::new(agents);
    let result = orchestrator.run(&mut state).await;

    assert!(result.is_err(), "out-of-scope target must be rejected");
    assert!(state.findings.is_empty());
}
