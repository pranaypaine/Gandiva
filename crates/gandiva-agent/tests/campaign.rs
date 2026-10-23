//! End-to-end test of `run_campaign` against a mix of a real reachable
//! target and a deliberately-unreachable one, proving bounded-parallel
//! multi-target scanning handles success and failure independently.
//!
//! Requires the Juice Shop container from `docker/docker-compose.yml`:
//!   docker compose -f docker/docker-compose.yml up -d
//! Then run with:
//!   cargo test -p gandiva-agent --test campaign -- --ignored

use std::sync::Arc;

use gandiva_agent::{run_campaign, CampaignConfig};
use gandiva_core::{build_attack_graph, Scope};
use gandiva_model::{ModelBackend, StubModelBackend};

#[tokio::test]
#[ignore = "requires the Juice Shop container on 127.0.0.1:3000"]
async fn campaign_handles_mixed_success_and_failure_across_targets() {
    let dir = std::env::temp_dir().join(format!("gandiva-campaign-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let scope = Scope::parse("127.0.0.1,localhost");
    let model: Arc<dyn ModelBackend> = Arc::new(StubModelBackend::with_responses(vec!["run"]));
    let config = CampaignConfig {
        scope,
        max_concurrency: 2,
        max_hosts: 254,
    };

    let results = run_campaign(
        "127.0.0.1:3000,127.0.0.1:9999",
        config,
        model,
        dir.clone(),
        None,
    )
    .await
    .expect("campaign should complete even when one target fails");

    assert_eq!(results.len(), 2, "both targets should produce a result");

    let with_findings = results.iter().find(|r| !r.state.findings.is_empty());
    assert!(
        with_findings.is_some(),
        "the reachable target should have produced at least one finding"
    );

    let states: Vec<_> = results.iter().map(|r| r.state.clone()).collect();
    let graph = build_attack_graph(&states);
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.kind == gandiva_core::NodeKind::Finding),
        "aggregated graph should contain at least one finding node"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn campaign_rejects_oversized_cidr_before_any_network_action() {
    let scope = Scope::parse("127.0.0.1");
    let model: Arc<dyn ModelBackend> = Arc::new(StubModelBackend::with_responses(vec!["run"]));
    let config = CampaignConfig {
        scope,
        max_concurrency: 5,
        max_hosts: 254,
    };

    let dir = std::env::temp_dir().join(format!("gandiva-campaign-cap-{}", uuid::Uuid::new_v4()));
    let result = run_campaign("10.0.0.0/8", config, model, dir, None).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("safety cap"));
}
