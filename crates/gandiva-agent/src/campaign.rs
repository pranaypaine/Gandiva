use std::path::PathBuf;
use std::sync::Arc;

use gandiva_core::{expand_targets, EngagementEvent, EngagementState, Scope};
use gandiva_model::ModelBackend;
use tokio::sync::{broadcast, Semaphore};
use tokio::task::JoinSet;
use tracing::warn;
use uuid::Uuid;

use crate::orchestrator::Orchestrator;
use crate::pipeline::build_pipeline;

pub struct CampaignConfig {
    pub scope: Scope,
    pub max_concurrency: usize,
    pub max_hosts: usize,
}

/// The outcome of running the pipeline against one target. `error` is set
/// when the pipeline stopped early (most commonly a scope violation) — the
/// caller (CLI, web dashboard) must surface this rather than silently
/// presenting an empty findings list as "nothing found".
#[derive(Debug)]
pub struct TargetResult {
    pub state: EngagementState,
    pub error: Option<String>,
}

fn slugify(target: &str) -> String {
    target
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect()
}

/// Expands `targets_spec` (comma-separated hosts/URLs/CIDR blocks, see
/// `gandiva_core::expand_targets`) and runs one pipeline per target,
/// bounded to `config.max_concurrency` running at once. Each target writes
/// its own `findings.json`/`report.md` under `reports_root/<slug>/`. This is
/// the single code path for "scan N targets" — the CLI and the web
/// dashboard both call this.
pub async fn run_campaign(
    targets_spec: &str,
    config: CampaignConfig,
    model: Arc<dyn ModelBackend>,
    reports_root: PathBuf,
    events: Option<(Uuid, broadcast::Sender<EngagementEvent>)>,
) -> anyhow::Result<Vec<TargetResult>> {
    let targets = expand_targets(targets_spec, config.max_hosts)?;
    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.max(1)));
    let scope = Arc::new(config.scope);

    let mut join_set = JoinSet::new();
    for target in targets {
        let semaphore = semaphore.clone();
        let scope = scope.clone();
        let model = model.clone();
        let reports_root = reports_root.clone();
        let events = events.clone();

        join_set.spawn(async move {
            let _permit = semaphore
                .acquire()
                .await
                .expect("campaign semaphore should not be closed mid-run");

            let slug = slugify(&target);
            let findings_path = reports_root.join(&slug).join("findings.json");
            let report_path = reports_root.join(&slug).join("report.md");

            let mut state = EngagementState::new(target.clone(), (*scope).clone());
            let agents = build_pipeline(model, findings_path, report_path);
            let mut orchestrator = Orchestrator::new(agents);
            if let Some((campaign_id, sender)) = events {
                orchestrator = orchestrator.with_events(campaign_id, sender);
            }

            let result = orchestrator.run(&mut state).await;
            (state, result)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        let (state, result) = joined?;
        let error = result.err().map(|err| {
            warn!(target = %state.target, error = %err, "target failed");
            err.to_string()
        });
        results.push(TargetResult { state, error });
    }

    Ok(results)
}
