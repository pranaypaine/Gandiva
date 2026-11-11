pub mod agent;
pub mod agents;
pub mod campaign;
pub mod detectors;
pub mod guard;
pub mod http;
pub mod orchestrator;
pub mod pipeline;
pub mod target;

pub use agent::{Agent, AgentOutcome};
pub use campaign::{run_campaign, CampaignConfig, TargetResult};
pub use guard::enforce_scope;
pub use orchestrator::Orchestrator;
pub use pipeline::build_pipeline;
pub use target::{parse_target, ParsedTarget};
