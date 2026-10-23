use async_trait::async_trait;
use gandiva_core::EngagementState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentOutcome {
    Continue,
    Stop,
}

#[async_trait]
pub trait Agent: Send + Sync {
    fn name(&self) -> &'static str;

    /// Reads what prior agents discovered from `state` and appends its own
    /// results. Any network action inside `step` must be checked against
    /// `state.scope` via `guard::enforce_scope` first.
    async fn step(&mut self, state: &mut EngagementState) -> anyhow::Result<AgentOutcome>;
}
