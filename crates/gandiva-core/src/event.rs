use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::finding::Finding;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum EventKind {
    AgentStarted {
        agent: String,
    },
    AgentFinished {
        agent: String,
        findings_so_far: usize,
    },
    FindingAdded {
        finding: Finding,
    },
    TargetCompleted,
    TargetFailed {
        reason: String,
    },
}

/// A single progress update emitted while a campaign runs, broadcast to any
/// dashboard clients subscribed via SSE. The orchestrator emits these around
/// agent steps — agents themselves stay unaware of streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngagementEvent {
    pub campaign_id: Uuid,
    pub target: String,
    pub kind: EventKind,
}
