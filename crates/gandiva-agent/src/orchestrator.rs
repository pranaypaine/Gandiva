use gandiva_core::{EngagementEvent, EngagementState, EventKind};
use tokio::sync::broadcast;
use tracing::info;
use uuid::Uuid;

use crate::agent::{Agent, AgentOutcome};

type EventSink = Option<(Uuid, broadcast::Sender<EngagementEvent>)>;

fn emit(events: &EventSink, target: &str, kind: EventKind) {
    if let Some((campaign_id, sender)) = events {
        let _ = sender.send(EngagementEvent {
            campaign_id: *campaign_id,
            target: target.to_string(),
            kind,
        });
    }
}

/// Sequential pipeline driver: runs each agent in order over shared
/// `EngagementState`. Not the full planner from Product.md's architecture
/// diagram — that's a later milestone.
pub struct Orchestrator {
    agents: Vec<Box<dyn Agent>>,
    events: EventSink,
}

impl Orchestrator {
    pub fn new(agents: Vec<Box<dyn Agent>>) -> Self {
        Orchestrator {
            agents,
            events: None,
        }
    }

    /// Attaches a broadcast sender so progress is streamed as
    /// `EngagementEvent`s (for the web dashboard's SSE feed) in addition to
    /// the existing `tracing` logs. The four built-in agents are unaware of
    /// this — events are emitted here, wrapping their calls.
    pub fn with_events(
        mut self,
        campaign_id: Uuid,
        sender: broadcast::Sender<EngagementEvent>,
    ) -> Self {
        self.events = Some((campaign_id, sender));
        self
    }

    pub async fn run(&mut self, state: &mut EngagementState) -> anyhow::Result<()> {
        let target = state.target.clone();
        let Orchestrator { agents, events } = self;

        for agent in agents.iter_mut() {
            let name = agent.name();
            info!(agent = name, "agent starting");
            emit(
                events,
                &target,
                EventKind::AgentStarted {
                    agent: name.to_string(),
                },
            );

            let before = state.findings.len();
            let outcome = match agent.step(state).await {
                Ok(outcome) => outcome,
                Err(err) => {
                    emit(
                        events,
                        &target,
                        EventKind::TargetFailed {
                            reason: err.to_string(),
                        },
                    );
                    return Err(err);
                }
            };

            for finding in state.findings[before..].iter() {
                emit(
                    events,
                    &target,
                    EventKind::FindingAdded {
                        finding: finding.clone(),
                    },
                );
            }

            info!(
                agent = name,
                findings_so_far = state.findings.len(),
                "agent finished"
            );
            emit(
                events,
                &target,
                EventKind::AgentFinished {
                    agent: name.to_string(),
                    findings_so_far: state.findings.len(),
                },
            );

            if outcome == AgentOutcome::Stop {
                info!(agent = name, "pipeline stopped early");
                break;
            }
        }

        emit(events, &target, EventKind::TargetCompleted);
        Ok(())
    }
}
