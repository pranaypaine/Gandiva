use serde::{Deserialize, Serialize};

use crate::state::EngagementState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Target,
    Recon,
    Finding,
    Confirmed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
}

/// The full attack path, built strictly from steps that actually executed —
/// no fabricated cross-target pivot edges. A pentesting tool's attack graph
/// must only encode evidence-backed claims.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttackGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

fn target_node_id(target: &str) -> String {
    format!("target:{target}")
}

fn recon_node_id(target: &str) -> String {
    format!("recon:{target}")
}

fn finding_node_id(id: &uuid::Uuid) -> String {
    format!("finding:{id}")
}

fn confirmed_node_id(id: &uuid::Uuid) -> String {
    format!("confirmed:{id}")
}

/// Builds the attack graph for a set of engagement states. Every state
/// contributes a Target -> Recon edge (recon always runs first), then a
/// Recon -> Finding edge per finding, and a Finding -> Confirmed edge only
/// for findings the exploit agent actually upgraded (title contains
/// "Confirmed", matching the heuristic in `agents::exploit`).
pub fn build_attack_graph(states: &[EngagementState]) -> AttackGraph {
    let mut graph = AttackGraph::default();

    for state in states {
        let target_id = target_node_id(&state.target);
        let recon_id = recon_node_id(&state.target);

        graph.nodes.push(GraphNode {
            id: target_id.clone(),
            label: state.target.clone(),
            kind: NodeKind::Target,
            target: state.target.clone(),
        });
        graph.nodes.push(GraphNode {
            id: recon_id.clone(),
            label: format!("Recon ({} open port(s))", state.recon.open_ports.len()),
            kind: NodeKind::Recon,
            target: state.target.clone(),
        });
        graph.edges.push(GraphEdge {
            from: target_id.clone(),
            to: recon_id.clone(),
        });

        for finding in &state.findings {
            let finding_id = finding_node_id(&finding.id);
            graph.nodes.push(GraphNode {
                id: finding_id.clone(),
                label: finding.title.clone(),
                kind: NodeKind::Finding,
                target: state.target.clone(),
            });
            graph.edges.push(GraphEdge {
                from: recon_id.clone(),
                to: finding_id.clone(),
            });

            if finding.title.contains("Confirmed") {
                let confirmed_id = confirmed_node_id(&finding.id);
                graph.nodes.push(GraphNode {
                    id: confirmed_id.clone(),
                    label: "Confirmed exploitable".to_string(),
                    kind: NodeKind::Confirmed,
                    target: state.target.clone(),
                });
                graph.edges.push(GraphEdge {
                    from: finding_id,
                    to: confirmed_id,
                });
            }
        }
    }

    graph
}

impl AttackGraph {
    /// Renders the graph as a Mermaid flowchart for embedding in the
    /// Markdown report. Mermaid node ids must be sanitized; display labels
    /// are kept separately and quote-escaped.
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("```mermaid\nflowchart TD\n");
        let mermaid_id = |raw: &str| -> String {
            raw.chars()
                .map(|c| if c.is_alphanumeric() { c } else { '_' })
                .collect()
        };

        for node in &self.nodes {
            let label = node.label.replace('"', "'");
            out.push_str(&format!("    {}[\"{}\"]\n", mermaid_id(&node.id), label));
        }
        for edge in &self.edges {
            out.push_str(&format!(
                "    {} --> {}\n",
                mermaid_id(&edge.from),
                mermaid_id(&edge.to)
            ));
        }
        out.push_str("```\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Category, Finding, Severity};
    use crate::scope::Scope;

    #[test]
    fn builds_target_recon_edge_even_without_findings() {
        let state = EngagementState::new("http://localhost:3000", Scope::parse("localhost"));
        let graph = build_attack_graph(&[state]);
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.edges.len(), 1);
    }

    #[test]
    fn unconfirmed_finding_has_no_confirmed_node() {
        let mut state = EngagementState::new("http://localhost:3000", Scope::parse("localhost"));
        state.add_finding(Finding::new(
            "http://localhost:3000",
            Category::Xss,
            Severity::Medium,
            "Reflected XSS (unconfirmed)",
            "evidence",
            vec![],
        ));
        let graph = build_attack_graph(&[state]);
        assert!(graph.nodes.iter().all(|n| n.kind != NodeKind::Confirmed));
    }

    #[test]
    fn confirmed_finding_gets_confirmed_node_and_edge() {
        let mut state = EngagementState::new("http://localhost:3000", Scope::parse("localhost"));
        state.add_finding(Finding::new(
            "http://localhost:3000",
            Category::Xss,
            Severity::Critical,
            "Confirmed reflected XSS (exploitable)",
            "evidence",
            vec![],
        ));
        let graph = build_attack_graph(&[state]);
        assert!(graph.nodes.iter().any(|n| n.kind == NodeKind::Confirmed));
        assert_eq!(graph.nodes.len(), 4); // target, recon, finding, confirmed
        assert_eq!(graph.edges.len(), 3);
    }
}
