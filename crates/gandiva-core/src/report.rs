use crate::finding::{Finding, Severity};
use crate::graph::AttackGraph;

const SEVERITY_ORDER: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

/// CSS class for severity-coded badges, shared by any HTML renderer.
pub fn severity_css_class(s: Severity) -> &'static str {
    match s {
        Severity::Info => "sev-info",
        Severity::Low => "sev-low",
        Severity::Medium => "sev-medium",
        Severity::High => "sev-high",
        Severity::Critical => "sev-critical",
    }
}

/// Counts findings per severity, ordered Critical -> Info, omitting zero
/// counts. Shared by `render_markdown`'s executive summary table and the
/// web dashboard's HTML report view so the two renderers never drift.
pub fn severity_counts(findings: &[Finding]) -> Vec<(Severity, usize)> {
    SEVERITY_ORDER
        .into_iter()
        .map(|sev| (sev, findings.iter().filter(|f| f.severity == sev).count()))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// Renders findings into a Markdown report with an executive summary and a
/// technical section (reproduction steps per finding). When `graph` is
/// provided, an "## Attack Path" section with a Mermaid flowchart is
/// appended.
pub fn render_markdown(findings: &[Finding], graph: Option<&AttackGraph>) -> String {
    let mut out = String::new();
    out.push_str("# Gandiva Engagement Report\n\n");

    out.push_str("## Executive Summary\n\n");
    if findings.is_empty() {
        out.push_str("No findings were confirmed during this engagement.\n\n");
    } else {
        out.push_str(&format!(
            "{} finding(s) were identified across the assessed target.\n\n",
            findings.len()
        ));
        out.push_str("| Severity | Count |\n|---|---|\n");
        for (sev, count) in severity_counts(findings) {
            out.push_str(&format!("| {} | {} |\n", severity_label(sev), count));
        }
        out.push('\n');
    }

    out.push_str("## Technical Findings\n\n");
    for finding in findings {
        out.push_str(&format!(
            "### {} [{}]\n\n",
            finding.title,
            severity_label(finding.severity)
        ));
        out.push_str(&format!("- **Target:** {}\n", finding.target));
        out.push_str(&format!("- **Category:** {:?}\n", finding.category));
        out.push_str(&format!("- **Discovered:** {}\n", finding.discovered_at));
        out.push_str(&format!("- **Evidence:** {}\n", finding.evidence));
        out.push_str("- **Reproduction:**\n");
        for step in &finding.reproduction {
            out.push_str(&format!("  1. {step}\n"));
        }
        out.push('\n');
    }

    if let Some(graph) = graph {
        out.push_str("## Attack Path\n\n");
        out.push_str(&graph.to_mermaid());
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Category;

    #[test]
    fn renders_empty_report() {
        let md = render_markdown(&[], None);
        assert!(md.contains("No findings were confirmed"));
        assert!(!md.contains("Attack Path"));
    }

    #[test]
    fn renders_finding_details() {
        let finding = Finding::new(
            "http://localhost:3000",
            Category::Xss,
            Severity::High,
            "Confirmed reflected XSS",
            "script tag reflected unescaped",
            vec!["GET /?q=<script>".to_string()],
        );
        let md = render_markdown(&[finding], None);
        assert!(md.contains("Confirmed reflected XSS"));
        assert!(md.contains("High"));
        assert!(md.contains("GET /?q=<script>"));
    }

    #[test]
    fn renders_attack_path_section_when_graph_provided() {
        let graph = AttackGraph::default();
        let md = render_markdown(&[], Some(&graph));
        assert!(md.contains("## Attack Path"));
        assert!(md.contains("```mermaid"));
    }

    #[test]
    fn severity_counts_orders_critical_first_and_skips_zero() {
        let findings = vec![
            Finding::new("t", Category::Xss, Severity::Low, "a", "e", vec![]),
            Finding::new("t", Category::Xss, Severity::Critical, "b", "e", vec![]),
            Finding::new("t", Category::Xss, Severity::Critical, "c", "e", vec![]),
        ];
        let counts = severity_counts(&findings);
        assert_eq!(counts, vec![(Severity::Critical, 2), (Severity::Low, 1)]);
    }

    #[test]
    fn severity_css_class_is_distinct_per_severity() {
        let classes: std::collections::HashSet<_> = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ]
        .into_iter()
        .map(severity_css_class)
        .collect();
        assert_eq!(classes.len(), 5);
    }
}
