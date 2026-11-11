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

/// Overall business risk rating for the executive report, derived from the
/// most severe confirmed finding.
pub fn overall_risk_rating(findings: &[Finding]) -> &'static str {
    let worst = findings.iter().map(|f| f.severity).max_by_key(|s| match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    });
    match worst {
        Some(Severity::Critical) => "Critical",
        Some(Severity::High) => "High",
        Some(Severity::Medium) => "Moderate",
        Some(Severity::Low) => "Low",
        _ => "Minimal",
    }
}

/// Business-language **Executive** report: overall risk rating, severity
/// breakdown, affected areas, and strategic recommendations — no payloads or
/// reproduction steps. The counterpart to [`render_technical_markdown`].
pub fn render_executive_markdown(findings: &[Finding]) -> String {
    let mut out = String::new();
    out.push_str("# Gandiva Executive Report\n\n");
    out.push_str(&format!(
        "**Overall risk rating:** {}\n\n",
        overall_risk_rating(findings)
    ));

    if findings.is_empty() {
        out.push_str(
            "No exploitable exposures were confirmed during this engagement. The assessed \
             surface held up to the automated checks performed.\n",
        );
        return out;
    }

    out.push_str("## Summary of exposure\n\n");
    out.push_str(&format!(
        "Gandiva confirmed {} issue(s) across the assessed surface. The breakdown by \
         business risk is below.\n\n",
        findings.len()
    ));
    out.push_str("| Severity | Count |\n|---|---|\n");
    for (sev, count) in severity_counts(findings) {
        out.push_str(&format!("| {} | {} |\n", severity_label(sev), count));
    }
    out.push('\n');

    out.push_str("## Affected areas\n\n");
    let mut categories: Vec<String> = findings
        .iter()
        .map(|f| format!("{:?}", f.category))
        .collect();
    categories.sort();
    categories.dedup();
    for category in categories {
        out.push_str(&format!("- {category}\n"));
    }
    out.push('\n');

    out.push_str("## Strategic recommendations\n\n");
    if findings.iter().any(|f| f.severity == Severity::Critical) {
        out.push_str(
            "1. Treat the Critical finding(s) as an active incident — remediate before the \
             next release.\n",
        );
    }
    out.push_str(
        "2. Prioritize remediation by the CVSS scores in the technical report.\n\
         3. Re-run Gandiva after fixes to verify the exposures are closed.\n",
    );
    out
}

/// Full **Technical** report: executive summary table plus per-finding
/// evidence, CVSS/CVE, reproduction, and remediation. Alias kept as
/// [`render_markdown`] for existing callers.
pub fn render_technical_markdown(findings: &[Finding], graph: Option<&AttackGraph>) -> String {
    render_markdown(findings, graph)
}

/// Exports findings as CSV (RFC-4180 quoting) for import into trackers or
/// spreadsheets. Columns: id, target, severity, cvss, category, cve, title,
/// evidence.
pub fn findings_to_csv(findings: &[Finding]) -> String {
    fn field(s: &str) -> String {
        if s.contains(['"', ',', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    }

    let mut out = String::from("id,target,severity,cvss,category,cve,title,evidence\n");
    for f in findings {
        let row = [
            f.id.to_string(),
            f.target.clone(),
            severity_label(f.severity).to_string(),
            format!("{:.1}", f.cvss_score()),
            format!("{:?}", f.category),
            f.cve.join(" "),
            f.title.clone(),
            f.evidence.clone(),
        ];
        let line: Vec<String> = row.iter().map(|c| field(c)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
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
        out.push_str(&format!("- **CVSS:** {:.1}\n", finding.cvss_score()));
        if !finding.cve.is_empty() {
            out.push_str(&format!("- **CVE:** {}\n", finding.cve.join(", ")));
        }
        out.push_str(&format!("- **Discovered:** {}\n", finding.discovered_at));
        out.push_str(&format!("- **Evidence:** {}\n", finding.evidence));
        out.push_str("- **Reproduction:**\n");
        for step in &finding.reproduction {
            out.push_str(&format!("  1. {step}\n"));
        }
        if let Some(remediation) = &finding.remediation {
            out.push_str(&format!("- **Remediation:** {remediation}\n"));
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
    fn executive_report_has_risk_rating_and_no_payloads() {
        let finding = Finding::new(
            "http://localhost:3000",
            Category::Xss,
            Severity::Critical,
            "Confirmed reflected XSS",
            "script reflected",
            vec!["GET /?q=<script>payload</script>".to_string()],
        );
        let md = render_executive_markdown(&[finding]);
        assert!(md.contains("Gandiva Executive Report"));
        assert!(md.contains("**Overall risk rating:** Critical"));
        // Executive tier must not leak reproduction payloads.
        assert!(!md.contains("<script>payload"));
    }

    #[test]
    fn executive_report_minimal_rating_when_empty() {
        let md = render_executive_markdown(&[]);
        assert!(md.contains("**Overall risk rating:** Minimal"));
        assert!(md.contains("No exploitable exposures"));
    }

    #[test]
    fn overall_risk_rating_tracks_worst_finding() {
        let findings = vec![
            Finding::new("t", Category::Xss, Severity::Low, "a", "e", vec![]),
            Finding::new("t", Category::Xss, Severity::High, "b", "e", vec![]),
        ];
        assert_eq!(overall_risk_rating(&findings), "High");
    }

    #[test]
    fn technical_report_includes_cvss_cve_and_remediation() {
        let finding = Finding::new(
            "http://localhost:3000",
            Category::BrokenAuthentication,
            Severity::Critical,
            "Default credentials accepted",
            "login succeeded",
            vec!["POST /login".to_string()],
        )
        .with_cvss(9.8)
        .with_cve(["CVE-2020-0001"])
        .with_remediation("Rotate and enforce strong credentials.");
        let md = render_technical_markdown(&[finding], None);
        assert!(md.contains("**CVSS:** 9.8"));
        assert!(md.contains("CVE-2020-0001"));
        assert!(md.contains("Rotate and enforce strong credentials."));
    }

    #[test]
    fn cvss_falls_back_to_severity_baseline() {
        let finding = Finding::new("t", Category::Xss, Severity::High, "a", "e", vec![]);
        assert_eq!(finding.cvss_score(), Severity::High.cvss_baseline());
    }

    #[test]
    fn csv_export_quotes_fields_with_commas() {
        let finding = Finding::new(
            "http://localhost:3000",
            Category::Xss,
            Severity::Medium,
            "Reflected, dangerous input",
            "evidence with \"quotes\"",
            vec![],
        );
        let csv = findings_to_csv(&[finding]);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "id,target,severity,cvss,category,cve,title,evidence"
        );
        assert!(lines[1].contains("\"Reflected, dangerous input\""));
        assert!(lines[1].contains("\"evidence with \"\"quotes\"\"\""));
        assert!(lines[1].contains("5.4"));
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
