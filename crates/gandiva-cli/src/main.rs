use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use gandiva_agent::{run_campaign, CampaignConfig};
use gandiva_core::{
    build_attack_graph, findings_to_csv, render_executive_markdown, render_markdown, FindingsStore,
    Scope,
};
use gandiva_model::{ClaudeModelBackend, ModelBackend, StubModelBackend};
use tracing::info;

#[derive(Parser)]
#[command(
    name = "gandiva",
    about = "Gandiva — AI agent-driven penetration testing"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the recon -> vulnscan -> exploit -> report pipeline against one or
    /// more targets (comma-separated hosts/URLs, CIDR blocks allowed).
    Engage {
        #[arg(long)]
        target: String,
        #[arg(long)]
        scope: String,
        /// Root directory for per-target findings.json/report.md.
        #[arg(long, default_value = "./reports")]
        reports_root: PathBuf,
        /// Aggregate findings store across all targets in this engagement.
        #[arg(long, default_value = "./reports/findings.json")]
        findings_path: PathBuf,
        /// Aggregate Markdown report (with attack-path graph) across all targets.
        #[arg(long, default_value = "./reports/report.md")]
        report_path: PathBuf,
        /// How many targets to scan concurrently.
        #[arg(long, default_value_t = 5)]
        max_concurrency: usize,
        /// Safety cap on total expanded targets (e.g. from a CIDR block).
        #[arg(long, default_value_t = 254)]
        max_hosts: usize,
    },
    /// Report-related commands.
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    /// Launch the web dashboard.
    Serve {
        /// Binds to localhost by default — this is a pentesting tool's
        /// control plane, not something to expose publicly.
        #[arg(long, default_value = "127.0.0.1:8080")]
        addr: SocketAddr,
    },
}

#[derive(Subcommand)]
enum ReportCommand {
    /// Re-render the Markdown report from the persisted findings store.
    Generate {
        #[arg(long, default_value = "./reports/findings.json")]
        findings_path: PathBuf,
        #[arg(long, default_value = "./reports")]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Engage {
            target,
            scope,
            reports_root,
            findings_path,
            report_path,
            max_concurrency,
            max_hosts,
        } => {
            engage(
                target,
                scope,
                reports_root,
                findings_path,
                report_path,
                max_concurrency,
                max_hosts,
            )
            .await
        }
        Command::Report { command } => match command {
            ReportCommand::Generate {
                findings_path,
                output,
            } => report_generate(findings_path, output),
        },
        Command::Serve { addr } => gandiva_web::serve(addr).await,
    }
}

async fn engage(
    target: String,
    scope_spec: String,
    reports_root: PathBuf,
    findings_path: PathBuf,
    report_path: PathBuf,
    max_concurrency: usize,
    max_hosts: usize,
) -> anyhow::Result<()> {
    let scope = Scope::parse(&scope_spec);
    let model: Arc<dyn ModelBackend> = match ClaudeModelBackend::from_env() {
        Some(backend) => {
            info!("using live Claude model backend for decisioning");
            Arc::new(backend)
        }
        None => {
            info!("ANTHROPIC_API_KEY not set; using deterministic stub backend");
            Arc::new(StubModelBackend::with_responses(vec!["run"]))
        }
    };
    let config = CampaignConfig {
        scope,
        max_concurrency,
        max_hosts,
    };

    let results = run_campaign(&target, config, model, reports_root, None).await?;

    let mut store = FindingsStore::load_or_create(&findings_path)?;
    let mut total_findings = 0;
    let mut failures = Vec::new();
    for result in &results {
        total_findings += result.state.findings.len();
        for finding in &result.state.findings {
            store.add(finding.clone());
        }
        if let Some(reason) = &result.error {
            failures.push(format!("{}: {reason}", result.state.target));
        }
    }
    store.save()?;

    let states: Vec<_> = results.iter().map(|r| r.state.clone()).collect();
    let graph = build_attack_graph(&states);
    if let Some(parent) = report_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(
        report_path.with_file_name("graph.json"),
        serde_json::to_string_pretty(&graph)?,
    )?;
    std::fs::write(&report_path, render_markdown(store.all(), Some(&graph)))?;
    // Executive tier + CSV export alongside the technical report.
    std::fs::write(
        report_path.with_file_name("executive.md"),
        render_executive_markdown(store.all()),
    )?;
    std::fs::write(
        report_path.with_file_name("findings.csv"),
        findings_to_csv(store.all()),
    )?;

    if !failures.is_empty() {
        eprintln!("{} target(s) failed:", failures.len());
        for failure in &failures {
            eprintln!("  - {failure}");
        }
    }

    println!(
        "Engagement complete: {} target(s) ({} failed), {} finding(s). See {} for details.",
        results.len(),
        failures.len(),
        total_findings,
        report_path.display()
    );
    Ok(())
}

fn report_generate(findings_path: PathBuf, output: PathBuf) -> anyhow::Result<()> {
    let store = FindingsStore::load_or_create(&findings_path)?;

    std::fs::create_dir_all(&output)?;
    let report_path = output.join("report.md");
    std::fs::write(&report_path, render_markdown(store.all(), None))?;
    std::fs::write(
        output.join("executive.md"),
        render_executive_markdown(store.all()),
    )?;
    std::fs::write(output.join("findings.csv"), findings_to_csv(store.all()))?;

    println!(
        "Reports written to {} (report.md, executive.md, findings.csv)",
        output.display()
    );
    Ok(())
}
