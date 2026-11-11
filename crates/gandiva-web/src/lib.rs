use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use askama::Template;
use axum::extract::{Form, Path, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use gandiva_agent::{run_campaign, CampaignConfig};
use gandiva_core::{
    build_attack_graph, findings_to_csv, render_executive_markdown, render_markdown,
    severity_counts, severity_css_class, severity_label, AttackGraph, EngagementEvent, Finding,
    Scope, Triage,
};
use gandiva_model::{ClaudeModelBackend, ModelBackend, StubModelBackend};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::services::{ServeDir, ServeFile};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CampaignStatus {
    Running,
    Completed,
    Failed,
}

impl CampaignStatus {
    /// Terminal states are the only ones worth persisting — a `Running`
    /// campaign cannot be resumed across a restart, so it isn't saved.
    fn is_terminal(self) -> bool {
        !matches!(self, CampaignStatus::Running)
    }
}

impl fmt::Display for CampaignStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            CampaignStatus::Running => "running",
            CampaignStatus::Completed => "completed",
            CampaignStatus::Failed => "failed",
        };
        write!(f, "{label}")
    }
}

/// Per-target outcome in a normalized, serializable shape. Replaces the
/// agent crate's `TargetResult` inside the record so the whole campaign can
/// be persisted to disk without making the engagement state serializable.
#[derive(Clone, Serialize, Deserialize)]
struct TargetOutcome {
    target: String,
    error: Option<String>,
    findings: Vec<Finding>,
}

struct CampaignRecord {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    created_at: DateTime<Utc>,
    status: CampaignStatus,
    targets: Vec<TargetOutcome>,
    graph: AttackGraph,
    sender: broadcast::Sender<EngagementEvent>,
}

impl CampaignRecord {
    fn all_findings(&self) -> Vec<Finding> {
        self.targets
            .iter()
            .flat_map(|t| t.findings.iter().cloned())
            .collect()
    }
}

/// On-disk form of a terminal campaign. The broadcast sender and in-flight
/// state are intentionally dropped — only results survive a restart.
#[derive(Serialize, Deserialize)]
struct PersistedCampaign {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    created_at: DateTime<Utc>,
    status: CampaignStatus,
    targets: Vec<TargetOutcome>,
    graph: AttackGraph,
}

impl PersistedCampaign {
    fn from_record(r: &CampaignRecord) -> Self {
        PersistedCampaign {
            id: r.id,
            targets_spec: r.targets_spec.clone(),
            scope_spec: r.scope_spec.clone(),
            created_at: r.created_at,
            status: r.status,
            targets: r.targets.clone(),
            graph: r.graph.clone(),
        }
    }

    fn into_record(self) -> CampaignRecord {
        let (sender, _rx) = broadcast::channel(16);
        CampaignRecord {
            id: self.id,
            targets_spec: self.targets_spec,
            scope_spec: self.scope_spec,
            created_at: self.created_at,
            status: self.status,
            targets: self.targets,
            graph: self.graph,
            sender,
        }
    }
}

/// Optional HTTP Basic credentials guarding the dashboard. When unset the
/// dashboard is open (single-operator localhost default); when set, every
/// route requires the credentials.
#[derive(Clone)]
struct BasicAuth {
    expected_header: String,
}

impl BasicAuth {
    fn new(user: &str, password: &str) -> Self {
        BasicAuth {
            expected_header: format!("Basic {}", base64_encode(format!("{user}:{password}"))),
        }
    }

    /// Reads credentials from `GANDIVA_DASHBOARD_PASSWORD` (and optional
    /// `GANDIVA_DASHBOARD_USER`, default `operator`). Returns `None` when no
    /// password is configured.
    fn from_env() -> Option<Self> {
        let password = std::env::var("GANDIVA_DASHBOARD_PASSWORD").ok()?;
        if password.trim().is_empty() {
            return None;
        }
        let user = std::env::var("GANDIVA_DASHBOARD_USER").unwrap_or_else(|_| "operator".into());
        Some(BasicAuth::new(&user, &password))
    }
}

struct AppState {
    campaigns: RwLock<HashMap<Uuid, CampaignRecord>>,
    model: Arc<dyn ModelBackend>,
    reports_root: PathBuf,
    store_path: PathBuf,
    auth: Option<BasicAuth>,
    /// Directory holding the built SPA (`index.html` + `assets/`). Served at
    /// `/` with a fallback to `index.html` for client-side routes.
    frontend_dir: PathBuf,
}

impl AppState {
    /// Writes every terminal campaign to the JSON store. Best-effort: a
    /// write failure is logged, never fatal to a scan.
    fn persist(&self) {
        let campaigns = self.campaigns.read().unwrap();
        let persisted: Vec<PersistedCampaign> = campaigns
            .values()
            .filter(|c| c.status.is_terminal())
            .map(PersistedCampaign::from_record)
            .collect();
        drop(campaigns);

        if let Some(parent) = self.store_path.parent() {
            if let Err(error) = std::fs::create_dir_all(parent) {
                tracing::warn!(%error, "could not create campaign store directory");
                return;
            }
        }
        match serde_json::to_string_pretty(&persisted) {
            Ok(raw) => {
                if let Err(error) = std::fs::write(&self.store_path, raw) {
                    tracing::warn!(%error, "could not persist campaigns");
                }
            }
            Err(error) => tracing::warn!(%error, "could not serialize campaigns"),
        }
    }
}

/// Minimal base64 (standard alphabet) encoder, used only to precompute the
/// expected `Authorization` header. Avoids pulling in a crate for one use.
fn base64_encode(input: impl AsRef<[u8]>) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_ref();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18 & 63) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Binds and serves the dashboard. Binds to `addr` as given — callers should
/// default to `127.0.0.1` for safety, since this is a pentesting tool's
/// control plane, not something to expose publicly in this milestone.
pub async fn serve(addr: SocketAddr) -> anyhow::Result<()> {
    let state = default_state();
    if state.auth.is_some() {
        tracing::info!("dashboard HTTP Basic auth is enabled");
    } else {
        tracing::warn!(
            "dashboard has no authentication (set GANDIVA_DASHBOARD_PASSWORD to enable); \
             keep it bound to localhost"
        );
    }
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "gandiva dashboard listening");
    axum::serve(listener, app).await?;
    Ok(())
}

fn default_state() -> Arc<AppState> {
    let store_path = PathBuf::from("./reports/web/campaigns.json");
    let model: Arc<dyn ModelBackend> = match ClaudeModelBackend::from_env() {
        Some(backend) => Arc::new(backend),
        None => Arc::new(StubModelBackend::with_responses(vec!["run"])),
    };
    let frontend_dir = std::env::var("GANDIVA_FRONTEND_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./frontend/dist"));
    Arc::new(AppState {
        campaigns: RwLock::new(load_campaigns(&store_path)),
        model,
        reports_root: PathBuf::from("./reports/web"),
        store_path,
        auth: BasicAuth::from_env(),
        frontend_dir,
    })
}

/// Loads persisted terminal campaigns at startup. A missing or unreadable
/// store simply yields an empty dashboard.
fn load_campaigns(path: &PathBuf) -> HashMap<Uuid, CampaignRecord> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    if raw.trim().is_empty() {
        return HashMap::new();
    }
    match serde_json::from_str::<Vec<PersistedCampaign>>(&raw) {
        Ok(list) => list.into_iter().map(|p| (p.id, p.into_record())).collect(),
        Err(error) => {
            tracing::warn!(%error, "could not load persisted campaigns; starting empty");
            HashMap::new()
        }
    }
}

fn build_router(state: Arc<AppState>) -> Router {
    // The built SPA; unknown paths fall back to index.html for client routing.
    let index_html = state.frontend_dir.join("index.html");
    let spa = ServeDir::new(&state.frontend_dir).not_found_service(ServeFile::new(index_html));

    Router::new()
        // JSON API consumed by the React SPA.
        .route(
            "/api/campaigns",
            get(api_list_campaigns).post(api_create_campaign),
        )
        .route("/api/campaigns/:id", get(api_campaign_detail))
        .route(
            "/api/campaigns/:id/findings/:finding_id/triage",
            post(api_triage_finding),
        )
        // Shared endpoints the SPA uses directly.
        .route("/campaigns/:id/events", get(campaign_events))
        .route("/campaigns/:id/graph.json", get(campaign_graph))
        .route("/campaigns/:id/export.csv", get(campaign_export_csv))
        .route(
            "/campaigns/:id/executive.md",
            get(campaign_export_executive),
        )
        .route("/campaigns/:id/report.md", get(campaign_export_technical))
        // Legacy server-rendered dashboard (kept for no-JS fallback).
        .route("/legacy", get(index))
        .route("/legacy/campaigns", post(create_campaign))
        .route("/legacy/campaigns/:id", get(campaign_detail))
        .route("/legacy/campaigns/:id/report", get(campaign_report))
        .route("/static/style.css", get(style_css))
        .fallback_service(spa)
        .layer(middleware::from_fn_with_state(state.clone(), auth_layer))
        .with_state(state)
}

/// Enforces HTTP Basic auth when the dashboard is configured with a
/// password. A no-op when `auth` is `None`.
async fn auth_layer(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let Some(auth) = &state.auth else {
        return next.run(request).await;
    };
    let provided = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if provided == Some(auth.expected_header.as_str()) {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"gandiva\"")],
            "authentication required",
        )
            .into_response()
    }
}

async fn style_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../static/style.css"),
    )
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    campaigns: Vec<CampaignSummary>,
}

struct CampaignSummary {
    id: Uuid,
    targets_spec: String,
    status: String,
}

#[derive(Template)]
#[template(path = "campaign.html")]
struct CampaignTemplate {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    status: String,
    targets: Vec<TargetStatusRow>,
    findings: Vec<FindingRow>,
}

struct TargetStatusRow {
    target: String,
    status: String,
    status_class: &'static str,
}

struct FindingRow {
    target: String,
    severity: String,
    severity_class: &'static str,
    title: String,
}

async fn index(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let mut summaries: Vec<(DateTime<Utc>, CampaignSummary)> = campaigns
        .values()
        .map(|c| {
            (
                c.created_at,
                CampaignSummary {
                    id: c.id,
                    targets_spec: c.targets_spec.clone(),
                    status: c.status.to_string(),
                },
            )
        })
        .collect();
    // Newest first.
    summaries.sort_by(|a, b| b.0.cmp(&a.0));
    let tpl = IndexTemplate {
        campaigns: summaries.into_iter().map(|(_, s)| s).collect(),
    };
    Html(tpl.render().unwrap())
}

#[derive(Deserialize)]
struct NewCampaignForm {
    targets: String,
    scope: String,
    max_concurrency: Option<usize>,
}

/// Registers a new campaign and spawns its pipeline, returning the id. Shared
/// by the HTML form handler and the JSON API so both create campaigns
/// identically.
fn spawn_campaign(
    state: &Arc<AppState>,
    targets_spec: String,
    scope_spec: String,
    max_concurrency: usize,
) -> Uuid {
    let id = Uuid::new_v4();
    let (sender, _receiver) = broadcast::channel(256);

    let record = CampaignRecord {
        id,
        targets_spec: targets_spec.clone(),
        scope_spec: scope_spec.clone(),
        created_at: Utc::now(),
        status: CampaignStatus::Running,
        targets: Vec::new(),
        graph: AttackGraph::default(),
        sender: sender.clone(),
    };
    state.campaigns.write().unwrap().insert(id, record);

    let model = state.model.clone();
    let reports_root = state.reports_root.join(id.to_string());
    let app_state = state.clone();
    let scope = Scope::parse(&scope_spec);
    let max_concurrency = max_concurrency.max(1);

    tokio::spawn(async move {
        let config = CampaignConfig {
            scope,
            max_concurrency,
            max_hosts: 254,
        };
        let result = run_campaign(
            &targets_spec,
            config,
            model,
            reports_root,
            Some((id, sender)),
        )
        .await;

        {
            let mut campaigns = app_state.campaigns.write().unwrap();
            if let Some(record) = campaigns.get_mut(&id) {
                match result {
                    Ok(target_results) => {
                        let states: Vec<_> =
                            target_results.iter().map(|r| r.state.clone()).collect();
                        record.graph = build_attack_graph(&states);
                        record.targets = target_results
                            .into_iter()
                            .map(|r| TargetOutcome {
                                target: r.state.target.clone(),
                                error: r.error,
                                findings: r.state.findings,
                            })
                            .collect();
                        record.status = CampaignStatus::Completed;
                    }
                    Err(error) => {
                        tracing::warn!(%error, campaign = %id, "campaign failed");
                        record.status = CampaignStatus::Failed;
                    }
                }
            }
        }
        // Persist terminal state so it survives a dashboard restart.
        app_state.persist();
    });

    id
}

async fn create_campaign(
    State(state): State<Arc<AppState>>,
    Form(form): Form<NewCampaignForm>,
) -> impl IntoResponse {
    let id = spawn_campaign(
        &state,
        form.targets,
        form.scope,
        form.max_concurrency.unwrap_or(5),
    );
    Redirect::to(&format!("/campaigns/{id}"))
}

async fn campaign_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let Some(record) = campaigns.get(&id) else {
        return (StatusCode::NOT_FOUND, "campaign not found").into_response();
    };

    let findings: Vec<FindingRow> = record
        .targets
        .iter()
        .flat_map(|t| {
            t.findings.iter().map(|f| FindingRow {
                target: f.target.clone(),
                severity: severity_label(f.severity).to_string(),
                severity_class: severity_css_class(f.severity),
                title: f.title.clone(),
            })
        })
        .collect();

    let targets: Vec<TargetStatusRow> = record
        .targets
        .iter()
        .map(|t| match &t.error {
            Some(reason) => TargetStatusRow {
                target: t.target.clone(),
                status: format!("failed: {reason}"),
                status_class: "status-failed",
            },
            None => TargetStatusRow {
                target: t.target.clone(),
                status: format!("ok ({} finding(s))", t.findings.len()),
                status_class: "status-ok",
            },
        })
        .collect();

    let tpl = CampaignTemplate {
        id: record.id,
        targets_spec: record.targets_spec.clone(),
        scope_spec: record.scope_spec.clone(),
        status: record.status.to_string(),
        targets,
        findings,
    };
    Html(tpl.render().unwrap()).into_response()
}

#[derive(Template)]
#[template(path = "report.html")]
struct ReportTemplate {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    generated_at: String,
    total_findings: usize,
    severity_summary: Vec<SeverityCountRow>,
    findings: Vec<FindingDetailRow>,
}

struct SeverityCountRow {
    label: &'static str,
    class: &'static str,
    count: usize,
}

struct FindingDetailRow {
    target: String,
    title: String,
    severity: String,
    severity_class: &'static str,
    category: String,
    cvss: String,
    evidence: String,
    reproduction: Vec<String>,
}

async fn campaign_report(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let Some(record) = campaigns.get(&id) else {
        return (StatusCode::NOT_FOUND, "campaign not found").into_response();
    };

    let all_findings = record.all_findings();

    let severity_summary = severity_counts(&all_findings)
        .into_iter()
        .map(|(sev, count)| SeverityCountRow {
            label: severity_label(sev),
            class: severity_css_class(sev),
            count,
        })
        .collect();

    let findings: Vec<FindingDetailRow> = all_findings
        .iter()
        .map(|f| FindingDetailRow {
            target: f.target.clone(),
            title: f.title.clone(),
            severity: severity_label(f.severity).to_string(),
            severity_class: severity_css_class(f.severity),
            category: format!("{:?}", f.category),
            cvss: format!("{:.1}", f.cvss_score()),
            evidence: f.evidence.clone(),
            reproduction: f.reproduction.clone(),
        })
        .collect();

    let tpl = ReportTemplate {
        id: record.id,
        targets_spec: record.targets_spec.clone(),
        scope_spec: record.scope_spec.clone(),
        generated_at: Utc::now().to_rfc3339(),
        total_findings: all_findings.len(),
        severity_summary,
        findings,
    };
    Html(tpl.render().unwrap()).into_response()
}

/// Downloads all findings for a campaign as CSV.
async fn campaign_export_csv(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let Some(record) = campaigns.get(&id) else {
        return (StatusCode::NOT_FOUND, "campaign not found").into_response();
    };
    let csv = findings_to_csv(&record.all_findings());
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"gandiva-{id}.csv\""),
            ),
        ],
        csv,
    )
        .into_response()
}

fn markdown_download(id: Uuid, name: &str, body: String) -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                "text/markdown; charset=utf-8".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"gandiva-{id}-{name}.md\""),
            ),
        ],
        body,
    )
        .into_response()
}

/// Downloads the business-language executive report as Markdown.
async fn campaign_export_executive(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let Some(record) = campaigns.get(&id) else {
        return (StatusCode::NOT_FOUND, "campaign not found").into_response();
    };
    markdown_download(
        id,
        "executive",
        render_executive_markdown(&record.all_findings()),
    )
}

/// Downloads the full technical report (with attack graph) as Markdown.
async fn campaign_export_technical(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let Some(record) = campaigns.get(&id) else {
        return (StatusCode::NOT_FOUND, "campaign not found").into_response();
    };
    markdown_download(
        id,
        "technical",
        render_markdown(&record.all_findings(), Some(&record.graph)),
    )
}

async fn campaign_graph(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    match campaigns.get(&id) {
        Some(record) => Json(record.graph.clone()).into_response(),
        None => (StatusCode::NOT_FOUND, "campaign not found").into_response(),
    }
}

async fn campaign_events(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let receiver = {
        let campaigns = state.campaigns.read().unwrap();
        match campaigns.get(&id) {
            Some(record) => record.sender.subscribe(),
            None => return (StatusCode::NOT_FOUND, "campaign not found").into_response(),
        }
    };

    let stream = BroadcastStream::new(receiver).map(|evt| {
        let payload = match evt {
            Ok(event) => serde_json::to_string(&event).unwrap_or_default(),
            Err(_) => "{\"type\":\"lagged\"}".to_string(),
        };
        Ok::<Event, axum::Error>(Event::default().data(payload))
    });

    Sse::new(stream).into_response()
}

// ---------------------------------------------------------------------------
// JSON API (consumed by the React SPA)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ApiCampaignSummary {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    status: String,
    created_at: String,
    finding_count: usize,
    /// Findings not yet triaged away (anything but fixed/false-positive).
    open_count: usize,
}

#[derive(Serialize)]
struct ApiFinding {
    id: Uuid,
    target: String,
    category: String,
    severity: String,
    cvss: f32,
    title: String,
    evidence: String,
    reproduction: Vec<String>,
    cve: Vec<String>,
    remediation: Option<String>,
    triage: Triage,
}

impl From<&Finding> for ApiFinding {
    fn from(f: &Finding) -> Self {
        ApiFinding {
            id: f.id,
            target: f.target.clone(),
            category: format!("{:?}", f.category),
            severity: severity_label(f.severity).to_string(),
            cvss: f.cvss_score(),
            title: f.title.clone(),
            evidence: f.evidence.clone(),
            reproduction: f.reproduction.clone(),
            cve: f.cve.clone(),
            remediation: f.remediation.clone(),
            triage: f.triage,
        }
    }
}

#[derive(Serialize)]
struct ApiSeverityCount {
    severity: String,
    count: usize,
}

#[derive(Serialize)]
struct ApiTargetStatus {
    target: String,
    error: Option<String>,
    finding_count: usize,
}

#[derive(Serialize)]
struct ApiCampaignDetail {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    status: String,
    created_at: String,
    targets: Vec<ApiTargetStatus>,
    findings: Vec<ApiFinding>,
    severity_counts: Vec<ApiSeverityCount>,
}

fn is_open(triage: Triage) -> bool {
    !matches!(triage, Triage::Fixed | Triage::FalsePositive)
}

async fn api_list_campaigns(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let mut list: Vec<(DateTime<Utc>, ApiCampaignSummary)> = campaigns
        .values()
        .map(|c| {
            let findings = c.all_findings();
            let open = findings.iter().filter(|f| is_open(f.triage)).count();
            (
                c.created_at,
                ApiCampaignSummary {
                    id: c.id,
                    targets_spec: c.targets_spec.clone(),
                    scope_spec: c.scope_spec.clone(),
                    status: c.status.to_string(),
                    created_at: c.created_at.to_rfc3339(),
                    finding_count: findings.len(),
                    open_count: open,
                },
            )
        })
        .collect();
    list.sort_by(|a, b| b.0.cmp(&a.0));
    Json(list.into_iter().map(|(_, s)| s).collect::<Vec<_>>())
}

#[derive(Deserialize)]
struct ApiNewCampaign {
    targets: String,
    scope: String,
    max_concurrency: Option<usize>,
}

#[derive(Serialize)]
struct ApiCreated {
    id: Uuid,
}

async fn api_create_campaign(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ApiNewCampaign>,
) -> impl IntoResponse {
    if body.targets.trim().is_empty() || body.scope.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "targets and scope are required").into_response();
    }
    let id = spawn_campaign(
        &state,
        body.targets,
        body.scope,
        body.max_concurrency.unwrap_or(5),
    );
    (StatusCode::CREATED, Json(ApiCreated { id })).into_response()
}

async fn api_campaign_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let campaigns = state.campaigns.read().unwrap();
    let Some(record) = campaigns.get(&id) else {
        return (StatusCode::NOT_FOUND, "campaign not found").into_response();
    };
    let all = record.all_findings();
    let severity_counts = severity_counts(&all)
        .into_iter()
        .map(|(sev, count)| ApiSeverityCount {
            severity: severity_label(sev).to_string(),
            count,
        })
        .collect();
    let targets = record
        .targets
        .iter()
        .map(|t| ApiTargetStatus {
            target: t.target.clone(),
            error: t.error.clone(),
            finding_count: t.findings.len(),
        })
        .collect();
    let detail = ApiCampaignDetail {
        id: record.id,
        targets_spec: record.targets_spec.clone(),
        scope_spec: record.scope_spec.clone(),
        status: record.status.to_string(),
        created_at: record.created_at.to_rfc3339(),
        targets,
        findings: all.iter().map(ApiFinding::from).collect(),
        severity_counts,
    };
    Json(detail).into_response()
}

#[derive(Deserialize)]
struct ApiTriageBody {
    triage: Triage,
}

async fn api_triage_finding(
    State(state): State<Arc<AppState>>,
    Path((id, finding_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<ApiTriageBody>,
) -> impl IntoResponse {
    let updated = {
        let mut campaigns = state.campaigns.write().unwrap();
        let Some(record) = campaigns.get_mut(&id) else {
            return (StatusCode::NOT_FOUND, "campaign not found").into_response();
        };
        let mut found = false;
        for target in record.targets.iter_mut() {
            for finding in target.findings.iter_mut() {
                if finding.id == finding_id {
                    finding.triage = body.triage;
                    found = true;
                }
            }
        }
        found
    };
    if !updated {
        return (StatusCode::NOT_FOUND, "finding not found").into_response();
    }
    // Persist the triage change so it survives a restart.
    state.persist();
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    /// Test state with an isolated store path and no auth, so tests never
    /// touch the real `./reports/web/campaigns.json`.
    fn test_state() -> Arc<AppState> {
        let unique = Uuid::new_v4();
        Arc::new(AppState {
            campaigns: RwLock::new(HashMap::new()),
            model: Arc::new(StubModelBackend::with_responses(vec!["run"])),
            reports_root: std::env::temp_dir().join(format!("gandiva-web-{unique}")),
            store_path: std::env::temp_dir().join(format!("gandiva-web-{unique}/campaigns.json")),
            auth: None,
            frontend_dir: std::env::temp_dir().join(format!("gandiva-web-{unique}/dist")),
        })
    }

    fn insert_completed(state: &Arc<AppState>, id: Uuid) {
        let (sender, _rx) = broadcast::channel(16);
        state.campaigns.write().unwrap().insert(
            id,
            CampaignRecord {
                id,
                targets_spec: "127.0.0.1:1".to_string(),
                scope_spec: "127.0.0.1".to_string(),
                created_at: Utc::now(),
                status: CampaignStatus::Completed,
                targets: Vec::new(),
                graph: AttackGraph::default(),
                sender,
            },
        );
    }

    async fn get(state: Arc<AppState>, uri: &str) -> Response {
        build_router(state)
            .oneshot(
                axum::http::Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn api_list_returns_ok() {
        assert_eq!(
            get(test_state(), "/api/campaigns").await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn api_unknown_campaign_returns_404() {
        let uri = format!("/api/campaigns/{}", Uuid::new_v4());
        assert_eq!(
            get(test_state(), &uri).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn legacy_unknown_campaign_report_returns_404() {
        let uri = format!("/legacy/campaigns/{}/report", Uuid::new_v4());
        assert_eq!(
            get(test_state(), &uri).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn api_known_campaign_detail_returns_ok() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_completed(&state, id);
        let uri = format!("/api/campaigns/{id}");
        assert_eq!(get(state, &uri).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn triage_updates_finding_and_persists() {
        use gandiva_core::{Category, Finding, Severity};
        let state = test_state();
        let id = Uuid::new_v4();
        let finding = Finding::new(
            "127.0.0.1:1",
            Category::Xss,
            Severity::Medium,
            "t",
            "e",
            vec![],
        );
        let fid = finding.id;
        let (sender, _rx) = broadcast::channel(16);
        state.campaigns.write().unwrap().insert(
            id,
            CampaignRecord {
                id,
                targets_spec: "127.0.0.1:1".into(),
                scope_spec: "127.0.0.1".into(),
                created_at: Utc::now(),
                status: CampaignStatus::Completed,
                targets: vec![TargetOutcome {
                    target: "127.0.0.1:1".into(),
                    error: None,
                    findings: vec![finding],
                }],
                graph: AttackGraph::default(),
                sender,
            },
        );

        let response = build_router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/api/campaigns/{id}/findings/{fid}/triage"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"triage":"false-positive"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let campaigns = state.campaigns.read().unwrap();
        assert_eq!(
            campaigns[&id].targets[0].findings[0].triage,
            Triage::FalsePositive
        );
    }

    #[tokio::test]
    async fn csv_export_returns_csv_header() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_completed(&state, id);
        let response = get(state, &format!("/campaigns/{id}/export.csv")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/csv; charset=utf-8"
        );
    }

    #[tokio::test]
    async fn executive_and_technical_exports_return_markdown() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_completed(&state, id);
        for name in ["executive.md", "report.md"] {
            let response = get(state.clone(), &format!("/campaigns/{id}/{name}")).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/markdown; charset=utf-8"
            );
        }
    }

    #[tokio::test]
    async fn auth_required_when_configured() {
        let mut built = test_state();
        // Rebuild with auth enabled.
        Arc::get_mut(&mut built).unwrap().auth = Some(BasicAuth::new("operator", "s3cret"));
        let response = get(built.clone(), "/api/campaigns").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // Correct credentials pass.
        let header_value = format!("Basic {}", base64_encode("operator:s3cret"));
        let response = build_router(built)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/campaigns")
                    .header(header::AUTHORIZATION, header_value)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn persistence_round_trips_through_disk() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_completed(&state, id);
        state.persist();

        let reloaded = load_campaigns(&state.store_path);
        assert!(reloaded.contains_key(&id));
        assert_eq!(reloaded[&id].status, CampaignStatus::Completed);
        std::fs::remove_dir_all(state.reports_root.clone()).ok();
    }

    #[tokio::test]
    async fn base64_encode_matches_known_vectors() {
        assert_eq!(base64_encode("operator:s3cret"), "b3BlcmF0b3I6czNjcmV0");
        assert_eq!(base64_encode("a"), "YQ==");
        assert_eq!(base64_encode("ab"), "YWI=");
        assert_eq!(base64_encode("abc"), "YWJj");
    }

    #[tokio::test]
    async fn api_create_campaign_returns_201() {
        let response = build_router(test_state())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/campaigns")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"targets":"127.0.0.1:1","scope":"127.0.0.1","max_concurrency":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn legacy_create_campaign_redirects_to_detail_page() {
        let body = "targets=127.0.0.1:1&scope=127.0.0.1&max_concurrency=1";
        let response = build_router(test_state())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/legacy/campaigns")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(location.starts_with("/campaigns/"));
    }
}
