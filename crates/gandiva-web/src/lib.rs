use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use askama::Template;
use axum::extract::{Form, Path, State};
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use gandiva_agent::{run_campaign, CampaignConfig, TargetResult};
use gandiva_core::{
    build_attack_graph, severity_counts, severity_css_class, severity_label, AttackGraph,
    EngagementEvent, Scope,
};
use gandiva_model::{ModelBackend, StubModelBackend};
use serde::Deserialize;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CampaignStatus {
    Running,
    Completed,
    Failed,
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

struct CampaignRecord {
    id: Uuid,
    targets_spec: String,
    scope_spec: String,
    #[allow(dead_code)]
    created_at: DateTime<Utc>,
    status: CampaignStatus,
    target_results: Vec<TargetResult>,
    graph: AttackGraph,
    sender: broadcast::Sender<EngagementEvent>,
}

struct AppState {
    campaigns: RwLock<HashMap<Uuid, CampaignRecord>>,
    model: Arc<dyn ModelBackend>,
    reports_root: PathBuf,
}

/// Binds and serves the dashboard. Binds to `addr` as given — callers should
/// default to `127.0.0.1` for safety, since this is a pentesting tool's
/// control plane, not something to expose publicly in this milestone.
pub async fn serve(addr: SocketAddr) -> anyhow::Result<()> {
    let app = build_router(default_state());
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "gandiva dashboard listening");
    axum::serve(listener, app).await?;
    Ok(())
}

fn default_state() -> Arc<AppState> {
    Arc::new(AppState {
        campaigns: RwLock::new(HashMap::new()),
        model: Arc::new(StubModelBackend::with_responses(vec!["run"])),
        reports_root: PathBuf::from("./reports/web"),
    })
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/static/style.css", get(style_css))
        .route("/campaigns", post(create_campaign))
        .route("/campaigns/:id", get(campaign_detail))
        .route("/campaigns/:id/report", get(campaign_report))
        .route("/campaigns/:id/events", get(campaign_events))
        .route("/campaigns/:id/graph.json", get(campaign_graph))
        .with_state(state)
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
    let mut summaries: Vec<CampaignSummary> = campaigns
        .values()
        .map(|c| CampaignSummary {
            id: c.id,
            targets_spec: c.targets_spec.clone(),
            status: c.status.to_string(),
        })
        .collect();
    summaries.sort_by_key(|c| c.id);
    let tpl = IndexTemplate {
        campaigns: summaries,
    };
    Html(tpl.render().unwrap())
}

#[derive(Deserialize)]
struct NewCampaignForm {
    targets: String,
    scope: String,
    max_concurrency: Option<usize>,
}

async fn create_campaign(
    State(state): State<Arc<AppState>>,
    Form(form): Form<NewCampaignForm>,
) -> impl IntoResponse {
    let id = Uuid::new_v4();
    let (sender, _receiver) = broadcast::channel(256);

    let record = CampaignRecord {
        id,
        targets_spec: form.targets.clone(),
        scope_spec: form.scope.clone(),
        created_at: Utc::now(),
        status: CampaignStatus::Running,
        target_results: Vec::new(),
        graph: AttackGraph::default(),
        sender: sender.clone(),
    };
    state.campaigns.write().unwrap().insert(id, record);

    let model = state.model.clone();
    let reports_root = state.reports_root.join(id.to_string());
    let app_state = state.clone();
    let targets_spec = form.targets.clone();
    let scope = Scope::parse(&form.scope);
    let max_concurrency = form.max_concurrency.unwrap_or(5).max(1);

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

        let mut campaigns = app_state.campaigns.write().unwrap();
        if let Some(record) = campaigns.get_mut(&id) {
            match result {
                Ok(target_results) => {
                    let states: Vec<_> = target_results.iter().map(|r| r.state.clone()).collect();
                    record.graph = build_attack_graph(&states);
                    record.target_results = target_results;
                    record.status = CampaignStatus::Completed;
                }
                Err(error) => {
                    tracing::warn!(%error, campaign = %id, "campaign failed");
                    record.status = CampaignStatus::Failed;
                }
            }
        }
    });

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
        .target_results
        .iter()
        .flat_map(|r| {
            r.state.findings.iter().map(|f| FindingRow {
                target: f.target.clone(),
                severity: severity_label(f.severity).to_string(),
                severity_class: severity_css_class(f.severity),
                title: f.title.clone(),
            })
        })
        .collect();

    let targets: Vec<TargetStatusRow> = record
        .target_results
        .iter()
        .map(|r| match &r.error {
            Some(reason) => TargetStatusRow {
                target: r.state.target.clone(),
                status: format!("failed: {reason}"),
                status_class: "status-failed",
            },
            None => TargetStatusRow {
                target: r.state.target.clone(),
                status: format!("ok ({} finding(s))", r.state.findings.len()),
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

    let all_findings: Vec<_> = record
        .target_results
        .iter()
        .flat_map(|r| r.state.findings.iter())
        .collect();

    let severity_summary = severity_counts(
        &all_findings
            .iter()
            .map(|f| (*f).clone())
            .collect::<Vec<_>>(),
    )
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

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[tokio::test]
    async fn index_returns_ok() {
        let app = build_router(default_state());
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unknown_campaign_returns_404() {
        let app = build_router(default_state());
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/campaigns/{}", Uuid::new_v4()))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unknown_campaign_report_returns_404() {
        let app = build_router(default_state());
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/campaigns/{}/report", Uuid::new_v4()))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn known_campaign_report_returns_ok() {
        let state = default_state();
        let id = Uuid::new_v4();
        let (sender, _rx) = broadcast::channel(16);
        state.campaigns.write().unwrap().insert(
            id,
            CampaignRecord {
                id,
                targets_spec: "127.0.0.1:1".to_string(),
                scope_spec: "127.0.0.1".to_string(),
                created_at: Utc::now(),
                status: CampaignStatus::Completed,
                target_results: Vec::new(),
                graph: AttackGraph::default(),
                sender,
            },
        );

        let app = build_router(state);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/campaigns/{id}/report"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn create_campaign_redirects_to_detail_page() {
        let app = build_router(default_state());
        let body = "targets=127.0.0.1:1&scope=127.0.0.1&max_concurrency=1";
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/campaigns")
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
