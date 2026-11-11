# Gandiva — Implementation Status

What actually exists in this repository today, versus what [Product.md](Product.md) describes as the eventual product. This is a snapshot, not a promise — see the dated milestones below for when it was last true.

Legend: ✅ implemented &nbsp; 🟡 partial / thin version exists &nbsp; ❌ not started

---

## 1. At a glance

| Area | Status |
|---|---|
| Recon (port scan + HTTP fingerprint) | ✅ implemented (thin) |
| Vulnerability scanning | 🟡 ~10 real checks, still short of full OWASP Top 10 |
| Exploitation / PoC confirmation | 🟡 1 real PoC (reflected XSS replay) |
| Attack-path graph | ✅ implemented (evidence-based, no fabricated edges) |
| Reporting (Markdown + in-UI) | ✅ implemented — Executive + Technical tiers, CVSS/CVE/remediation, CSV export |
| Multi-target / CIDR scanning | ✅ implemented (IPv4 only) |
| Web dashboard | ✅ React SPA (Vite/TS) over a JSON API — live scan UX, finding triage, severity charts, light/dark theme; durable history; optional HTTP Basic auth |
| Model-driven decisioning | ✅ real Claude backend (`claude-opus-5-5`) wired in, with deterministic stub fallback |
| Cloud asset scanning (AWS/GCP/Azure) | ❌ not started |
| Active Directory / Kubernetes modules | ❌ not started |
| Autonomous remediation | ❌ not started |
| Compliance-mapped reporting | ❌ not started |
| Continuous/scheduled scanning | ❌ not started |
| Authentication / multi-user | 🟡 optional single-credential HTTP Basic auth; no multi-user/roles |

---

## 2. Implemented

### Core pipeline
- **Custom Rust agent loop** — no external agent SDK/framework; `Agent` trait + sequential `Orchestrator` (`crates/gandiva-agent/src/orchestrator.rs`).
- **Four working agents**, run in order against every target:
  - `ReconAgent` — real TCP connect scan over a small fixed port list, plus an HTTP header/banner fingerprint.
  - `VulnScanAgent` — ~10 real checks driven by pure, unit-tested detectors (`crates/gandiva-agent/src/detectors.rs`): missing security headers, insecure cookie flags, version-banner disclosure, exposed secrets (AWS/Google/Slack keys, JWTs, PEM blocks), directory listing, CORS misconfiguration, open redirect, sensitive-path exposure, a reflected-input probe, and a default-credentials login attempt. Each finding carries remediation guidance. Consults a `ModelBackend` to decide whether to run each check.
  - `ExploitAgent` — replays one real PoC (a `<script>` payload) to upgrade an "(unconfirmed)" reflected-input finding to "Confirmed ... (exploitable)" — only if it actually reproduces live.
  - `ReportAgent` — persists findings to a JSON store and renders a per-target Markdown report (with its own mini attack-path section).
- **Hard scope enforcement** — every network action in every agent calls `enforce_scope` first (`crates/gandiva-agent/src/guard.rs`). Violations are blocked, logged, and surfaced as a per-target failure reason — never silently treated as "no findings."
- **Bounded HTTP/TCP timeouts** on every agent's network client, so unreachable hosts fail fast instead of hanging a scan (`crates/gandiva-agent/src/http.rs`).

### Targeting and scope
- **Multi-target scanning**, comma-separated hosts/URLs.
- **IPv4 CIDR expansion** (`gandiva_core::targets::expand_targets`), with a hard safety cap (`--max-hosts`, default 254) checked *before* any expansion or network action.
- **Bounded-parallel campaign execution** (`gandiva_agent::campaign::run_campaign`) — `Semaphore`-limited concurrency (`--max-concurrency`, default 5), one pipeline per target.
- **Scope patterns**: exact host, exact IP, `*.suffix` wildcard, and IPv4 CIDR block.

### Attack path / findings / reporting
- **`AttackGraph`** (`crates/gandiva-core/src/graph.rs`) built strictly from steps that actually ran (`Target → Recon → Finding → Confirmed`) — deliberately no fabricated cross-target or "could lead to" edges.
- Graph is exported as JSON and as an embedded Mermaid diagram in Markdown reports.
- **`FindingsStore`** — JSON-file-backed persistence, loadable/appendable/re-renderable independent of a live scan (`gandiva report generate`).
- **Markdown report** — executive summary (severity counts table) + full technical detail (evidence, reproduction steps) + attack-path section.
- **In-browser report view** — the same content rendered as styled HTML in the dashboard, viewable without touching the filesystem.

### CLI (`gandiva` binary)
- `gandiva engage --target ... --scope ...` — full pipeline, single or multi-target, with `--reports-root`, `--findings-path`, `--report-path`, `--max-concurrency`, `--max-hosts`.
- `gandiva report generate` — re-render Markdown from a saved findings store.
- `gandiva serve --addr ...` — launch the web dashboard.

### Web dashboard — React SPA (`frontend/`) over a JSON API (`gandiva-web`)
- **React + Vite + TypeScript SPA** (`frontend/`) served by the same `gandiva serve` binary from `frontend/dist`. Hash-routed, so it never collides with server routes.
- **JSON API** (`/api/campaigns`, `/api/campaigns/:id`, `POST /api/campaigns/:id/findings/:fid/triage`) backs the SPA; the SPA also consumes the existing SSE (`/events`), graph, and export endpoints.
- **Live scan UX**: findings, stat tiles, severity chart, and a decoded event log all update over Server-Sent Events while a scan runs — no page reloads.
- **Finding triage**: per-finding New / Acknowledged / False-positive / Fixed, persisted to disk via the triage endpoint and the campaign store.
- **Dashboards & charts**: dependency-free SVG severity donut + stat tiles (total / open / critical+high / targets).
- **Polish**: persisted light/dark theme toggle, security-console styling, responsive grid.
- Legacy server-rendered dashboard (axum + askama) still available under `/legacy` as a no-JS fallback.
- Binds to `127.0.0.1` by default; optional single-credential HTTP Basic auth (`GANDIVA_DASHBOARD_PASSWORD`).

### Local demo / dev environment
- `docker/docker-compose.yml` — OWASP Juice Shop bound to `127.0.0.1:3000` only, for safe zero-authorization-needed testing.
- GitHub Actions CI: `fmt --check`, `build`, `clippy -D warnings`, `test` across the whole workspace.

### Testing
- Unit tests across `gandiva-core` (scope matching incl. CIDR, target expansion, graph construction, report rendering, findings persistence).
- Unit tests in `gandiva-web` (routing, 404s, campaign creation, report view).
- `#[ignore]`-by-default integration tests in `gandiva-agent` that run real pipelines/campaigns against the live Juice Shop container (mixed success/failure across targets, oversized-CIDR rejection, scope-violation blocking).

---

## 3. Partial / thin (works, but far short of the product vision)

| Item | What exists today | What Product.md envisions |
|---|---|---|
| Vulnerability coverage | 3 checks: missing security headers, reflected-input probe, default creds | Full OWASP Top 10 + API Top 10 (SQLi, NoSQLi, SSTI, XXE, IDOR, BOLA, SSRF incl. cloud metadata, JWT attacks, CORS misconfig, secrets-in-response, dependency confusion, exposed CI/CD, etc.) |
| Exploitation | 1 real PoC (reflected XSS confirmation) | Adaptive exploit chaining across vuln classes, privilege escalation, lateral movement |
| Model-driven decisioning | Real `ClaudeModelBackend` (Anthropic Messages API, `claude-opus-5-5` by default, `GANDIVA_MODEL`-configurable) consulted per check; falls back to the deterministic stub when `ANTHROPIC_API_KEY` is unset. Decisions are per-check run/skip gates, not yet full adaptive planning | Real LLM-driven adaptive tactics deciding *what* to probe next, exploit chaining, and planning |
| Attack path | Within-target chains only (recon→finding→confirmed) | Cross-asset blast-radius mapping, privilege-escalation/lateral-movement chains |
| Target types | Hosts/URLs + IPv4 CIDR (web/API surface only) | Web apps, APIs, cloud infra (AWS/GCP/Azure), internal networks, containers, Active Directory |
| Reporting | Two tiers implemented — Executive (business language, risk rating) and Technical (CVSS, CVE, remediation, full PoC), plus CSV export and in-UI download links | Compliance-control-mapped report variants (PCI/SOC2/ISO/HIPAA); PDF export |
| Recon | Fixed small port list (21,22,80,443,3000,8080,8443), no subdomain enumeration | Full subdomain enumeration, service/version fingerprinting, cloud asset discovery (S3 buckets etc.) |

---

## 4. Not started

Tracking against Product.md's roadmap and the UI backlog handed over alongside the dashboard redesign:

**Platform / product capabilities**
- Cloud infrastructure scanning (AWS, GCP, Azure)
- Active Directory attack-path simulation (Kerberoasting, ACL abuse, DCSync)
- Container / Kubernetes modules (escape, lateral movement, secret extraction)
- Autonomous remediation (config fixes, CVE patching, re-verification) — Product.md Phase 6
- Continuous / scheduled / regression-detecting campaigns
- Natural-language engagement scoping ("test our payment API for auth issues")
- CI/CD pipeline integration for remediation verification
- Compliance-control-mapped reports (PCI DSS, SOC 2, ISO 27001, HIPAA)
- Air-gapped / fully on-premises deployment mode
- IPv6 target/CIDR support (currently IPv4-only)

**Web dashboard backlog** (written up when the dashboard was redesigned, none implemented yet)
- Cancel/stop a running campaign from the UI
- Finding triage workflow (acknowledge / false-positive / fixed), persisted ✅ **done** (SPA + `/api/.../triage`)
- Scan-history diffing — compare findings between two campaigns against the same target
- PDF export of reports (CSV export ✅ done; Executive/Technical Markdown download ✅ done)
- Saved scope/target presets, recurring/scheduled campaigns
- Partial DOM updates instead of full-page reload ✅ **done** (React SPA updates findings/log/charts live over SSE; no reloads)
- Multi-user access / roles to the dashboard (single-credential HTTP Basic auth ✅ done)
- CVE/CVSS linking for findings (CVSS display ✅ done; CVE reference linking pending)
- Light theme toggle ✅ **done** (persisted light/dark toggle)
- Severity charts / dashboards ✅ **done** (SVG severity donut + stat tiles)
- Mobile-responsive navigation — partial (responsive grid; nav not yet collapsed)

**Infrastructure / operational**
- Durable campaign storage ✅ done — terminal campaigns persist to `./reports/web/campaigns.json` and reload on restart (in-flight campaigns are still not resumable)
- Rate-limiting / backoff tuning beyond the fixed connect/request timeouts
- Any deployment mode beyond "run the binary locally" (no SaaS, hybrid, or packaged self-hosted deployment yet)

---

## 5. Where to look for more detail

- [Product.md](Product.md) — the full product vision and roadmap this is measured against.
- [DOCUMENTATION.md](DOCUMENTATION.md) — how to build, run, and operate everything listed as "Implemented" above.
- [Readme.md](Readme.md) — quick start.
