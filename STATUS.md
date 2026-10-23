# Gandiva — Implementation Status

What actually exists in this repository today, versus what [Product.md](Product.md) describes as the eventual product. This is a snapshot, not a promise — see the dated milestones below for when it was last true.

Legend: ✅ implemented &nbsp; 🟡 partial / thin version exists &nbsp; ❌ not started

---

## 1. At a glance

| Area | Status |
|---|---|
| Recon (port scan + HTTP fingerprint) | ✅ implemented (thin) |
| Vulnerability scanning | 🟡 3 real checks only, not full OWASP Top 10 |
| Exploitation / PoC confirmation | 🟡 1 real PoC (reflected XSS replay) |
| Attack-path graph | ✅ implemented (evidence-based, no fabricated edges) |
| Reporting (Markdown + in-UI) | ✅ implemented |
| Multi-target / CIDR scanning | ✅ implemented (IPv4 only) |
| Web dashboard | ✅ implemented (single-user, no auth) |
| Model-driven decisioning | 🟡 trait exists, backend is a deterministic stub — no real LLM yet |
| Cloud asset scanning (AWS/GCP/Azure) | ❌ not started |
| Active Directory / Kubernetes modules | ❌ not started |
| Autonomous remediation | ❌ not started |
| Compliance-mapped reporting | ❌ not started |
| Continuous/scheduled scanning | ❌ not started |
| Authentication / multi-user | ❌ not started |

---

## 2. Implemented

### Core pipeline
- **Custom Rust agent loop** — no external agent SDK/framework; `Agent` trait + sequential `Orchestrator` (`crates/gandiva-agent/src/orchestrator.rs`).
- **Four working agents**, run in order against every target:
  - `ReconAgent` — real TCP connect scan over a small fixed port list, plus an HTTP header/banner fingerprint.
  - `VulnScanAgent` — three real checks: missing security headers, a reflected-input probe, default-credentials login attempt. Consults a `ModelBackend` to decide whether to run each check (currently always says "run").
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

### Web dashboard (`gandiva-web`, axum + askama)
- Home page: new-engagement form + campaign list with status badges.
- Campaign detail page: per-target status table, findings table, attack-graph viewer (`vis-network`), and a **live-updating log panel over Server-Sent Events** while a campaign runs.
- Dedicated report page (`/campaigns/:id/report`): executive summary, attack graph, full finding detail — viewable mid-run, not just on completion.
- Dark, security-console visual theme (`crates/gandiva-web/static/style.css`) — no JS build step, one CDN dependency (`vis-network`).
- Binds to `127.0.0.1` by default; no authentication (single-operator tool, not multi-user — see Pending).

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
| Model-driven decisioning | `ModelBackend` trait exists; only implementation is a deterministic stub that always says "run" | Real LLM-driven adaptive tactics deciding *what* to probe next based on findings |
| Attack path | Within-target chains only (recon→finding→confirmed) | Cross-asset blast-radius mapping, privilege-escalation/lateral-movement chains |
| Target types | Hosts/URLs + IPv4 CIDR (web/API surface only) | Web apps, APIs, cloud infra (AWS/GCP/Azure), internal networks, containers, Active Directory |
| Reporting | One report tier (Markdown + matching HTML view) | Two tiers — separate "Executive" (business language) vs. "Technical" (CVSS/CVE, full PoC) reports |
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
- Finding triage workflow (acknowledge / false-positive / fixed), persisted
- Scan-history diffing — compare findings between two campaigns against the same target
- CSV/PDF export of reports
- Saved scope/target presets, recurring/scheduled campaigns
- Partial DOM updates instead of full-page reload on campaign completion
- Authentication / multi-user access to the dashboard
- CVE/CVSS display and linking for findings
- Light theme toggle
- Mobile-responsive navigation

**Infrastructure / operational**
- Durable campaign storage (dashboard currently keeps campaigns in memory only — restarting `gandiva serve` loses campaign history, though on-disk `findings.json`/`report.md` survive)
- Rate-limiting / backoff tuning beyond the fixed connect/request timeouts
- Any deployment mode beyond "run the binary locally" (no SaaS, hybrid, or packaged self-hosted deployment yet)

---

## 5. Where to look for more detail

- [Product.md](Product.md) — the full product vision and roadmap this is measured against.
- [DOCUMENTATION.md](DOCUMENTATION.md) — how to build, run, and operate everything listed as "Implemented" above.
- [Readme.md](Readme.md) — quick start.
