![Gandiva Logo](./images/logo.png)

> A mythological weapon that could throw infinite arrows.
> A weaponized system that can penetrate into systems.

**Gandiva** is an agent-driven penetration-testing tool: point it at an authorized target and a pipeline of agents runs recon, probes for vulnerabilities, confirms exploitability, builds an attack-path graph, and generates reports — from the CLI or a web dashboard.

> **See also:** [DOCUMENTATION.md](DOCUMENTATION.md) for the full reference (every CLI flag, scope rules, the Docker demo target, troubleshooting) and [STATUS.md](STATUS.md) for exactly what is and isn't implemented today versus the product vision.

---

## Quick start

The easiest path is the bundled runner script, `run.sh`:

```bash
./run.sh demo      # start the local Juice Shop target + dashboard, then open http://127.0.0.1:8080
```

Other modes:

```bash
./run.sh serve                                   # build the UI if needed, start the dashboard
./run.sh scan --target http://127.0.0.1:3000 --scope 127.0.0.1   # one-off CLI engagement
./run.sh ui                                       # frontend dev server with hot reload
./run.sh build-ui                                 # build the frontend only
./run.sh help
```

### Prerequisites

- **Rust** (stable toolchain) — `cargo` on your PATH
- **Node.js + npm** — only to build the dashboard's React frontend
- **Docker** — only for the local demo target (`run.sh demo`)

---

## Running it manually

### CLI engagement

```bash
# (optional) a safe, intentionally-vulnerable local target, bound to 127.0.0.1 only
docker compose -f docker/docker-compose.yml up -d        # OWASP Juice Shop on :3000

cargo run -p gandiva-cli -- engage \
  --target http://127.0.0.1:3000 \
  --scope  "127.0.0.1,localhost"
```

This runs the **recon → vulnscan → exploit → report** pipeline and writes to `./reports/`:

- `report.md` — technical report (CVSS, CVE, remediation, Mermaid attack graph)
- `executive.md` — business-language executive report
- `findings.csv` — findings as CSV
- `graph.json` — the attack-path graph

Re-render the reports from a saved findings store at any time:

```bash
cargo run -p gandiva-cli -- report generate --output ./reports
```

### Multi-target / CIDR scanning

`--target` accepts a comma-separated list of hosts/URLs and IPv4 CIDR blocks, scanned with bounded concurrency:

```bash
cargo run -p gandiva-cli -- engage \
  --target "127.0.0.1:3000,127.0.0.1:9999" \
  --scope  "127.0.0.1,localhost" \
  --max-concurrency 5 \
  --max-hosts 254
```

### Web dashboard

```bash
# build the React SPA once (produces frontend/dist, which the server serves)
cd frontend && npm install && npm run build && cd ..

cargo run -p gandiva-cli -- serve --addr 127.0.0.1:8080
```

Open the address in a browser to launch engagements, **watch findings/charts/log stream in live**, **triage findings** (acknowledge / false-positive / fixed), toggle light/dark, and download the Executive / Technical / CSV reports. A no-JS server-rendered fallback lives at `/legacy`.

> If you skip the `npm run build` step the API still runs, but the SPA won't render. For UI development use `./run.sh ui` (Vite proxies the API to a dashboard on :8080).

---

## Configuration (environment variables)

| Variable | Effect |
|---|---|
| `ANTHROPIC_API_KEY` | Enables the live Claude backend for check decisions. Unset → deterministic stub (scans still run). |
| `GANDIVA_MODEL` | Override the model (default `claude-opus-5-5`). |
| `GANDIVA_DASHBOARD_PASSWORD` | Enables HTTP Basic auth on the dashboard (`GANDIVA_DASHBOARD_USER`, default `operator`). |
| `GANDIVA_FRONTEND_DIR` | Override the directory the dashboard serves the SPA from (default `./frontend/dist`). |
| `RUST_LOG` | Log level, e.g. `info`. |

---

## Scope & authorization

**Scope is always enforced** — every agent action is checked against `--scope` (a hard allow-list of exact hosts, IPs, `*.suffix` wildcards, and IPv4 CIDR blocks) before it runs; out-of-scope attempts are blocked and surfaced, never silently executed.

> ⚠️ Never point Gandiva at a target you don't own or don't have explicit authorization to test. The bundled Juice Shop container is the safe default for trying it out.
