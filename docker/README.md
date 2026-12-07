# Local demo target

This brings up [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) on `127.0.0.1:3000` only, as a self-authorized local target for the M0 vertical slice.

```bash
docker compose -f docker/docker-compose.yml up -d
```

Scope for engagements against this target must be restricted to `127.0.0.1`/`localhost` — never point Gandiva at a target you don't own or have explicit authorization to test.

```bash
cargo run -p gandiva-cli -- engage --target http://127.0.0.1:3000 --scope "127.0.0.1,localhost"
cargo run -p gandiva-cli -- report generate --output ./reports
```

## Multi-target / CIDR scanning

`--target` accepts a comma-separated list of hosts/URLs and IPv4 CIDR blocks (expanded and capped at 254 hosts by default via `--max-hosts`), scanned with bounded concurrency (`--max-concurrency`, default 5):

```bash
cargo run -p gandiva-cli -- engage \
  --target "127.0.0.1:3000,127.0.0.1:9999" \
  --scope "127.0.0.1,localhost" \
  --max-concurrency 5
```

This writes per-target `findings.json`/`report.md` under `--reports-root` (default `./reports`), plus aggregate `report.md` (technical, with an attack-path Mermaid diagram), `executive.md` (business-language), `findings.csv`, and `graph.json` at the paths given by `--report-path`.

## Web dashboard

The dashboard is a React SPA served by the Rust binary, so build the frontend once first (or use `./run.sh serve` / `./run.sh demo`, which do it for you):

```bash
cd frontend && npm install && npm run build && cd ..
cargo run -p gandiva-cli -- serve --addr 127.0.0.1:8080
```

Binds to localhost only by default — this is the tool's control plane, not something to expose publicly. Open the address in a browser to launch engagements, watch findings/charts/log stream in live over SSE, triage findings, and download the Executive/Technical/CSV reports. Optional HTTP Basic auth via `GANDIVA_DASHBOARD_PASSWORD`.
