![Gandiva Logo](./images/logo.png)
> A mythlogical weapon that had the ability to throw infinite arrows.
> A veponiized system that can penetrate into system


> **Full documentation:** see [DOCUMENTATION.md](DOCUMENTATION.md) for the complete reference — every CLI flag, the Docker demo target, multi-target/CIDR scanning, scope rules, the web dashboard, troubleshooting, and more. This file is just a quick start.

## Running Gandiva

### Prerequisites

- Rust (stable toolchain) — `cargo build` works from the repo root
- Docker — only needed to run the local demo target

### Build

```bash
cargo build --workspace
```

### Try it against a local target

Bring up a local, intentionally-vulnerable target (OWASP Juice Shop, bound to `127.0.0.1` only):

```bash
docker compose -f docker/docker-compose.yml up -d
```

Run the recon -> vulnscan -> exploit -> report pipeline against it:

```bash
cargo run -p gandiva-cli -- engage \
  --target http://127.0.0.1:3000 \
  --scope "127.0.0.1,localhost"
```

Re-render the Markdown report from the saved findings at any time:

```bash
cargo run -p gandiva-cli -- report generate --output ./reports
```

### Multi-target / CIDR scanning

`--target` accepts a comma-separated list of hosts/URLs and IPv4 CIDR blocks, scanned with bounded concurrency:

```bash
cargo run -p gandiva-cli -- engage \
  --target "127.0.0.1:3000,127.0.0.1:9999" \
  --scope "127.0.0.1,localhost" \
  --max-concurrency 5 \
  --max-hosts 254
```

This writes per-target `findings.json`/`report.md` under `--reports-root` (default `./reports`), plus an aggregate `report.md` (with an attack-path graph) and `graph.json`.

### Web dashboard

```bash
cargo run -p gandiva-cli -- serve --addr 127.0.0.1:8080
```

Binds to localhost only by default. Open the address in a browser to submit engagements, watch live progress, and view the attack-path graph and findings.

**Scope is always enforced** — every agent action is checked against `--scope` before it runs. Never point Gandiva at a target you don't own or don't have explicit authorization to test.