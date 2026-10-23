# Gandiva — Documentation

This is the complete reference for building, running, and operating Gandiva. For the high-level product vision see [Product.md](Product.md); for a quick start see [Readme.md](Readme.md). This document goes deeper: every command, every flag, the local demo target, the web dashboard, and the project's internal structure.

> **Safety first.** Gandiva performs real network actions (port scans, HTTP requests, login attempts, exploit confirmation). Every action is checked against `--scope` before it runs, and out-of-scope attempts are blocked and logged — but that guardrail only protects you if you set scope correctly. Never point Gandiva at a target you don't own or don't have explicit written authorization to test.

---

## Table of contents

1. [Prerequisites](#1-prerequisites)
2. [Getting the code](#2-getting-the-code)
3. [Building the project](#3-building-the-project)
4. [Project structure](#4-project-structure)
5. [Running the local demo target (Docker)](#5-running-the-local-demo-target-docker)
6. [CLI reference](#6-cli-reference)
   - [`gandiva engage`](#gandiva-engage)
   - [`gandiva report generate`](#gandiva-report-generate)
   - [`gandiva serve`](#gandiva-serve)
7. [Step-by-step: your first scan](#7-step-by-step-your-first-scan)
8. [Multi-target and CIDR scanning](#8-multi-target-and-cidr-scanning)
9. [Scope rules (read this before scanning anything)](#9-scope-rules-read-this-before-scanning-anything)
10. [Web dashboard](#10-web-dashboard)
11. [Understanding the output (findings, reports, attack graph)](#11-understanding-the-output-findings-reports-attack-graph)
12. [Logging and troubleshooting](#12-logging-and-troubleshooting)
13. [Running tests](#13-running-tests)
14. [Continuous integration](#14-continuous-integration)
15. [Tearing everything down / cleanup](#15-tearing-everything-down--cleanup)
16. [FAQ](#16-faq)

---

## 1. Prerequisites

| Tool | Why you need it | Check it's installed |
|---|---|---|
| Rust (stable toolchain) | Building and running every Gandiva component | `cargo --version` |
| Docker + Docker Compose | Running the local demo target (OWASP Juice Shop) | `docker --version` |
| A web browser | Using the dashboard (`gandiva serve`) | — |

Gandiva has no other system dependencies. There is no separate JS/Node build step — the web dashboard's CSS is hand-written and its one external library (`vis-network`, for the attack graph) is loaded from a CDN at page-load time.

If you don't have Rust installed:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

If you don't have Docker installed, follow the [official Docker install instructions](https://docs.docker.com/get-docker/) for your platform — the demo target step is optional, but recommended the first time you run Gandiva.

---

## 2. Getting the code

```bash
git clone <repo-url> gandiva
cd gandiva
```

(If you already have the repo locally, just `cd` into it.)

---

## 3. Building the project

Gandiva is a Cargo workspace with five crates. Build everything from the repo root:

```bash
cargo build --workspace
```

For an optimized binary (slower to compile, faster to run):

```bash
cargo build --workspace --release
```

The CLI binary is named `gandiva`. After a debug build it's at `target/debug/gandiva`; after a release build, `target/release/gandiva`. You can either run it directly or use `cargo run -p gandiva-cli -- <args>` (used throughout this document, since it rebuilds automatically when you change code).

To check your build is healthy:

```bash
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All three should complete with no errors or warnings.

---

## 4. Project structure

```
gandiva/
├── Cargo.toml                 # workspace definition + shared dependency versions
├── crates/
│   ├── gandiva-core/          # domain types: Scope, Finding, EngagementState,
│   │                          # FindingsStore, AttackGraph, target expansion,
│   │                          # Markdown report rendering, progress events
│   ├── gandiva-model/         # ModelBackend trait + a deterministic stub backend
│   ├── gandiva-agent/         # Agent trait, the 4 built-in agents (Recon, VulnScan,
│   │                          # Exploit, Report), Orchestrator, bounded-parallel
│   │                          # multi-target campaign runner
│   ├── gandiva-web/           # axum + askama web dashboard (server-rendered HTML,
│   │                          # SSE live progress, attack-graph viewer, report view)
│   └── gandiva-cli/           # the `gandiva` binary — engage / report / serve
├── docker/
│   ├── docker-compose.yml     # local Juice Shop demo target (127.0.0.1:3000 only)
│   └── README.md
├── reports/                   # default output directory (gitignored, created on demand)
├── images/                    # logo etc.
├── Product.md                 # product vision / roadmap
└── Readme.md                  # quick-start
```

The pipeline run against any one target is always: **Recon → VulnScan → Exploit → Report**. Recon does a bounded TCP port scan plus an HTTP fingerprint; VulnScan runs a small number of real checks (missing security headers, reflected-XSS probe, default-credentials check); Exploit re-confirms any unconfirmed finding with a live proof-of-concept before it's reported as exploitable; Report persists findings and renders the Markdown/JSON output.

---

## 5. Running the local demo target (Docker)

Gandiva ships with a docker-compose file that brings up [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) — an intentionally vulnerable web app — bound to `127.0.0.1` only, so it's safe to scan without needing authorization from anyone else.

**Start it:**

```bash
docker compose -f docker/docker-compose.yml up -d
```

**Confirm it's up** (it usually takes a couple of seconds):

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:3000/
# 200
```

Or just open `http://127.0.0.1:3000` in a browser.

**View its logs** (useful if it doesn't come up):

```bash
docker compose -f docker/docker-compose.yml logs -f
```

**Stop it:**

```bash
docker compose -f docker/docker-compose.yml down
```

**Stop and remove its data/volumes:**

```bash
docker compose -f docker/docker-compose.yml down -v
```

You can run Gandiva against any target you're authorized to test, not just this one — see [Section 9](#9-scope-rules-read-this-before-scanning-anything). This container is just the easiest way to try Gandiva safely on your own machine with zero setup.

---

## 6. CLI reference

All commands are run as `cargo run -p gandiva-cli -- <command> [flags]`, or `./target/debug/gandiva <command> [flags]` / `./target/release/gandiva <command> [flags]` if you've built the binary directly.

Global: set `RUST_LOG=info` (or `debug`, `warn`) in the environment to control log verbosity — Gandiva uses `tracing` and logs every agent action, every scope check, and every scope violation.

### `gandiva engage`

Runs the Recon → VulnScan → Exploit → Report pipeline against one or more targets.

```bash
gandiva engage --target <TARGET_SPEC> --scope <SCOPE_SPEC> [OPTIONS]
```

| Flag | Required | Default | Description |
|---|---|---|---|
| `--target` | yes | — | Comma-separated list of hosts/URLs and/or IPv4 CIDR blocks. See [Section 8](#8-multi-target-and-cidr-scanning). |
| `--scope` | yes | — | Comma-separated allow-list (exact hosts, `*.suffix` wildcards, or CIDR blocks). Every target must be covered or it's blocked. See [Section 9](#9-scope-rules-read-this-before-scanning-anything). |
| `--reports-root` | no | `./reports` | Root directory under which each target gets its own `<slug>/findings.json` and `<slug>/report.md`. |
| `--findings-path` | no | `./reports/findings.json` | Aggregate findings store across **all** targets in this engagement. |
| `--report-path` | no | `./reports/report.md` | Aggregate Markdown report (includes an attack-path section) across all targets. A sibling `graph.json` is written next to it. |
| `--max-concurrency` | no | `5` | How many targets are scanned at the same time. |
| `--max-hosts` | no | `254` | Safety cap on the number of hosts a `--target` spec is allowed to expand to (relevant when using CIDR blocks) — rejected immediately, before any network action, if exceeded. |

**Examples:**

```bash
# Single target
gandiva engage --target http://127.0.0.1:3000 --scope "127.0.0.1,localhost"

# Multiple explicit targets, run 2 at a time
gandiva engage \
  --target "127.0.0.1:3000,127.0.0.1:8080" \
  --scope "127.0.0.1,localhost" \
  --max-concurrency 2

# A /30 CIDR block (4 addresses) inside a /24 scope
gandiva engage \
  --target "10.0.0.0/30" \
  --scope "10.0.0.0/24" \
  --max-hosts 254
```

On completion it prints a one-line summary (target count, failures, finding count) and writes:
- `<reports-root>/<slug>/findings.json` and `<reports-root>/<slug>/report.md` per target
- `<report-path>` — the aggregate Markdown report (executive summary + per-finding detail + attack-path Mermaid diagram)
- `<report-path>`'s sibling `graph.json` — the same attack graph as machine-readable JSON

If any target failed (most commonly a scope violation), the failures are printed to stderr with the reason, and the finding count for that target is `0` rather than silently appearing as "nothing found".

### `gandiva report generate`

Re-renders the Markdown report from a previously saved findings store, without re-running any scan.

```bash
gandiva report generate [OPTIONS]
```

| Flag | Default | Description |
|---|---|---|
| `--findings-path` | `./reports/findings.json` | The findings store to read. |
| `--output` | `./reports` | Directory to write `report.md` into. |

```bash
gandiva report generate --findings-path ./reports/findings.json --output ./reports
```

This report has no attack-path section (the graph is only built from a live engagement's in-memory state, not from the on-disk findings store) — use `gandiva engage`'s own output, or the dashboard's report view, if you want the graph included.

### `gandiva serve`

Launches the web dashboard.

```bash
gandiva serve [--addr <HOST:PORT>]
```

| Flag | Default | Description |
|---|---|---|
| `--addr` | `127.0.0.1:8080` | Address to bind. Defaults to localhost-only — this is a pentesting tool's control plane, not something to expose on a network. Only change this if you understand the exposure (see [Section 10](#10-web-dashboard)). |

```bash
gandiva serve
gandiva serve --addr 127.0.0.1:9000
```

Then open the address in a browser. Stop the server with `Ctrl+C`.

---

## 7. Step-by-step: your first scan

This walks through everything from a clean checkout to a finished report.

```bash
# 1. Build
cargo build --workspace

# 2. Bring up the safe local target
docker compose -f docker/docker-compose.yml up -d

# 3. Wait for it to be ready
until curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:3000/ | grep -q 200; do sleep 1; done
echo "target is up"

# 4. Run the engagement
RUST_LOG=info cargo run -p gandiva-cli -- engage \
  --target http://127.0.0.1:3000 \
  --scope "127.0.0.1,localhost"

# 5. Read the report
cat reports/report.md

# 6. Look at the attack graph
cat reports/graph.json

# 7. (optional) Re-render the report later without rescanning
cargo run -p gandiva-cli -- report generate --output ./reports

# 8. Tear down the demo target when you're done
docker compose -f docker/docker-compose.yml down
```

Expected result against the unmodified Juice Shop image: a `SecurityMisconfiguration` finding (missing `content-security-policy` header) and a `BrokenAuthentication` finding (default admin credentials accepted) — both real, both reproducible with the exact `curl`/HTTP steps printed in the report.

---

## 8. Multi-target and CIDR scanning

`--target` accepts a comma-separated list where each entry is **either**:
- a literal host or URL (`127.0.0.1`, `127.0.0.1:8080`, `http://example.local`), or
- an IPv4 CIDR block (`10.0.0.0/24`), which is expanded into its individual usable host addresses (network/broadcast addresses excluded for blocks larger than a /31).

```bash
gandiva engage --target "127.0.0.1:3000,10.0.0.0/30" --scope "127.0.0.1,10.0.0.0/24"
```

Two safety mechanisms apply automatically:

1. **`--max-hosts` (default 254)** — the total expanded target count is checked *before* any expansion happens or any network action runs. A spec like `10.0.0.0/8` (16.7 million hosts) is rejected immediately with a clear error, rather than silently kicking off a huge scan.
2. **`--max-concurrency` (default 5)** — only this many targets are scanned at once, regardless of how many were expanded. Each target gets bounded HTTP/TCP timeouts internally, so an unreachable host fails fast instead of hanging the whole campaign.

Every expanded host still goes through the same per-host scope check as a single-target run — expanding a CIDR target list never bypasses scope (see next section).

---

## 9. Scope rules (read this before scanning anything)

`--scope` is a comma-separated allow-list. Each entry can be:

| Pattern form | Example | Matches |
|---|---|---|
| Exact host | `localhost` | `localhost`, `localhost:3000` (port is ignored for matching) |
| Exact IP | `127.0.0.1` | `127.0.0.1`, `127.0.0.1:8080` |
| Wildcard subdomain | `*.example.com` | `example.com`, `api.example.com` (not `api.evil.com`) |
| IPv4 CIDR block | `10.0.0.0/24` | Any IP inside that block |

**Every single network action** any agent takes — TCP connect, HTTP request, login attempt, exploit PoC — is checked against scope immediately before it executes. If the check fails:
- The action is **not** performed.
- A warning is logged (`blocked out-of-scope action`, with the host and the allowed list).
- The pipeline for that target stops and is recorded as **failed**, with the scope-violation message as the reason — both in the CLI's stderr output and in the dashboard's per-target status table. It is never silently presented as "scanned, found nothing."

There is no override flag. If you need to scan something, it must be explicitly listed (or covered by a wildcard/CIDR) in `--scope`.

---

## 10. Web dashboard

```bash
cargo run -p gandiva-cli -- serve --addr 127.0.0.1:8080
```

Open `http://127.0.0.1:8080` in a browser. Pages:

| Page | URL | What it shows |
|---|---|---|
| Home | `/` | A form to start a new engagement (targets, scope, max concurrency) and a table of past/current campaigns with status. |
| Campaign detail | `/campaigns/:id` | Live status, per-target status table, findings table, attack-path graph, and a live-updating log panel (via Server-Sent Events) while the campaign runs. |
| Report | `/campaigns/:id/report` | A dedicated, styled report view: executive summary (severity counts), the attack-path graph, and full per-finding detail (evidence + reproduction steps) — viewable as soon as the campaign exists, not just once it's finished. |

Submitting the form on the home page is equivalent to running `gandiva engage` with the same target/scope/concurrency values — it calls the exact same underlying campaign runner the CLI uses, so behavior (including scope enforcement) is identical between the two interfaces.

**Security note:** the dashboard binds to `127.0.0.1` by default and has no authentication. It is a local control plane for the person running scans, not a multi-user service — don't change `--addr` to bind to a non-loopback address unless you've separately secured access to it (e.g. behind a VPN or reverse proxy with auth), since anyone who can reach it can launch scans.

---

## 11. Understanding the output (findings, reports, attack graph)

Every engagement (CLI or dashboard) produces the same three kinds of artifact:

- **`findings.json`** — the raw list of findings (id, target, category, severity, title, evidence, reproduction steps, discovery timestamp), one file per target plus one aggregate file. Machine-readable, used to re-render reports later without rescanning.
- **`report.md`** / the dashboard's report view — human-readable: an executive summary (finding counts by severity), then full technical detail per finding, then an attack-path section.
- **`graph.json`** — the attack-path graph as nodes/edges (`Target → Recon → Finding → Confirmed`). Built strictly from steps that actually executed — there are no fabricated cross-target or "could lead to" edges; if it's in the graph, Gandiva actually did it.

Severity levels, low to high: `Info`, `Low`, `Medium`, `High`, `Critical`. A finding's title containing "(unconfirmed)" means VulnScan detected a signal but Exploit either hasn't run yet or couldn't reproduce it live; "Confirmed ... (exploitable)" means the Exploit agent independently re-verified it with a real proof-of-concept.

---

## 12. Logging and troubleshooting

Gandiva uses `tracing` for structured logs. Control verbosity with `RUST_LOG`:

```bash
RUST_LOG=info cargo run -p gandiva-cli -- engage --target ... --scope ...
RUST_LOG=debug cargo run -p gandiva-cli -- engage --target ... --scope ...   # very verbose
RUST_LOG=warn cargo run -p gandiva-cli -- serve                              # quiet
```

Common issues:

| Symptom | Likely cause | Fix |
|---|---|---|
| `Error: host '...' is out of scope` | Target isn't covered by `--scope` | Add it to `--scope`, or fix a typo/CIDR mismatch |
| `Error: target spec expands to N hosts, exceeding the safety cap of 254` | A CIDR block is larger than `--max-hosts` | Narrow the CIDR block, or raise `--max-hosts` deliberately if you really mean to scan that many hosts |
| `engage` against the demo target produces 0 findings | Juice Shop isn't up yet, or was already up with a different state | `docker compose -f docker/docker-compose.yml ps` to check it's running; `curl http://127.0.0.1:3000/` to confirm it responds |
| A target in a multi-target run takes a long time | Reaching an unresponsive host; bounded by internal HTTP/TCP timeouts (a few seconds per check) but several checks run per target | Expected for dead hosts in a CIDR scan; lower `--max-hosts` or be patient — it will not hang indefinitely |
| Dashboard page won't load | `gandiva serve` isn't running, or you're hitting the wrong port | Check the process is running and the `--addr` you used |

---

## 13. Running tests

```bash
# Fast tests only (skips tests that need the Docker demo target)
cargo test --workspace

# Everything, including tests that need the live Juice Shop container
docker compose -f docker/docker-compose.yml up -d
cargo test --workspace -- --include-ignored
```

Tests marked `#[ignore]` in `crates/gandiva-agent/tests/` (`pipeline.rs`, `campaign.rs`) require the Docker target from Section 5 — they run a real pipeline/campaign against it and assert on real findings.

Lint/format checks (also run in CI):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

---

## 14. Continuous integration

`.github/workflows/ci.yml` runs on every push/PR: `cargo fmt --check`, `cargo build --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`. It does not run the Docker-dependent `#[ignore]`d tests.

---

## 15. Tearing everything down / cleanup

```bash
# Stop the dashboard
# (Ctrl+C in the terminal running `gandiva serve`, or:)
pkill -f "gandiva serve"

# Stop and remove the demo target
docker compose -f docker/docker-compose.yml down -v

# Remove generated reports/findings (safe to delete any time)
rm -rf reports/*

# Full rebuild from scratch
cargo clean
cargo build --workspace
```

---

## 16. FAQ

**Can I scan a real external target?**
Yes, if you have explicit authorization. Set `--target` and `--scope` to the actual target — there's nothing demo-specific about the pipeline. The Docker target in this repo is only provided as a safe, zero-authorization-needed way to try Gandiva.

**Why didn't Exploit confirm my finding?**
The Exploit agent only re-runs the specific PoC it knows about (currently a reflected-XSS replay) against findings explicitly marked "(unconfirmed)". Other finding types (e.g. missing headers, default creds) are reported directly by VulnScan since they're already concrete evidence, not signals needing confirmation.

**Where do I change which checks run?**
Each agent lives in `crates/gandiva-agent/src/agents/` (`recon.rs`, `vulnscan.rs`, `exploit.rs`, `report.rs`). They're plain Rust implementing the `Agent` trait — there's no plugin system yet, so adding a check means adding code there.

**Does the model backend call out to a real LLM?**
Not yet. `gandiva-model::StubModelBackend` is a deterministic stand-in (it always returns `"run"`), wired behind the `ModelBackend` trait so a real backend can be substituted later without touching agent code.
