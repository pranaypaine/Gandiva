#!/usr/bin/env bash
#
# Gandiva convenience runner.
#
#   ./run.sh serve [--addr HOST:PORT] [--rebuild-ui]   Build the UI (if needed) and start the dashboard
#   ./run.sh scan  --target T --scope S [extra args]   Run a CLI engagement
#   ./run.sh demo  [--addr HOST:PORT]                  Start the Juice Shop target + dashboard
#   ./run.sh ui                                        Frontend dev server with hot reload
#   ./run.sh build-ui                                  Build the frontend only
#
# Env vars (all optional):
#   ANTHROPIC_API_KEY            Enable the live Claude decisioning backend (unset = deterministic stub)
#   GANDIVA_MODEL                Override the model (default claude-opus-5-5)
#   GANDIVA_DASHBOARD_PASSWORD   Enable HTTP Basic auth on the dashboard
#   RUST_LOG                     Log level (default: info)

set -euo pipefail

# Resolve repo root (directory of this script) so the script works from anywhere.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

: "${RUST_LOG:=info}"
export RUST_LOG

FRONTEND_DIR="$ROOT/frontend"
DIST_DIR="$FRONTEND_DIR/dist"

log() { printf '\033[1;34m[gandiva]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[gandiva] error:\033[0m %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is not installed but is required for this command."; }

build_ui() {
  need npm
  log "Building the frontend (frontend/dist)…"
  ( cd "$FRONTEND_DIR"
    if [ ! -d node_modules ]; then
      log "Installing frontend dependencies…"
      npm install
    fi
    npm run build
  )
  log "Frontend built."
}

ensure_ui() {
  if [ "${REBUILD_UI:-0}" = "1" ] || [ ! -f "$DIST_DIR/index.html" ]; then
    build_ui
  else
    log "Using existing frontend build at frontend/dist (pass --rebuild-ui to rebuild)."
  fi
}

# Pull a recognized flag out of the argument list without disturbing pass-through args.
REBUILD_UI=0
ADDR="127.0.0.1:8080"
parse_common() {
  local rest=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --rebuild-ui) REBUILD_UI=1; shift ;;
      --addr) ADDR="${2:?--addr needs a value}"; shift 2 ;;
      *) rest+=("$1"); shift ;;
    esac
  done
  REMAINING=("${rest[@]:-}")
}

cmd_serve() {
  parse_common "$@"
  need cargo
  ensure_ui
  if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    log "ANTHROPIC_API_KEY not set — using the deterministic stub backend."
  else
    log "Live Claude backend enabled (model: ${GANDIVA_MODEL:-claude-opus-5-5})."
  fi
  log "Starting dashboard on http://$ADDR  (Ctrl-C to stop)"
  exec cargo run --quiet -p gandiva-cli -- serve --addr "$ADDR"
}

cmd_scan() {
  need cargo
  [ "$#" -gt 0 ] || die "scan needs arguments, e.g. ./run.sh scan --target http://127.0.0.1:3000 --scope 127.0.0.1"
  log "Running engagement…"
  exec cargo run --quiet -p gandiva-cli -- engage "$@"
}

cmd_demo() {
  parse_common "$@"
  need cargo
  need docker
  log "Starting OWASP Juice Shop target (127.0.0.1:3000)…"
  docker compose -f docker/docker-compose.yml up -d
  ensure_ui
  log "Dashboard on http://$ADDR — create an engagement against http://127.0.0.1:3000 with scope 127.0.0.1"
  exec cargo run --quiet -p gandiva-cli -- serve --addr "$ADDR"
}

cmd_ui() {
  need npm
  ( cd "$FRONTEND_DIR"
    [ -d node_modules ] || npm install
    log "Starting Vite dev server (proxies /api to :8080 — run './run.sh serve' in another terminal)."
    exec npm run dev
  )
}

usage() {
  cat <<'EOF'
Gandiva convenience runner.

  ./run.sh serve [--addr HOST:PORT] [--rebuild-ui]   Build the UI (if needed) and start the dashboard
  ./run.sh scan  --target T --scope S [extra args]   Run a CLI engagement
  ./run.sh demo  [--addr HOST:PORT]                  Start the Juice Shop target + dashboard
  ./run.sh ui                                        Frontend dev server with hot reload
  ./run.sh build-ui                                  Build the frontend only

Env vars (all optional):
  ANTHROPIC_API_KEY            Enable the live Claude decisioning backend (unset = deterministic stub)
  GANDIVA_MODEL                Override the model (default claude-opus-5-5)
  GANDIVA_DASHBOARD_PASSWORD   Enable HTTP Basic auth on the dashboard
  RUST_LOG                     Log level (default: info)
EOF
}

main() {
  local sub="${1:-serve}"
  [ "$#" -gt 0 ] && shift || true
  case "$sub" in
    serve)    cmd_serve "$@" ;;
    scan)     cmd_scan "$@" ;;
    demo)     cmd_demo "$@" ;;
    ui)       cmd_ui "$@" ;;
    build-ui) build_ui ;;
    -h|--help|help) usage ;;
    *) die "unknown command '$sub' (try: serve, scan, demo, ui, build-ui, help)" ;;
  esac
}

main "$@"
