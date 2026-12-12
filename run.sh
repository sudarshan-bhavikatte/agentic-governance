#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# Safely parse .env without shell evaluation (preserves Cedar quotes like Agent::"support-bot")
load_dotenv() {
  local env_file="$1"
  [[ -f "$env_file" ]] || return 0
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" != *=* ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    # Strip matching outer single or double quotes only if the entire value is quoted
    if [[ "$val" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    # Do not clobber variables already set in the caller's environment
    if [[ -z "${!key+x}" ]]; then
      export "$key=$val"
    fi
  done < "$env_file"
}

load_dotenv "$ROOT_DIR/.env"

API_HOST="${AG_API_HOST:-127.0.0.1}"
API_PORT="${AG_API_PORT:-8000}"
STUDIO_PORT="${AG_STUDIO_PORT:-5173}"
AG_DB_PATH="${AG_DB_PATH:-$ROOT_DIR/governance.db}"
if [[ "$AG_DB_PATH" != ":memory:" && "$AG_DB_PATH" != /* ]]; then
  AG_DB_PATH="$ROOT_DIR/${AG_DB_PATH#./}"
fi
export AG_DB_PATH
export AG_BACKEND_URL="${AG_BACKEND_URL:-http://${API_HOST}:${API_PORT}}"

usage() {
  cat <<EOF
Usage: ./run.sh [command]

Commands:
  dev     Start Policy API (:${API_PORT}) and Studio UI (:${STUDIO_PORT}) [default]
  test    Run offline backend unit tests and MCP gateway integration tests
  bench   Run latency and adversarial prompt-injection benchmarks
  build   Build demo-mcp, gateway, and Studio UI
  help    Show this help message
EOF
}

ensure_deps() {
  if [[ ! -x "$ROOT_DIR/backend/.venv/bin/uvicorn" ]]; then
    echo "Installing backend dependencies..."
    uv sync --directory "$ROOT_DIR/backend"
  fi
  for pkg in demo-mcp gateway studio; do
    if [[ ! -d "$ROOT_DIR/$pkg/node_modules" ]]; then
      npm --prefix "$ROOT_DIR/$pkg" install
    fi
  done
}

build_all() {
  for pkg in demo-mcp gateway studio; do
    npm --prefix "$ROOT_DIR/$pkg" run build
  done
}

run_dev() {
  ensure_deps
  for pkg in demo-mcp gateway; do
    if [[ ! -f "$ROOT_DIR/$pkg/dist/index.js" ]]; then
      npm --prefix "$ROOT_DIR/$pkg" run build
    fi
  done

  local backend_pid=""
  local studio_pid=""

  cleanup() {
    trap - EXIT INT TERM
    echo ""
    echo "Shutting down..."
    [[ -n "$studio_pid" ]] && kill "$studio_pid" 2>/dev/null || true
    [[ -n "$backend_pid" ]] && kill "$backend_pid" 2>/dev/null || true
    wait 2>/dev/null || true
  }
  trap cleanup EXIT INT TERM

  echo "Starting Policy & Decision API on http://${API_HOST}:${API_PORT} (DB: ${AG_DB_PATH})..."
  (
    cd "$ROOT_DIR/backend"
    exec "$ROOT_DIR/backend/.venv/bin/uvicorn" app.main:create_app \
      --factory --reload --host "$API_HOST" --port "$API_PORT"
  ) &
  backend_pid=$!

  echo "Starting Studio UI on http://localhost:${STUDIO_PORT}..."
  (
    cd "$ROOT_DIR/studio"
    exec "$ROOT_DIR/studio/node_modules/.bin/vite" --port "$STUDIO_PORT"
  ) &
  studio_pid=$!

  echo ""
  echo "Agentic Governance running:"
  echo "  Policy API : http://${API_HOST}:${API_PORT} (docs: /docs)"
  echo "  Studio UI  : http://localhost:${STUDIO_PORT}"
  echo "  MCP Gateway (stdio, run by your MCP client):"
  echo "    UPSTREAM_API_KEY=\${UPSTREAM_API_KEY:-demo-key} node $ROOT_DIR/gateway/dist/index.js"
  echo ""
  echo "Press Ctrl+C to stop."

  wait -n "$backend_pid" "$studio_pid"
}

run_tests() {
  ensure_deps
  npm --prefix "$ROOT_DIR/demo-mcp" run build
  "$ROOT_DIR/backend/.venv/bin/pytest" -v "$ROOT_DIR/backend/tests/"
  npm --prefix "$ROOT_DIR/gateway" test
}

run_benchmarks() {
  ensure_deps
  npm --prefix "$ROOT_DIR/demo-mcp" run build
  npm --prefix "$ROOT_DIR/gateway" run build
  "$ROOT_DIR/backend/.venv/bin/python" "$ROOT_DIR/benchmarks/latency.py" --requests 300
  "$ROOT_DIR/backend/.venv/bin/python" "$ROOT_DIR/benchmarks/adversarial_eval.py"
}

case "${1:-dev}" in
  dev) run_dev ;;
  test) run_tests ;;
  bench) run_benchmarks ;;
  build) ensure_deps && build_all ;;
  help|-h|--help) usage ;;
  *)
    echo "Unknown command: $1" >&2
    usage >&2
    exit 1
    ;;
esac
