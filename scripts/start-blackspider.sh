#!/usr/bin/env bash
# Start, inspect, or stop the BlackSpider Research VM honeypot, egress firewall,
# authenticated analyst API, and black-and-white React console.
#
# Usage:
#   ./scripts/start-blackspider.sh          # build & start everything
#   ./scripts/start-blackspider.sh status   # show container, firewall & UI status
#   ./scripts/start-blackspider.sh stop     # stop UI/API, containers, and firewall

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

STATE_DIR="$ROOT_DIR/.run"
DASHBOARD_PORT="${BLACKSPIDER_DASHBOARD_PORT:-3000}"
ANALYST_PORT="${BLACKSPIDER_ANALYST_PORT:-8787}"
OUTPUT_DIR="$ROOT_DIR/agent_output"

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found in PATH" >&2
        exit 1
    fi
}

run_sudo() {
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        echo "error: root or sudo is required to run: $*" >&2
        exit 1
    fi
}

ensure_env_file() {
    if [[ ! -f "$ROOT_DIR/.env" ]]; then
        local gen_pw gen_key
        gen_pw="$(openssl rand -base64 18 2>/dev/null || head -c 24 /dev/urandom | base64)"
        gen_key="$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        {
            printf 'DECOY_SSH_PASSWORD=%s\n' "$gen_pw"
            printf 'BLACKSPIDER_INTEGRITY_KEY=%s\n' "$gen_key"
            printf 'BLACKSPIDER_LIMIT_POLICY=rotate_and_prune\n'
        } > "$ROOT_DIR/.env"
        chmod 600 "$ROOT_DIR/.env"
        echo "[setup] Created .env with generated DECOY_SSH_PASSWORD and BLACKSPIDER_INTEGRITY_KEY"
    fi

    # Load .env safely for this script
    set -a
    # shellcheck disable=SC1091
    source "$ROOT_DIR/.env"
    set +a

    if [[ -z "${DECOY_SSH_PASSWORD:-}" ]]; then
        echo "error: DECOY_SSH_PASSWORD is empty in $ROOT_DIR/.env" >&2
        exit 1
    fi
}

stop_pid_file() {
    local pid_file="$1"
    local label="$2"
    if [[ -f "$pid_file" ]]; then
        local pid
        pid="$(cat "$pid_file" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 0.5
            kill -9 "$pid" 2>/dev/null || true
            echo "[stop] Stopped $label (pid $pid)"
        fi
        rm -f "$pid_file"
    fi
}

do_stop() {
    stop_pid_file "$STATE_DIR/dashboard.pid" "dashboard"
    stop_pid_file "$STATE_DIR/analyst.pid" "analyst API"
    if command -v docker >/dev/null 2>&1; then
        docker compose down || true
    fi
    if [[ -x "$ROOT_DIR/deploy/egress-firewall.sh" ]]; then
        run_sudo "$ROOT_DIR/deploy/egress-firewall.sh" remove || true
    fi
    echo "[stop] BlackSpider stack stopped."
}

do_status() {
    echo "=== Containers ==="
    docker compose ps || true
    echo ""
    echo "=== Egress Firewall ==="
    run_sudo "$ROOT_DIR/deploy/egress-firewall.sh" verify || true
    echo ""
    echo "=== Local UI & API ==="
    for pair in "dashboard:$DASHBOARD_PORT" "analyst:$ANALYST_PORT"; do
        local name="${pair%%:*}"
        local port="${pair##*:}"
        local pf="$STATE_DIR/${name}.pid"
        if [[ -f "$pf" ]] && kill -0 "$(cat "$pf")" 2>/dev/null; then
            echo "$name: running (pid $(cat "$pf"), http://127.0.0.1:$port/)"
        else
            echo "$name: stopped"
        fi
    done
}

do_start() {
    require_cmd docker
    require_cmd bun
    ensure_env_file

    mkdir -p "$OUTPUT_DIR" "$STATE_DIR"
    chmod 700 "$STATE_DIR"

    echo "[1/5] Preparing agent_output/ permissions..."
    # Allow writes from comm-agent under both native Docker Engine (UID 10001)
    # and Docker Desktop user-namespaced VirtioFS bind mounts.
    run_sudo chmod 0777 "$OUTPUT_DIR"

    echo "[2/5] Validating & starting Research VM Compose stack..."
    docker compose -f "$ROOT_DIR/docker-compose.yml" config --quiet
    docker compose up --build -d
    sleep 2
    if docker compose ps --status restarting --format '{{.Service}}' 2>/dev/null | grep -q 'comm-agent'; then
        echo "[warn] comm-agent is restarting; recent logs:" >&2
        docker compose logs --tail=30 comm-agent >&2 || true
    fi

    echo "[3/5] Applying & verifying default-deny egress firewall..."
    if ! run_sudo "$ROOT_DIR/deploy/egress-firewall.sh" apply || ! run_sudo "$ROOT_DIR/deploy/egress-firewall.sh" verify; then
        echo "[warn] Host egress-firewall.sh could not attach to br-honeynet (expected under Docker Desktop; required on bare-metal Linux Research VMs)." >&2
    fi

    echo "[4/5] Preparing frontend console..."
    (
        cd "$ROOT_DIR/frontend"
        if [[ ! -d node_modules ]]; then
            bun install --frozen-lockfile
        fi
        if [[ ! -d dist ]]; then
            bun run build
        fi
    )

    local dashboard_host="${BLACKSPIDER_DASHBOARD_HOST:-127.0.0.1}"
    stop_pid_file "$STATE_DIR/dashboard.pid" "dashboard"
    nohup env \
        NODE_ENV=production \
        HOST="$dashboard_host" \
        PORT="$DASHBOARD_PORT" \
        BLACKSPIDER_OUTPUT_DIR="$OUTPUT_DIR" \
        bun run "$ROOT_DIR/frontend/src/index.ts" \
        >"$STATE_DIR/dashboard.log" 2>&1 &
    echo $! > "$STATE_DIR/dashboard.pid"
    sleep 1
    if ! kill -0 "$(cat "$STATE_DIR/dashboard.pid")" 2>/dev/null; then
        echo "error: dashboard failed to start. Log:" >&2
        cat "$STATE_DIR/dashboard.log" >&2 || true
        exit 1
    fi

    echo "[5/5] Starting authenticated local analyst API..."
    stop_pid_file "$STATE_DIR/analyst.pid" "analyst API"
    local analyst_bin="$ROOT_DIR/target/release/blackspider"
    if [[ ! -x "$analyst_bin" ]]; then
        if command -v cargo >/dev/null 2>&1; then
            cargo build --release --locked --bin blackspider
        else
            analyst_bin=""
        fi
    fi

    if [[ -n "$analyst_bin" && -x "$analyst_bin" ]]; then
        local token_file="$STATE_DIR/analyst.token"
        if [[ ! -f "$token_file" ]]; then
            (openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n') > "$token_file"
            chmod 600 "$token_file"
        fi
        nohup "$analyst_bin" analyst \
            --bind "127.0.0.1:$ANALYST_PORT" \
            --output-dir "$OUTPUT_DIR" \
            --token-file "$token_file" \
            >"$STATE_DIR/analyst.log" 2>&1 &
        echo $! > "$STATE_DIR/analyst.pid"
    else
        echo "[warn] Release binary not found and cargo unavailable; skipping standalone analyst API."
    fi

    echo ""
    echo "BlackSpider Research VM is running:"
    echo "  - SSH Honeypot : ${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222 (user: deploy)"
    echo "  - Dashboard UI : http://$dashboard_host:$DASHBOARD_PORT/ (auto-polls agent_output/)"
    if [[ -f "$STATE_DIR/analyst.pid" ]]; then
        echo "  - Analyst API  : http://127.0.0.1:$ANALYST_PORT/ (token in $STATE_DIR/analyst.token)"
    fi
    echo "  - Logs & PIDs  : $STATE_DIR/"
    echo ""
    echo "Use SSH port-forwarding from your workstation to view the UI safely:"
    echo "  ssh -L $DASHBOARD_PORT:127.0.0.1:$DASHBOARD_PORT -L $ANALYST_PORT:127.0.0.1:$ANALYST_PORT <user>@<vm-ip>"
    echo ""
    echo "Commands: $0 status | $0 stop"
}

case "${1:-start}" in
    start|up)
        do_start
        ;;
    stop|down)
        do_stop
        ;;
    status)
        do_status
        ;;
    *)
        echo "Usage: $0 [start|stop|status]" >&2
        exit 1
        ;;
esac
