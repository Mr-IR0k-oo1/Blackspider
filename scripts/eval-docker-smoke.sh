#!/usr/bin/env bash
# BlackSpider Linux-only Docker & firewall smoke evaluation suite.
#
# Prerequisites (explicit):
#   - Dedicated Linux host or isolated VM (Docker Engine + Docker Compose v2)
#   - Root/sudo privileges for iptables/ip6tables bridge egress containment
#   - Tools on host: docker, iptables, ip6tables, ss, ssh, curl, python3
#   - Optional: DECOY_SSH_PASSWORD in .env (if omitted, generates a temporary test
#     password for the smoke run and cleans up ephemeral .env when --temp-env)
#
# Uses strictly benign/harmless commands and RFC 2606 / blocked sinkhole checks.
# Never stores live exploit payloads or targets external infrastructure.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

KEEP_STACK=0
WITH_SSH_SMOKE=1
TEMP_ENV=0
SMOKE_PASS="${DECOY_SSH_PASSWORD:-}"

usage() {
    cat <<'EOF'
Usage: ./scripts/eval-docker-smoke.sh [--keep] [--no-ssh-smoke]

Options:
  --keep          Keep containers and firewall rules running after evaluation.
  --no-ssh-smoke  Skip interactive SSH session login/telemetry checks (only
                  validates Compose, build, loopback bind, and egress firewall).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep) KEEP_STACK=1; shift ;;
        --no-ssh-smoke) WITH_SSH_SMOKE=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

check_prereqs() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        echo "SKIP/FAIL: Linux-only Docker/iptables smoke suite cannot run on $(uname -s)." >&2
        exit 1
    fi
    for bin in docker iptables ss curl python3; do
        command -v "$bin" >/dev/null 2>&1 || {
            echo "Missing prerequisite binary: $bin" >&2
            exit 1
        }
    done
    docker info >/dev/null 2>&1 || {
        echo "Docker daemon is unreachable for current user." >&2
        exit 1
    }
    if [[ "$WITH_SSH_SMOKE" -eq 1 ]]; then
        command -v ssh >/dev/null 2>&1 || {
            echo "Missing prerequisite binary for SSH smoke checks: ssh" >&2
            exit 1
        }
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
        sudo -n true >/dev/null 2>&1 || {
            echo "Warning: firewall rules require root/sudo; sudo may prompt." >&2
        }
    fi
}

cleanup() {
    if [[ "$KEEP_STACK" -eq 0 ]]; then
        echo "[smoke] Tearing down evaluation stack and temporary firewall rules..."
        sudo ./deploy/egress-firewall.sh remove >/dev/null 2>&1 || true
        docker compose down -v >/dev/null 2>&1 || true
        if [[ "$TEMP_ENV" -eq 1 ]]; then
            rm -f .env
        fi
    fi
}
trap cleanup EXIT

check_prereqs

if [[ ! -f .env ]]; then
    if [[ -z "$SMOKE_PASS" ]]; then
        SMOKE_PASS="$(python3 -c 'import secrets; print("eval-" + secrets.token_hex(8))')"
    fi
    printf 'DECOY_SSH_PASSWORD=%s\n' "$SMOKE_PASS" > .env
    TEMP_ENV=1
elif [[ -z "$SMOKE_PASS" ]]; then
    SMOKE_PASS="$(awk -F= '/^DECOY_SSH_PASSWORD=/{sub(/^[^=]*=/,""); print; exit}' .env)"
fi

if [[ -z "$SMOKE_PASS" ]]; then
    echo "DECOY_SSH_PASSWORD is empty in .env; cannot build honeypot image." >&2
    exit 1
fi

echo "[1/7] Validating default & research Compose configs..."
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.research.yml config --quiet

echo "[2/7] Preparing host output directory & starting local Compose stack..."
mkdir -p agent_output
if command -v sudo >/dev/null 2>&1; then
    sudo chown -R 10001 agent_output || true
fi
docker compose down -v >/dev/null 2>&1 || true
DECOY_SSH_PASSWORD="$SMOKE_PASS" docker compose up --build -d

echo "[3/7] Verifying localhost-only SSH bind (127.0.0.1:2222) and no wildcard listener..."
sleep 2
listeners="$(ss -tlnH | grep ':2222' || true)"
if ! echo "$listeners" | grep -q '127\.0\.0\.1:2222'; then
    echo "FAIL: expected loopback listener 127.0.0.1:2222, got: $listeners" >&2
    exit 1
fi
if echo "$listeners" | grep -Eq '(0\.0\.0\.0|\[::\]|\*):2222'; then
    echo "FAIL: wildcard SSH exposure detected in default profile: $listeners" >&2
    exit 1
fi
echo "PASS: SSH bound strictly to 127.0.0.1:2222"

echo "[4/7] Applying default-deny egress firewall and running egress verification..."
sudo ./deploy/egress-firewall.sh apply
./deploy/egress-firewall.sh verify

echo "[5/7] Checking decoy log privacy & permission boundaries..."
if docker exec -u deploy honeypot ls /var/log/sysstat >/dev/null 2>&1; then
    echo "FAIL: deploy user could list /var/log/sysstat" >&2
    exit 1
fi
if docker exec -u deploy honeypot cat /var/log/sysstat/auth.jsonl >/dev/null 2>&1; then
    echo "FAIL: deploy user could read /var/log/sysstat/auth.jsonl" >&2
    exit 1
fi
echo "PASS: /var/log/sysstat directory listing and auth.jsonl reads denied for deploy"

if [[ "$WITH_SSH_SMOKE" -eq 1 ]]; then
    echo "[6/7] Running harmless SSH auth + shell telemetry session..."
    python3 - "$SMOKE_PASS" <<'PY'
import os, pty, select, subprocess, sys, time

pw = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PubkeyAuthentication=no",
        "-p", "2222",
        "deploy@127.0.0.1",
    ])

buf = b""
sent_pw = False
cmds = [
    b"uname -a\n",
    b"crontab -l\n",
    b"ps aux\n",
    b"dW5hbWU=\n",
    b"curl -s --connect-timeout 2 https://eval-sink.example/ || true\n",
    b"exit\n",
]
cmd_idx = 0
deadline = time.time() + 25
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.5)
    if fd in r:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        low = buf.lower()
        if not sent_pw and b"password:" in low:
            os.write(fd, (pw + "\n").encode())
            sent_pw = True
            buf = b""
        elif sent_pw and cmd_idx < len(cmds) and (b"$ " in buf or b"# " in buf):
            os.write(fd, cmds[cmd_idx])
            cmd_idx += 1
            buf = b""
    elif sent_pw and cmd_idx >= len(cmds):
        break

_, status = os.waitpid(pid, 0)
PY
    sleep 2
    for f in auth_events.jsonl clean_events.jsonl command_telemetry.jsonl clean_syscalls.jsonl network_attempts.jsonl detections.jsonl storage_status.json; do
        if [[ ! -f "agent_output/$f" ]]; then
            echo "FAIL: expected cleaned output agent_output/$f missing" >&2
            exit 1
        fi
    done
    grep -q '"normalized_command":"uname"' agent_output/command_telemetry.jsonl
    grep -q '"trace_status":"simulated_persona"' agent_output/command_telemetry.jsonl
    grep -q '"eval-sink.example"' agent_output/network_attempts.jsonl
    grep -q 'BS-OBF-001' agent_output/detections.jsonl
    grep -q 'BS-C2-001' agent_output/detections.jsonl
    echo "PASS: auth, command lifecycle, persona separation, network/DNS attempt, and detection telemetry verified"
else
    echo "[6/7] Skipping interactive SSH smoke (--no-ssh-smoke specified)"
fi

echo "[7/7] Verifying storage telemetry, manifest integrity, and agent restart..."
docker compose exec -T comm-agent /usr/local/bin/blackspider storage >/dev/null
docker compose exec -T comm-agent /usr/local/bin/blackspider verify-integrity | grep -q '"status": "ok"'
docker compose restart comm-agent >/dev/null
sleep 2
docker compose exec -T comm-agent /usr/local/bin/blackspider verify-integrity | grep -q '"status": "ok"'
echo "PASS: storage status, integrity chain, and restart continuity verified"
