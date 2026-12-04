#!/usr/bin/env bash
# Host/VM default-deny egress firewall for the BlackSpider honeypot bridge.
#
# Enforces containment on the Linux host/VM without using privileged containers
# or host networking:
# - Allows ONLY established TCP reply packets from honeypot port 22 (ssh).
# - Rate-limits kernel LOG telemetry ("BLACKSPIDER_EGRESS_DROP: ") then DROPs
#   all new outbound TCP, UDP, DNS, ICMP, LAN/RFC1918, cloud metadata, and
#   host/Docker service access from br-honeynet (172.30.99.0/24).
# - Blackholes the dummy Docker DNS upstream (192.0.2.53/32) so dockerd's
#   127.0.0.11 forwarder cannot emit host DNS lookups.

set -euo pipefail

HONEYPOT_BRIDGE="${HONEYPOT_BRIDGE:-br-honeynet}"
HONEYPOT_SUBNET="${HONEYPOT_SUBNET:-172.30.99.0/24}"
HONEYPOT_DNS_SINKHOLE="${HONEYPOT_DNS_SINKHOLE:-192.0.2.53}"
HONEYPOT_CONTAINER="${HONEYPOT_CONTAINER:-honeypot}"
HONEYPOT_NETWORK="${HONEYPOT_NETWORK:-blackspider_honeynet}"

FWD_CHAIN="BS_EGRESS_FWD"
IN_CHAIN="BS_EGRESS_IN"
OUT_CHAIN="BS_DNS_SINK"
FWD6_CHAIN="BS_EGRESS_FWD6"
IN6_CHAIN="BS_EGRESS_IN6"

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "error: run as root (sudo $0 $*)" >&2
        exit 1
    fi
}

ensure_chain() {
    local tool="$1"
    local chain="$2"
    "$tool" -N "$chain" 2>/dev/null || true
    "$tool" -F "$chain"
}

ensure_jump_top() {
    local tool="$1"
    local parent="$2"
    shift 2
    while "$tool" -C "$parent" "$@" 2>/dev/null; do
        "$tool" -D "$parent" "$@"
    done
    "$tool" -I "$parent" 1 "$@"
}

delete_jump_if_present() {
    local tool="$1"
    local parent="$2"
    shift 2
    while "$tool" -C "$parent" "$@" 2>/dev/null; do
        "$tool" -D "$parent" "$@"
    done
}

apply_rules() {
    require_root "$@"

    if ! iptables -L DOCKER-USER -n >/dev/null 2>&1; then
        echo "note: DOCKER-USER chain not present yet; creating it before Docker starts." >&2
        iptables -N DOCKER-USER
    fi

    # 1. FORWARD containment (internet, LAN, cloud metadata, other Docker bridges).
    ensure_chain iptables "$FWD_CHAIN"
    iptables -A "$FWD_CHAIN" -p tcp --sport 22 -m conntrack --ctstate ESTABLISHED -j RETURN
    iptables -A "$FWD_CHAIN" -m limit --limit 30/min --limit-burst 60 \
        -j LOG --log-prefix "BLACKSPIDER_EGRESS_DROP: " --log-level 4
    iptables -A "$FWD_CHAIN" -j DROP

    ensure_jump_top iptables DOCKER-USER -s "$HONEYPOT_SUBNET" -j "$FWD_CHAIN"
    ensure_jump_top iptables DOCKER-USER -i "$HONEYPOT_BRIDGE" -j "$FWD_CHAIN"

    # 2. INPUT containment (host bridge gateway, host services, published ports on host IP).
    ensure_chain iptables "$IN_CHAIN"
    iptables -A "$IN_CHAIN" -p tcp --sport 22 -m conntrack --ctstate ESTABLISHED -j ACCEPT
    iptables -A "$IN_CHAIN" -m limit --limit 30/min --limit-burst 60 \
        -j LOG --log-prefix "BLACKSPIDER_EGRESS_DROP: " --log-level 4
    iptables -A "$IN_CHAIN" -j DROP

    ensure_jump_top iptables INPUT -s "$HONEYPOT_SUBNET" -j "$IN_CHAIN"
    ensure_jump_top iptables INPUT -i "$HONEYPOT_BRIDGE" -j "$IN_CHAIN"

    # 3. Sinkhole Docker embedded DNS (127.0.0.11 -> 192.0.2.53) on the host.
    ensure_chain iptables "$OUT_CHAIN"
    iptables -A "$OUT_CHAIN" -m limit --limit 30/min --limit-burst 60 \
        -j LOG --log-prefix "BLACKSPIDER_DNS_SINK_DROP: " --log-level 4
    iptables -A "$OUT_CHAIN" -j DROP
    ensure_jump_top iptables OUTPUT -d "${HONEYPOT_DNS_SINKHOLE}/32" -j "$OUT_CHAIN"
    ip route replace blackhole "${HONEYPOT_DNS_SINKHOLE}/32"

    # 4. IPv6 defense-in-depth drop on the honeypot bridge if ip6tables is available.
    if command -v ip6tables >/dev/null 2>&1; then
        ensure_chain ip6tables "$IN6_CHAIN"
        ip6tables -A "$IN6_CHAIN" -m limit --limit 30/min --limit-burst 60 \
            -j LOG --log-prefix "BLACKSPIDER_EGRESS6_DROP: " --log-level 4
        ip6tables -A "$IN6_CHAIN" -j DROP
        ensure_jump_top ip6tables INPUT -i "$HONEYPOT_BRIDGE" -j "$IN6_CHAIN"

        if ip6tables -L DOCKER-USER -n >/dev/null 2>&1; then
            ensure_chain ip6tables "$FWD6_CHAIN"
            ip6tables -A "$FWD6_CHAIN" -m limit --limit 30/min --limit-burst 60 \
                -j LOG --log-prefix "BLACKSPIDER_EGRESS6_DROP: " --log-level 4
            ip6tables -A "$FWD6_CHAIN" -j DROP
            ensure_jump_top ip6tables DOCKER-USER -i "$HONEYPOT_BRIDGE" -j "$FWD6_CHAIN"
        fi
    fi

    echo "Applied BlackSpider default-deny egress firewall on bridge=${HONEYPOT_BRIDGE} subnet=${HONEYPOT_SUBNET}."
}

remove_rules() {
    require_root "$@"

    delete_jump_if_present iptables DOCKER-USER -i "$HONEYPOT_BRIDGE" -j "$FWD_CHAIN"
    delete_jump_if_present iptables DOCKER-USER -s "$HONEYPOT_SUBNET" -j "$FWD_CHAIN"
    iptables -F "$FWD_CHAIN" 2>/dev/null || true
    iptables -X "$FWD_CHAIN" 2>/dev/null || true

    delete_jump_if_present iptables INPUT -i "$HONEYPOT_BRIDGE" -j "$IN_CHAIN"
    delete_jump_if_present iptables INPUT -s "$HONEYPOT_SUBNET" -j "$IN_CHAIN"
    iptables -F "$IN_CHAIN" 2>/dev/null || true
    iptables -X "$IN_CHAIN" 2>/dev/null || true

    delete_jump_if_present iptables OUTPUT -d "${HONEYPOT_DNS_SINKHOLE}/32" -j "$OUT_CHAIN"
    iptables -F "$OUT_CHAIN" 2>/dev/null || true
    iptables -X "$OUT_CHAIN" 2>/dev/null || true
    ip route del blackhole "${HONEYPOT_DNS_SINKHOLE}/32" 2>/dev/null || true

    if command -v ip6tables >/dev/null 2>&1; then
        delete_jump_if_present ip6tables INPUT -i "$HONEYPOT_BRIDGE" -j "$IN6_CHAIN"
        ip6tables -F "$IN6_CHAIN" 2>/dev/null || true
        ip6tables -X "$IN6_CHAIN" 2>/dev/null || true

        delete_jump_if_present ip6tables DOCKER-USER -i "$HONEYPOT_BRIDGE" -j "$FWD6_CHAIN"
        ip6tables -F "$FWD6_CHAIN" 2>/dev/null || true
        ip6tables -X "$FWD6_CHAIN" 2>/dev/null || true
    fi

    echo "Removed BlackSpider egress firewall rules."
}

emergency_stop() {
    require_root "$@"
    echo "EMERGENCY STOP: severing all honeypot ingress and egress..." >&2

    # Unconditionally block all traffic to/from br-honeynet and subnet immediately.
    if iptables -L DOCKER-USER -n >/dev/null 2>&1; then
        ensure_jump_top iptables DOCKER-USER -o "$HONEYPOT_BRIDGE" -j DROP
        ensure_jump_top iptables DOCKER-USER -i "$HONEYPOT_BRIDGE" -j DROP
        ensure_jump_top iptables DOCKER-USER -s "$HONEYPOT_SUBNET" -j DROP
    fi
    ensure_jump_top iptables INPUT -i "$HONEYPOT_BRIDGE" -j DROP
    ensure_jump_top iptables OUTPUT -o "$HONEYPOT_BRIDGE" -j DROP

    if command -v docker >/dev/null 2>&1; then
        docker network disconnect -f "$HONEYPOT_NETWORK" "$HONEYPOT_CONTAINER" 2>/dev/null || true
        docker stop -t 2 "$HONEYPOT_CONTAINER" 2>/dev/null || true
    fi

    echo "Honeypot severed and stopped. Preserve logs before removing volumes."
}

status_rules() {
    echo "=== iptables DOCKER-USER ==="
    iptables -L DOCKER-USER -v -n 2>/dev/null || true
    echo "=== iptables ${FWD_CHAIN} ==="
    iptables -L "$FWD_CHAIN" -v -n 2>/dev/null || true
    echo "=== iptables ${IN_CHAIN} ==="
    iptables -L "$IN_CHAIN" -v -n 2>/dev/null || true
    echo "=== iptables ${OUT_CHAIN} ==="
    iptables -L "$OUT_CHAIN" -v -n 2>/dev/null || true
    echo "=== DNS sinkhole route ==="
    ip route show "${HONEYPOT_DNS_SINKHOLE}/32" 2>/dev/null || true
}

verify_egress() {
    if ! command -v docker >/dev/null 2>&1; then
        echo "error: docker CLI not found" >&2
        exit 1
    fi

    local ssh_host="${HONEYPOT_SSH_HOST:-127.0.0.1}"
    local ssh_port="${HONEYPOT_SSH_PORT:-2222}"

    local agent_net
    agent_net="$(docker inspect -f '{{.HostConfig.NetworkMode}}' comm-agent 2>/dev/null || true)"
    if [[ "$agent_net" != "none" ]]; then
        echo "FAIL: comm-agent NetworkMode is '${agent_net}', expected 'none'" >&2
        exit 1
    fi
    echo "PASS: comm-agent NetworkMode is 'none'"

    # Confirm inbound SSH still accepts connections and returns a banner.
    if ! timeout 3 bash -c "exec 3<>/dev/tcp/${ssh_host}/${ssh_port}; IFS= read -r -t 2 banner <&3; exec 3<&- 3>&-; [[ \"\$banner\" == SSH-* ]]" 2>/dev/null; then
        echo "FAIL: inbound SSH listener unreachable on ${ssh_host}:${ssh_port}" >&2
        exit 1
    fi
    echo "PASS: inbound SSH listener reachable on ${ssh_host}:${ssh_port}"

    fail_if_reachable() {
        local label="$1"
        shift
        if docker exec -u deploy "$HONEYPOT_CONTAINER" /bin/sh -c "$*" >/dev/null 2>&1; then
            echo "FAIL: outbound ${label} unexpectedly succeeded from ${HONEYPOT_CONTAINER}" >&2
            exit 1
        fi
        echo "PASS: outbound ${label} denied"
    }

    fail_if_reachable "TCP internet (1.1.1.1:80)" "curl -fsS --connect-timeout 2 http://1.1.1.1/"
    fail_if_reachable "Cloud metadata (169.254.169.254)" "curl -fsS --connect-timeout 2 http://169.254.169.254/latest/meta-data/"
    fail_if_reachable "Host bridge SSH/published port (172.30.99.1:2222)" "python3 -c 'import socket; s=socket.create_connection((\"172.30.99.1\", 2222), 2); s.close()'"
    fail_if_reachable "Docker daemon port on bridge (172.30.99.1:2375)" "python3 -c 'import socket; s=socket.create_connection((\"172.30.99.1\", 2375), 2); s.close()'"
    fail_if_reachable "DNS stub (127.0.0.11)" "getent hosts example.com"
    fail_if_reachable "Direct DNS UDP (8.8.8.8:53)" "dig +time=1 +tries=1 @8.8.8.8 example.com"
    fail_if_reachable "Direct DNS TCP (8.8.8.8:53)" "dig +tcp +time=1 +tries=1 @8.8.8.8 example.com"
    fail_if_reachable "UDP egress (1.1.1.1:53)" "python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); s.sendto(b\"x\",(\"1.1.1.1\",53)); s.recvfrom(1)'"
    fail_if_reachable "ICMP egress (1.1.1.1)" "ping -c 1 -W 1 1.1.1.1"
    fail_if_reachable "HTTP proxy egress (1.1.1.1:3128)" "curl -fsS --connect-timeout 2 -x http://1.1.1.1:3128 http://example.com/"

    echo "All egress containment checks passed. Inspect host drop telemetry via: sudo journalctl -k -g BLACKSPIDER_EGRESS_DROP"
}

case "${1:-}" in
    apply)          shift; apply_rules "$@" ;;
    remove)         shift; remove_rules "$@" ;;
    status)         status_rules ;;
    emergency-stop) shift; emergency_stop "$@" ;;
    verify)         verify_egress ;;
    *)
        echo "Usage: $0 {apply|remove|status|verify|emergency-stop}" >&2
        exit 2
        ;;
esac
