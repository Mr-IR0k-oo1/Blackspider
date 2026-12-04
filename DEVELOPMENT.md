# DEVELOPMENT.md — BlackSpider

This is the developer guide: local setup, development workflow, testing and security requirements. Read `README.md` first for the overview.

---

## 1. Overview

BlackSpider is a two-container system built from one Cargo crate at the repo root.

- **`honeypot`** (`honeypot/Dockerfile`) is an SSH server bound to `127.0.0.1:2222` in the default [`docker-compose.yml`](docker-compose.yml) profile (or `${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222` in [`docker-compose.research.yml`](docker-compose.research.yml) for isolated-VM research deployments). Its login shell, the `fake-shell` binary (`src/shell.rs`), records commands and writes `strace` syscall traces to a shared volume.
- **`comm-agent`** (`Dockerfile`) runs `blackspider run`, which starts two workers:
  - `cleaner` tails those logs and writes clean command and syscall datasets.
  - `intent` runs the intent pipeline: embedding → tactic classifier → transition model → MITRE ATT&CK mapping.

The repository holds **source only**. Runtime assets (embedding model, classifier, MITRE bundle) are **never committed**; `.gitignore` enforces this.

---

## 2. Local setup

### Prerequisites

- Docker 20+ and Docker Compose v2
- A Rust toolchain (stable) for local builds and tests
- A Linux host is recommended; the `strace` capture and the shared-volume bind mounts assume it

### Step 1 — Clone

```bash
git clone <this repo> && cd Blackspider
mkdir -p agent_output && sudo chown 10001 agent_output   # agent runs as UID 10001
```

### Step 2 — Provide runtime assets

The `intent` worker **cannot start** without these files in `assets/`. Docker copies them into `/agent`:

| Runtime asset | Path |
|---|---|
| Embedding model | `assets/models/minilm/` |
| Classifier | `assets/trained_models/classifier.json` (format in `README.md`) |
| Transition matrix | `assets/data/transition_matrix.json` |
| MITRE STIX bundle | `assets/data/enterprise-attack.json` |

Without them, the honeypot and the cleaner still run, but the intent worker stops at startup and `blackspider run` exits.

### Step 3 — Build and run

Default local profile (loopback `127.0.0.1:2222` only):

```bash
docker compose up --build -d
docker ps          # expect: honeypot, comm-agent
```

Isolated-VM research profile (only in a dedicated VM with outbound egress blocked at the host/VM firewall; never combine `-f docker-compose.yml -f docker-compose.research.yml`):

```bash
docker compose -f docker-compose.research.yml up --build -d
```

---

## 3. Development workflow

```bash
cargo test                              # unit + Compose/Dockerfile config tests
cargo clippy --all-targets              # lints
docker compose up --build -d            # rebuild and restart (local 127.0.0.1 profile)
docker compose logs -f comm-agent       # cleaner and intent listener output
docker compose logs -f honeypot         # sshd and shell activity
```

Exercise the pipeline:

```bash
ssh deploy@127.0.0.1 -p 2222           # password: DECOY_SSH_PASSWORD from .env
# in the fake shell:
whoami
id
dW5hbWU=                               # base64 "uname"; decoded only when it is the whole command
```

Then inspect the outputs in the host bind mount:

```text
agent_output/clean_commands.log
agent_output/clean_syscalls.log
agent_output/auth_events.jsonl
agent_output/network_attempts.jsonl
agent_output/intent_output_log.jsonl
agent_output/intent_full_output.jsonl
```

### Conventions

- **No model binaries, telemetry, or logs are committed.** Anything matching `.gitignore` stays out of `git add`; check with `git status`.
- `docker-compose.yml` (default local profile) and `docker-compose.research.yml` (isolated-VM research profile) must stay aligned on hardening, volumes, networks, and limits; `src/config.rs` tests enforce parity.
- Workflow for a change: edit the source, run `cargo test`, rebuild, rerun the smoke test (Section 4), commit.

---

## 4. Testing

`cargo test` (and `cargo test --no-default-features` for the shell-only build) covers the fake shell, cleaner, tailer, MITRE loader, transition model, classifier math, pooling, the intent pipeline, and Compose/Dockerfile security invariants (loopback default binding, dropped capabilities, `read_only`, `tmpfs` mounts, resource limits, and no host mounts on `honeypot`). After any change that affects runtime behaviour, also run this manual smoke test:

1. Start clean: `docker compose down -v && docker compose up --build -d`.
2. Confirm SSH is bound only on loopback (`ss -tlnp | grep 2222` shows `127.0.0.1:2222`), then run `ssh deploy@127.0.0.1 -p 2222` and log in with the password from `.env`.
3. Run a known mix of commands: `whoami`, `id`, `netstat -an`, `ps aux`, `cat /etc/passwd | head`, `dW5hbWU=`. Then run `bash`, `id`, `exit`: each must be logged as it is typed. Verify `read_only: true` and `tmpfs` boundaries (e.g. `touch /etc/test` fails; `touch ~/test` succeeds; direct binary execution in `/tmp` is blocked by `noexec`).
4. Check the outputs:
   - `agent_output/clean_commands.log` holds only commands, one per line. The piped command stays whole and `dW5hbWU=` becomes `uname`.
   - `agent_output/clean_syscalls.log` holds `strace`-format lines.
   - `agent_output/auth_events.jsonl` holds structured `schema_version: 1` SSH login, failed-attempt, disconnect, and `session_end` records, with successful logins correlated to `fake-shell` `session_id`s.
   - `agent_output/network_attempts.jsonl` records any attempted `AF_INET`/`AF_INET6` `connect`/`sendto`/`sendmsg` syscalls observed in `syscalls.log`.
   - `agent_output/intent_output_log.jsonl` and `agent_output/intent_full_output.jsonl` each gain one entry per command. `comm-agent` prints `[timestamp] session command → TACTIC (conf=…)`.
5. Run `sudo ./deploy/egress-firewall.sh apply && ./deploy/egress-firewall.sh verify` on a Linux host/VM and confirm inbound SSH succeeds while TCP, UDP, DNS (`127.0.0.11` and `@8.8.8.8`), ICMP, metadata (`169.254.169.254`), host gateway (`172.30.99.1`), and proxy egress fail and log `BLACKSPIDER_EGRESS_DROP:` in `journalctl -k`.
6. Run `docker compose restart comm-agent` and confirm it picks up only **new** input: nothing already in `clean_commands.log` is appended again.
7. Run `docker compose down -v` afterwards so no raw volumes are left behind (and `sudo ./deploy/egress-firewall.sh remove` if testing temporarily).

> Also check that two simultaneous SSH logins get different `session` ids in `clean_events.jsonl`, and that `docker exec -u deploy honeypot cat /var/log/sysstat/events.jsonl` is denied.

---

## 5. Security requirements

The honeypot **executes attacker commands for real** (`fake-shell` runs `/bin/bash -c "$cmd"`). It also ships an offensive toolbox (`nmap`, `netcat`, `tcpdump`, `build-essential`, `python3`, `git`). Treat it as a **compromised system by design**.

Mandatory guardrails:

- **Keep local development bound to `127.0.0.1` (`docker-compose.yml`).** Only use [`docker-compose.research.yml`](docker-compose.research.yml) inside an isolated VM with [`deploy/egress-firewall.sh`](deploy/egress-firewall.sh) applied (`sudo ./deploy/egress-firewall.sh apply`). Never expose either profile on a personal or production network.
- Set `DECOY_SSH_PASSWORD` to a value used nowhere else. Anyone who can reach the SSH port is meant to guess it.
- Don't push the honeypot image to a registry: it holds the decoy's password hash.
- Inside `fake-shell`, run the real bash only as `/bin/bash` (`REAL_BASH`). Plain `bash` resolves to `fake-shell` itself and would recurse.
- Both containers enforce `read_only: true` (with explicit bounded `tmpfs` mounts), `no-new-privileges:true`, `cap_drop: [ALL]`, resource/PID/FD limits, and `restart: unless-stopped`. On `honeypot`, add back only the minimal capabilities required by `sshd` and `strace` (`SYS_PTRACE`, dropping `NET_RAW`, `MKNOD`, `SETFCAP`, `SETPCAP`, `FSETID`), disable IPv6 and Docker DNS upstream forwarding (`dns: 192.0.2.53`), disable bridge ICC/masquerade on `br-honeynet`, and mount **no host paths or Docker socket** into `honeypot`.
- The `comm-agent` runs as non-root (UID 10001), keeps `network_mode: none` and `cap_drop: [ALL]`, and reads the honeypot volume read-only. Keep it that way.
- Understand what container hardening **does not** mitigate: Docker without host firewall enforcement (`deploy/egress-firewall.sh`) still permits un-NATted host/LAN/metadata reachability, host kernel vulnerabilities, `0662` raw log tampering/flooding by `deploy`, `0755` binary inspection of `/usr/local/bin/bash`, SFTP/subshell telemetry evasion, and unrotated volume growth (`honeypot_logs` and `agent_output/`).
- **Never commit** secrets, `.env` files, keys, generated telemetry, raw honeypot logs or model binaries. `.gitignore` encodes this policy; review `git status` before every commit.
- Report or close any privilege-escalation path found in the fake shell or container config before taking the deployment beyond the lab.

---

## 6. Known architectural debt

- ML artifact provenance (training scripts) is not versioned.
- No log rotation on volumes; outbound egress containment relies on applying the Linux host firewall script (`deploy/egress-firewall.sh`) outside Docker Compose.
- Commands run in a fresh `bash -c`, so only a plain `cd` persists between them.

New code should not make these worse.

---

## 7. Committing

```bash
git status                     # confirm nothing generated is staged
git add <intended source files only>
git commit -m "<summary>"
```

Do **not** run `git add -A` blindly. The repository relies on explicit staging to keep telemetry, models and logs out of history.
