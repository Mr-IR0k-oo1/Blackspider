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
cargo run --bin blackspider -- analyst --fixture  # launch local analyst UI against fixtures/analyst_sample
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
agent_output/clean_events.jsonl
agent_output/command_telemetry.jsonl
agent_output/clean_syscalls.jsonl
agent_output/auth_events.jsonl
agent_output/detections.jsonl
agent_output/network_attempts.jsonl
agent_output/intent_output_log.jsonl
agent_output/intent_full_output.jsonl
agent_output/integrity_manifest.jsonl
agent_output/storage_status.json
```

### Conventions

- **No model binaries, telemetry, or logs are committed.** Anything matching `.gitignore` stays out of `git add`; check with `git status`.
- `docker-compose.yml` (default local profile) and `docker-compose.research.yml` (isolated-VM research profile) must stay aligned on hardening, volumes, networks, and limits; `src/config.rs` tests enforce parity.
- Workflow for a change: edit the source, run `cargo test`, rebuild, rerun the smoke test (Section 4), commit.

---

## 4. Testing

`cargo test` (`cargo test --test eval_suite` for separated offline integration checks, `cargo test --no-default-features` for the shell-only build, and [`scripts/eval-docker-smoke.sh`](scripts/eval-docker-smoke.sh) for Linux container smoke verification — see [`EVALUATION.md`](EVALUATION.md)) covers the fake shell, cleaner, tailer, MITRE loader, transition model, classifier math, pooling, the intent pipeline, and Compose/Dockerfile security invariants (loopback default binding, dropped capabilities, `read_only`, `tmpfs` mounts, resource limits, and no host mounts on `honeypot`). After any change that affects runtime behaviour, also run [`scripts/eval-docker-smoke.sh`](scripts/eval-docker-smoke.sh) or this manual smoke test:

1. Start clean: `docker compose down -v && docker compose up --build -d`.
2. Confirm SSH is bound only on loopback (`ss -tlnp | grep 2222` shows `127.0.0.1:2222`), then run `ssh deploy@127.0.0.1 -p 2222` and log in with the password from `.env`.
3. **Pre-execution & lifecycle test**: Run `sleep 4` in SSH while tailing `agent_output/clean_events.jsonl` and `agent_output/command_telemetry.jsonl` in another terminal. Confirm `sleep 4` appears in `clean_events.jsonl` (with a `command_id`) *before* `sleep 4` finishes, and `command_telemetry.jsonl` gains the matching `command_id` record with `start_ts`, `end_ts`, `duration_ms >= 4000`, `exit_code: 0`, `trace_status: "captured"`, and `trace_ref: "clean_syscalls.jsonl#<command_id>"` after it completes.
4. **Mix, persona separation, decoding, & builtins**: Run `whoami`, `id`, `cat NOTES.txt`, `netstat -an`, `ps aux`, `systemctl status northstar-api`, `cat /etc/passwd | head`, `dW5hbWU=`, `false`, and `bash` -> `id` -> `exit`. Verify:
   - `agent_output/clean_commands.log` holds decoded commands (`dW5hbWU=` -> `uname`), one per line.
   - `agent_output/command_telemetry.jsonl` shows `false` with `exit_code: 1`, `ps aux` / `netstat -an` / `systemctl status northstar-api` with `trace_status: "simulated_persona"`, `bash`/`exit` with `trace_status: "untraced_builtin"`, and `dW5hbWU=` with both `typed_command: "dW5hbWU="` and `normalized_command: "uname"`.
   - `ps aux` output shows `nginx`, `gunicorn`, and `postgres` without revealing `auth-logger`, `/var/log/sysstat`, or `strace`, while `cat /var/log/nginx/access.log` and `/var/www/northstar-web/current/app.py` execute in real bash (`trace_status: "captured"`).
   - `agent_output/clean_syscalls.jsonl` holds structured `TraceEnvelope` lines tagged with exact `session_id` and `command_id`.
   - `agent_output/auth_events.jsonl` correlates `auth_success`, `disconnected`, and `session_end` to `fake-shell` `session_id`s.
   - `agent_output/network_attempts.jsonl` records versioned (`schema_version: 1`) network and DNS lookup telemetry (`ts`, `source`, `session_id`, `command_id`, `pid`, `process`, `exe`, `protocol`, `dst_host`, `dst_ip`, `dst_port`, `dns_query`, `dns_qtype`, `outcome`), and `curl https://nonexistent.invalid/` / `socket(SOCK_RAW)` trigger logged denied/timed-out attempts without disclosing telemetry errors on SSH stderr.
   - `agent_output/detections.jsonl` records session/campaign detections with `rule_id`, `rule_version`, `mitre_data_version`, `severity`, `confidence_rationale`, `supporting_event_ids`, pinned ATT&CK IDs, and `campaign_key` (verify benchmark metrics offline with `blackspider eval-detections`).
   - `agent_output/intent_output_log.jsonl` and `agent_output/intent_full_output.jsonl` each gain one entry per command.
5. **Concurrent session non-mixing**: Open two simultaneous SSH sessions and execute `ls -la /usr` in session A and `find /etc -maxdepth 2` in session B at the same time. Confirm `clean_syscalls.jsonl` and `command_telemetry.jsonl` keep distinct `session_id` and `command_id` tags with zero cross-session mixing, and private `/tmp/bs-sess-*` dirs are `0700` and removed on exit.
6. **Large trace truncation**: Run a noisy command producing >4 MiB of `strace` output (e.g. `python3 -c 'import os; [os.stat("/etc/passwd") for _ in range(30000)]'`) and verify `command_telemetry.jsonl` records `trace_status: "truncated"`, `trace_truncated: true`, and `trace_bytes > 4194304`.
7. **Symlink & permission hardening**: Verify `docker exec -u deploy honeypot cat /var/log/sysstat/auth.jsonl` and `events.jsonl` are denied, and `read_only: true` / `/tmp` `noexec` enforce expected boundaries (`touch /etc/test` fails; `/tmp` binary execution blocked).
8. **Egress containment**: Run `sudo ./deploy/egress-firewall.sh apply && ./deploy/egress-firewall.sh verify` on a Linux host/VM and confirm inbound SSH succeeds while TCP, UDP, DNS, ICMP, metadata (`169.254.169.254`), host gateway (`172.30.99.1`), and proxy egress fail and log `BLACKSPIDER_EGRESS_DROP:` in `journalctl -k`.
9. **Restart, rotation, & integrity verification**:
   - Check storage status & manifest integrity:
     - `docker compose exec comm-agent /usr/local/bin/blackspider storage`
     - `docker compose exec comm-agent /usr/local/bin/blackspider verify-integrity` (expect `"status": "ok"`).
   - Restart `comm-agent` (`docker compose restart comm-agent`) and confirm it resumes cleanly from atomic `.state/*.offset` files without duplicating `clean_commands.log` or `command_telemetry.jsonl`.
   - Optionally smoke-test rotation with small limits (`BLACKSPIDER_MAX_FILE_BYTES=2048 BLACKSPIDER_MAX_ROTATED_FILES=2`) across multiple SSH commands, verify rotated raw files have mode `0640` (`root:telemetry`) while `events.jsonl` stays `0662`, and confirm `blackspider verify-integrity` still returns `"status": "ok"`.
10. **Local analyst interface**: Launch `blackspider analyst --output-dir ./agent_output` (or `--fixture`), verify unauthenticated requests to `/api/v1/snapshot` and `/api/v1/raw/events` return `401 Unauthorized`, and verify `/api/v1/export.json?min_severity=high` with the printed Bearer token returns filtered detections with resolved `supporting_event_ids`.
11. **Cleanup**: Run `docker compose down -v` (and `sudo ./deploy/egress-firewall.sh remove` if testing temporarily).

---

## 5. Security requirements

The honeypot **executes attacker commands for real** (`fake-shell` runs `/bin/bash -c "$cmd"`). It also ships an offensive toolbox (`nmap`, `netcat`, `tcpdump`, `build-essential`, `python3`, `git`). Treat it as a **compromised system by design**.

Mandatory guardrails:

- **Keep local development bound to `127.0.0.1` (`docker-compose.yml`).** Only use [`docker-compose.research.yml`](docker-compose.research.yml) inside an isolated VM with [`deploy/egress-firewall.sh`](deploy/egress-firewall.sh) applied (`sudo ./deploy/egress-firewall.sh apply`). Never expose either profile on a personal or production network.
- Set `DECOY_SSH_PASSWORD` to a value used nowhere else. Anyone who can reach the SSH port is meant to guess it.
- Don't push the honeypot image to a registry: it holds the decoy's password hash.
- Inside `fake-shell`, run the real bash only as `/bin/bash` (`REAL_BASH`). Plain `bash` resolves to `fake-shell` itself and would recurse.
- Both containers enforce `read_only: true` (with explicit bounded `tmpfs` mounts), `no-new-privileges:true`, `cap_drop: [ALL]`, resource/PID/FD limits, and `restart: unless-stopped`. On `honeypot`, add back only the minimal capabilities required by `sshd` and `strace` (`SYS_PTRACE`, dropping `NET_RAW`, `MKNOD`, `SETFCAP`, `SETPCAP`, `FSETID`), disable IPv6 and Docker DNS upstream forwarding (`dns: 192.0.2.53`), disable bridge ICC/masquerade on `br-honeynet`, and mount **no host paths or Docker socket** into `honeypot`.
- The `comm-agent` runs as non-root (UID 10001), keeps `network_mode: none` and `cap_drop: [ALL]`, and reads the honeypot volume read-only. Never pass `BLACKSPIDER_INTEGRITY_KEY` or `BLACKSPIDER_INTEGRITY_KEY_FILE` into `honeypot`.
- Understand what container hardening **does not** mitigate: Docker without host firewall enforcement (`deploy/egress-firewall.sh`) still permits un-NATted host/LAN/metadata reachability, host kernel vulnerabilities, tampering/flooding on the active `0662` `events.jsonl`/`syscalls.jsonl` files between 2s rotation sweeps (mitigated on historical `0640` rotated files and flagged by `truncation_detected` in `integrity_manifest.jsonl`), `0755` binary inspection of `/usr/local/bin/bash`, and SFTP/subshell telemetry evasion.
- **Never commit** secrets, `.env` files, keys, generated telemetry, raw honeypot logs or model binaries. `.gitignore` encodes this policy; review `git status` before every commit.
- Report or close any privilege-escalation path found in the fake shell or container config before taking the deployment beyond the lab.

---

## 6. Known architectural debt

- The base embedding weights (`assets/models/minilm/`) must be supplied out-of-band (git-ignored), while classifier/transition training is versioned in Rust (`blackspider train-intent` + `data/intent_training_corpus.jsonl`).
- Outbound egress containment relies on applying the Linux host firewall script (`deploy/egress-firewall.sh`) outside Docker Compose.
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
