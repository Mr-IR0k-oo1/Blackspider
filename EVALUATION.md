# BlackSpider Evaluation Suite

This document defines BlackSpider's separated, reproducible verification suites across unit tests, offline integration evaluation tests, optional ML-asset checks, and Linux-only container smoke tests. All built-in evaluation fixtures use **harmless commands, synthetic kernel/strace traces, RFC 2606 `.example`/`.invalid` domains, and RFC 5737 `TEST-NET` IP addresses (`192.0.2.*`, `198.51.100.*`, `203.0.113.*`)** — zero live exploit payloads or external targets.

## 1. Suite separation & explicit prerequisites

| Tier | Scope | Prerequisites | Command |
|---|---|---|---|
| **Unit tests** | Individual module invariants (`auth`, `cleaner`, `network`, `detect`, `analyst`, `storage`, `integrity`, `tail`, `persona`, `shell`, `config`) | Stable Rust toolchain (`clippy` for linting); works offline; **no private ML assets required** | `cargo test --locked --lib --bins` & `cargo test --locked --no-default-features --lib --bins` |
| **Integration evaluation** | Cross-module end-to-end validation in [`tests/eval_suite.rs`](tests/eval_suite.rs) + offline detection benchmark + analyst CLI HTTP checks | Stable Rust toolchain; **no Docker daemon or private ML assets required** | `cargo test --locked --test eval_suite` & `cargo run --locked --bin blackspider -- eval-detections` |
| **Private ML assets (optional)** | Real `IntentService` MiniLM embedding + linear classifier + transition matrix check | User-supplied files under `assets/` (`models/minilm/`, `trained_models/classifier.json`, `data/transition_matrix.json`, `data/enterprise-attack.json`) | `cargo test --locked --test eval_suite -- --ignored` |
| **Linux Docker & firewall smoke** | Real container image build, `127.0.0.1:2222` socket bind, `iptables`/`DOCKER-USER` default-deny egress, `/dev/log` syslog auth capture, `strace` capture, permission modes, & integrity verification | **Linux host / isolated VM** with Docker Engine, Compose v2, `iptables`, `ip6tables`, `ss`, `ssh`, `curl`, `python3`, and root/`sudo`; throwaway `DECOY_SSH_PASSWORD` | `./scripts/eval-docker-smoke.sh` |

## 2. Coverage matrix (`tests/eval_suite.rs`)

| Control / Behavior | Integration Test | Source / Fixture Evidence |
|---|---|---|
| Docker hardening & localhost-only bind | `eval_docker_hardening_and_localhost_default_binding` | `docker-compose.yml`, `docker-compose.research.yml`, `honeypot/Dockerfile`, `Dockerfile` |
| Denied outbound network & DNS telemetry | `eval_denied_outbound_network_and_dns_telemetry` | `deploy/egress-firewall.sh`, `TraceNetworkCorrelator`, `parse_firewall_log_line` |
| Authentication capture & session correlation | `eval_auth_capture_and_session_correlation` | `parse_sshd_syslog_with_ts`, `AuthCorrelator` |
| Command / process / syscall correlation | `eval_command_process_syscall_and_interleaved_correlation` | `Shell`, `CommandCorrelator`, `clean_event`, `TraceEnvelope` |
| Malformed & partial log recovery | `eval_malformed_and_partial_log_recovery` | `Tailer`, legacy offset migration, truncation recovery |
| Log rotation, retention, integrity & restart | `eval_log_rotation_retention_integrity_and_restart` | `rotate_file`, `IntegrityLedger`, `verify_manifest`, `enforce_retention` |
| Detection rules, ATT&CK pinning & traceability | `eval_detection_rules_pinned_attack_and_traceability` | `MitreData::pinned`, `evaluate_scenarios`, `BehavioralDetector` |
| Benign-admin false positives | `eval_benign_admin_false_positives` | Ops workflow typo + `crontab -l` + `.env.example` + `127.0.0.1` healthcheck |
| Analyst API access controls & export | `eval_analyst_api_access_control_and_export` | `fixtures/analyst_sample/`, `route_request`, `AnalystExportBundle` |
| Private ML asset smoke (opt-in) | `eval_private_ml_assets_intent_pipeline` (`#[ignore]`) | `assets/` (`IntentService`) |

## 3. CI-ready command matrix (`.github/workflows/ci.yml`)

```bash
# Job 1: Rust static lint & unit suites (no ML assets required)
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib --bins
cargo test --locked --no-default-features --lib --bins
cargo build --locked --no-default-features --bin fake-shell --bin auth-logger

# Job 2: Integration evaluation & CLI checks
cargo test --locked --test eval_suite
cargo run --locked --bin blackspider -- eval-detections

# Job 3: Linux container & script validation
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.research.yml config --quiet
bash -n deploy/egress-firewall.sh scripts/eval-docker-smoke.sh
```

## 4. Known & unresolved platform limitations

- **Windows / non-Linux development hosts**: `fake-shell` `strace -f` spawning, `/dev/log` Unix datagram syslog sockets in `auth-logger`, Linux POSIX modes (`0640`/`0662`/`0711`), and `iptables` / `DOCKER-USER` bridge egress filtering cannot execute natively on Windows; live container behavior requires running [`scripts/eval-docker-smoke.sh`](scripts/eval-docker-smoke.sh) on a Linux host/VM with Docker Engine running.
- **Unprivileged CI runners (`ubuntu-latest`)**: Managed GitHub-hosted runners validate `docker compose config`, `bash -n`, and `docker build`, whereas full `DOCKER-USER` bridge `iptables` rules + live inbound `ssh` loopback verification should be run in a dedicated Linux VM where modifying host `iptables` chains is permitted.
- **Private ML assets**: Because `assets/` weights (`models/minilm`, `classifier.json`, `transition_matrix.json`, `enterprise-attack.json`) are intentionally git-ignored, default CI/unit runs exclude ML inference assertions; run `cargo test --locked --test eval_suite -- --ignored` in environments that provide `assets/`.
