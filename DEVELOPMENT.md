# DEVELOPMENT.md — BlackSpider

This is the developer guide: local setup, development workflow, testing and security requirements. Read `README.md` first for the overview.

---

## 1. Overview

BlackSpider is a two-container system. All code lives in `rust/`.

- **`honeypot`** (`rust/honeypot/`) is an SSH server on `localhost:2222`. Its fake shell records commands and writes `strace` syscall traces to a shared volume.
- **`comm-agent`** (`rust/`) runs two binaries:
  - `cleaner` tails those logs and writes clean command and syscall datasets.
  - `intent-listener` runs the intent pipeline: embedding → tactic classifier → transition model → MITRE ATT&CK mapping.

The repository holds **source only**. Runtime assets (embedding model, classifier, MITRE bundle) are **never committed**; `.gitignore` enforces this.

---

## 2. Local setup

### Prerequisites

- Docker 20+ and Docker Compose v2
- A Rust toolchain (stable) for local builds and tests
- A Linux host is recommended; the `strace` capture and the shared-volume bind mounts assume it

### Step 1 — Clone

```bash
git clone <this repo> && cd Blackspider/rust
mkdir -p agent_output && sudo chown 10001 agent_output   # agent runs as UID 10001
```

### Step 2 — Provide runtime assets

`intent-listener` **cannot start** without these files in `rust/assets/`. Docker copies them into `/agent`:

| Runtime asset | Path |
|---|---|
| Embedding model | `assets/models/minilm/` |
| Classifier | `assets/trained_models/classifier.json` (format in `rust/README.md`) |
| Transition matrix | `assets/data/transition_matrix.json` |
| MITRE STIX bundle | `assets/data/enterprise-attack.json` |

Without them, the honeypot and `cleaner` still run, but `intent-listener` exits at startup.

### Step 3 — Build and run

```bash
docker compose up --build -d
docker ps          # expect: honeypot, comm-agent
```

---

## 3. Development workflow

```bash
cargo test                              # unit tests
cargo clippy --all-targets              # lints
docker compose up --build -d            # rebuild and restart
docker compose logs -f comm-agent       # cleaner and intent listener output
docker compose logs -f honeypot         # sshd and shell activity
```

Exercise the pipeline:

```bash
ssh attacker@localhost -p 2222         # password: password123
# in the fake shell:
whoami
id
dW5hbWU=                               # base64 "uname"; decoded only when it is the whole command
```

Then inspect the outputs in the host bind mount:

```text
agent_output/clean_commands.log
agent_output/clean_syscalls.log
agent_output/intent_output_log.jsonl
agent_output/intent_full_output.jsonl
```

### Conventions

- **No model binaries, telemetry, or logs are committed.** Anything matching `.gitignore` stays out of `git add`; check with `git status`.
- `rust/docker-compose.yml` is the single wiring point for volumes, networks and limits.
- Workflow for a change: edit the source, run `cargo test`, rebuild, rerun the smoke test (Section 4), commit.

---

## 4. Testing

`cargo test` covers the cleaner, tailer, MITRE loader, transition model, classifier math, pooling and the intent pipeline. After any change that affects runtime behaviour, also run this manual smoke test:

1. Start clean: `docker compose down -v && docker compose up --build -d`.
2. Run `ssh attacker@localhost -p 2222` and log in with the default password.
3. Run a known mix of commands: `whoami`, `id`, `netstat -an`, `ps aux`, `cat /etc/passwd | head`, `dW5hbWU=`.
4. Check the outputs:
   - `agent_output/clean_commands.log` holds only commands, one per line. The piped command stays whole and `dW5hbWU=` becomes `uname`.
   - `agent_output/clean_syscalls.log` holds `strace`-format lines.
   - `agent_output/intent_output_log.jsonl` and `agent_output/intent_full_output.jsonl` each gain one entry per command. `comm-agent` prints `[timestamp] command → TACTIC (conf=…)`.
5. Run `docker compose restart comm-agent` and confirm both binaries keep tailing **new** input. Known issue: offsets live in memory, so a restart re-reads from byte 0.
6. Run `docker compose down -v` afterwards so no raw volumes are left behind.

> Known issue: two concurrent SSH sessions race on the shared `/tmp/trace.log`. This is tracked as technical debt.

---

## 5. Security requirements

The honeypot **executes attacker commands for real** (`fake_shell.sh` runs `bash -c "$cmd"`). It also ships an offensive toolbox (`nmap`, `netcat`, `tcpdump`, `build-essential`, `python3`, `git`). Treat it as a **compromised system by design**.

Mandatory guardrails:

- **Never expose it publicly, and never deploy it on a personal network.** Run it inside an isolated VM with **outbound traffic restricted**.
- Change the default credential (`attacker:password123` in `rust/honeypot/Dockerfile`) for anything beyond throwaway testing.
- Grant the honeypot container no host-level privileges beyond `SYS_PTRACE`, and mount no host paths into it.
- The comm-agent runs as non-root (UID 10001) and reads the honeypot volume read-only. Keep it that way.
- Monitor disk usage: `strace` logs and JSONL output grow without rotation.
- **Never commit** secrets, `.env` files, keys, generated telemetry, raw honeypot logs or model binaries. `.gitignore` encodes this policy; review `git status` before every commit.
- Report or close any privilege-escalation path found in the fake shell or container config before taking the deployment beyond the lab.

---

## 6. Known architectural debt

- Tail offsets live in memory, so restarts replay duplicates.
- A single global `live_session` id means sessions are not separated per attacker.
- ML artifact provenance (training scripts) is not versioned.
- There is no egress control, no SSH host-key persistence, and no log rotation on volumes.

New code should not make these worse.

---

## 7. Committing

```bash
git status                     # confirm nothing generated is staged
git add <intended source files only>
git commit -m "<summary>"
```

Do **not** run `git add -A` blindly. The repository relies on explicit staging to keep telemetry, models and logs out of history.
