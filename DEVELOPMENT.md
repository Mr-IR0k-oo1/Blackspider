# DEVELOPMENT.md — BlackSpider

Developer guide for **local setup, development workflow, testing, and
security requirements**. Read `README.md` first for the user-facing
overview; this document is the engineering companion.

---

## 1. Overview

BlackSpider is a two-container system:

- **`honeypot`** — SSH server (`localhost:2222`) with a fake shell that
  records commands and captures `strace` syscall traces into a shared
  volume.
- **`comm-agent`** — tail-follows those logs (`agent.py`), scrubs them into
  clean command/syscall datasets, then runs an ML intent pipeline
  (`file_listener.py`: embedding → tactic classifier → transition model →
  MITRE ATT&CK mapping).

The repository holds **source only**. All runtime assets (models, trained
classifiers, MITRE bundle) live under `artifacts/` and are **never
committed** (enforced by `.gitignore`).

---

## 2. Local Setup

### Prerequisites

- Docker 20+ and Docker Compose v2 (`docker --version`, `docker compose version`)
- Linux host (recommended; `strace` + `binds` on the shared volume assume it)

### Step 1 — Clone & install

```bash
git clone <this repo> && cd Blackspider
mkdir agent_output
```

### Step 2 — Provide runtime artifacts

The intent pipeline (`file_listener.py`) **cannot start** without the
artifacts documented in [artifacts/README.md](artifacts/README.md):

| Runtime asset | Copy into `comm_agent/` |
|---|---|
| Embedding model | `comm_agent/models/minilm` |
| Classifier | `comm_agent/trained_models/classifier.pkl` |
| Label encoder | `comm_agent/trained_models/label_encoder.pkl` |
| Transition matrix | `comm_agent/data/transition_matrix.json` |
| MITRE STIX bundle | `comm_agent/data/enterprise-attack.json` |

Mirror files from `artifacts/{models,trained_models,data}/` (or place copies
there) **before** building. Without them `docker compose up` still starts
the honeypot, but the intent listener will fail at startup (missing files).
The raw-log cleaner (`agent.py`) runs regardless.

### Step 3 — Build & run

```bash
docker compose up --build -d
docker ps          # expect: honeypot, comm-agent
```

---

## 3. Development Workflow

Typical iteration loop:

```bash
# change source → rebuild affected image → restart
docker compose up --build -d
docker compose logs -f comm-agent      # intent pipeline + cleaner logs
docker compose logs -f honeypot        # sshd / shell activity
```

Exercise the pipeline:

```bash
ssh attacker@localhost -p 2222         # password: password123
# in the fake shell:
whoami
id
echo dW5hbWU=                          # base64 "uname"
```

Then inspect the outputs (host bind-mount):

```text
agent_output/clean_commands.log
agent_output/clean_syscalls.log
agent_output/intent_output_log.jsonl
agent_output/intent_full_output.jsonl
```

### Conventions

- **No model binaries, telemetry, or logs are committed.** Anything matching
  `.gitignore` must stay out of `git add` (verify with `git status`).
- Keep `comm_agent/` modules self-contained; `docker-compose.yml` is the
  single wiring point for volumes/networks/limits.
- When adding runtime data, place the source-of-truth under `artifacts/<category>/`.
- File a change as: modify source → rebuild → rerun the smoke test (Section 4) → commit.

---

## 4. Testing

There is **no automated test suite** in the repository today (no `tests/`,
no pytest config). Testing is a **manual smoke test**, run after any change:

1. `docker compose down -v && docker compose up --build -d` (clean start).
2. `ssh attacker@localhost -p 2222`, authenticate with the default password.
3. Run a known mix of commands, including one base64-encoded payload:
   `whoami`, `id`, `netstat -an`, `ps aux`, `echo dW5hbWU=`.
4. Verify:
   - `agent_output/clean_commands.log` contains only commands (one per line,
     base64 payload decoded to `uname`).
   - `agent_output/clean_syscalls.log` contains `strace`-format lines.
   - `agent_output/intent_output_log.jsonl` and
     `agent_output/intent_full_output.jsonl` each gain a new entry
     (`comm-agent` prints `[timestamp] command → TACTIC (conf=…)`).
5. Restart `comm-agent` (`docker compose restart comm-agent`) and confirm the
   cleaner/listener still tail **new** input without crashing (known issue:
   offsets are in-memory — restart re-reads from byte 0).
6. `docker compose down -v` afterwards to avoid committing the raw volumes.

> Known failure to keep in mind: piped commands (e.g. `cat /etc/passwd | head`)
> are truncated by the cleaner's `rsplit("|")`, and two concurrent SSH
> sessions race on the shared `/tmp/trace.log`. Do not rely on those paths
> being correct yet; they are tracked as technical debt.

---

## 5. Security Requirements

The honeypot **executes attacker commands for real** (`fake_shell.sh` runs
`bash -c "$cmd"`) and ships an offensive toolbox (`nmap`, `netcat`,
`tcpdump`, `build-essential`, `python3`, `git`). Treat it as a **compromised
system by design**.

Mandatory guardrails:

- **Never expose publicly, and never deploy on a personal network.**
  Operate inside an isolated VM with **outbound traffic restricted**.
- Change the default credential (`attacker:password123` in
  `honeypot/Dockerfile`) for anything beyond throwaway testing.
- Do not grant the container host-level privileges beyond
  `SYS_PTRACE` (already minimal); do not mount host paths into it.
- Monitor disk usage — `strace` logs and JSONL grow without rotation.
- **Never commit** secrets, `.env` files, keys, generated telemetry, raw
  honeypot logs, or model binaries — `.gitignore` encodes this policy;
  review `git status` before every commit.
- Do not run `docker compose` with a root-owned, world-writable
  `agent_output` on untrusted hosts.
- Report/close any privilege-escalation path found in the fake shell or
  container config before promoting the deployment beyond the lab.

---

## 6. Known Architectural Debt (context for new work)

- Tail offsets for both `agent.py` and `file_listener.py` live in memory →
  restarts replay duplicates.
- Single global `live_session` id — no per-attacker session separation.
- Artifacts are loaded via `pickle` from writable tree paths.
- ML artifact provenance (training scripts) is not versioned.
- No egress control, no SSH host-key persistence, no log rotation on volumes.

These are tracked in the engineering backlog (P0/P1 priority); new code
should not make them worse.

---

## 7. Committing

```bash
git status                     # confirm nothing generated is staged
git add <intended source files only>
git commit -m "<summary>"
```

Do **not** use `git add -A` blindly; the repository relies on explicit,
shallow staging to keep telemetry/models/logs out of history.