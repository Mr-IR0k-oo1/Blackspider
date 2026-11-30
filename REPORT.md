# BlackSpider — Comprehensive Project Report

> **Historical document.** This report describes the original Python comm-agent (commit `b614c5e`), which has since been replaced by the Rust implementation in `rust/`. File names such as `agent.py` or `classifier.pkl` refer to that removed version. For the current system, see `README.md` and `rust/README.md`.

**Date:** 2026-09-12
**Reviewed by:** opencode (automated analysis)
**Scope:** All 20 files in the repository (2 directories, 19 files + 1 root compose file)

---

## 1. Executive Summary

BlackSpider is a **modular SSH honeypot with a telemetry extraction and AI-based intent analysis pipeline**. It is intended for cybersecurity research, adversary behavior analysis, and attack-dataset generation.

The system is split into two Docker containers:

1. **`honeypot`** — an OpenSSH server that presents a fake shell, executes attacker commands under `strace`, and logs both raw commands and system-call traces to a shared Docker volume.
2. **`comm-agent`** — a two-stage processor that (a) scrubs the raw command logs into clean datasets (decoding base64/hex payloads), and (b) runs a machine-learning pipeline (sentence-embedding + classifier + MITRE ATT&CK mapping + tactic-transition prediction) against the clean commands, emitting JSONL telemetry.

**Status assessment:** The project is a functional prototype / research scaffold. The container/orchestration layer is complete and runnable, but the ML component depends on several **artifacts that are not committed to the repository** (`classifier.pkl`, `label_encoder.pkl`, `transition_matrix.json`, `enterprise-attack.json`, and the `minilm` model) — see Section 8. There is no git repository initialized in this directory.

---

## 2. Architecture

```
                ┌─────────────────────────┐
                │  SSH Honeypot Container │
                │  - OpenSSH (port 2222)  │
                │  - Fake Shell           │
                │  - strace capture       │
                └─────────────┬───────────┘
                              │ writes
                              ▼
                ┌─────────────────────────┐
                │  Docker Volume          │
                │  honeypot_logs          │
                │  commands.log           │
                │  syscalls.log           │
                └─────────────┬───────────┘
                              │ read-only
                              ▼
                ┌─────────────────────────┐
                │  Communication Agent    │
                │  agent.py (cleaner)     │
                │   - extract commands    │
                │   - decode base64/hex   │
                │  file_listener.py (AI)  │
                │   - embedding+classify  │
                │   - MITRE ATT&CK map    │
                └─────────────┬───────────┘
                              ▼
              agent_output/ (bind mount)
                clean_commands.log
                clean_syscalls.log
                intent_output_log.jsonl
                intent_full_output.jsonl
```

Key isolation properties:

- Honeypot writes to the shared volume; comm-agent mounts it **read-only**.
- Only the honeypot is externally exposed (host port **2222 → container 22**).
- Both containers share the `honeynet` bridge network; no external network access is opened for comm-agent.
- Resource caps: honeypot `512m` RAM / `100 pids`, comm-agent `2g` RAM, both with `no-new-privileges` and rotated JSON-file logging.

---

## 3. Repository Structure

```
Blackspider/
├── README.md               (458 lines of docs + usage)
├── docker-compose.yml      (orchestration: 2 services, 1 network, 1 volume)
├── REPORT.md               (this report)
├── honeypot/
│   ├── Dockerfile          (Ubuntu 22.04 + OpenSSH + tooling + fake shell)
│   └── fake_shell.sh       (interactive shell wrapper with strace capture)
└── comm_agent/
    ├── Dockerfile          (Ubuntu 22.04 + Python 3 + ML deps)
    ├── run.sh              (starts agent.py + file_listener.py)
    ├── requirements.txt    (numpy, scikit-learn, torch, sentence-transformers)
    ├── agent.py            (log cleaner / decoder / dataset writer)
    ├── file_listener.py    (watchdog on clean_commands.log → intent pipeline)
    ├── intent_service.py   (orchestrates embedding→classify→transition→MITRE)
    ├── embedding_model.py  (SentenceTransformer wrapper, all-MiniLM)
    ├── classifier.py       (scikit-learn pickle loader + predict helpers)
    ├── transition_model.py (tactic→tactic transition probabilities)
    ├── session_manager.py  (per-session tactic progression tracker)
    ├── mitre_loader.py     (parses STIX enterprise-attack bundle)
    ├── mitre_mapper.py     (queries MITRE data; technique↔tactic lookups)
    ├── config.py           (paths to models/data/artifacts)
    ├── live_commands.txt   (sample attacker commands, likely manual test input)
    ├── intent_output_log.jsonl   (summary telemetry, 10 entries)
    └── intent_full_output.jsonl  (full probability distributions, 10 entries)
```

---

## 4. Component Analysis

### 4.1 Honeypot Container

**`honeypot/Dockerfile`**
- Base: `ubuntu:22.04`.
- Installs: `openssh-server`, `strace`, `sudo`, and a broad attacker-friendly toolbox (`nmap`, `netcat-traditional`, `tcpdump`, `curl`, `wget`, `dnsutils`, `build-essential`, `python3`, `git`).
- Creates user `attacker` with password `password123`.
- `usermod -s /home/attacker/fake_shell.sh` — the SSH login shell is the fake shell (not a real shell).
- Starts `sshd -D` in the foreground.

**`honeypot/fake_shell.sh`**
- Logs a session banner (timestamp + `$SSH_CONNECTION`) to `commands.log`.
- Loop: prints `root@server:~#`, reads a command.
- Writes raw line as `timestamp | SSH_CONNECTION | cmd` to `commands.log`.
- Runs the command through `strace -f -o /tmp/trace.log bash -c "$cmd"`, appends the trace to `syscalls.log`, then deletes the temp trace.
- Then executes `bash -c "$cmd"` so the attacker sees real output.

**Notable risks / observations (honeypot):**
- The fake shell allows **full arbitrary command execution** on the host container (`bash -c "$cmd"` runs after tracing). A compromised attacker can use it to attack the container itself — this is expected for a honeypot but must be network-isolated.
- Prompts as `root@server:~#` while running as unprivileged `attacker` (cosmetic masquerade).
- The injected tester tools (nmap, tcpdump, build tools) materially increase the container's own attack surface.
- `strace` output bundled with the command is not time-bucketed per-session; syscall log has no session grouping.
- No persistence of SSH host keys (regenerated on every container recreation).

### 4.2 Communication Agent — Level 1: Cleaner (`agent.py`)

- Tail-follows `commands.log` and `syscalls.log` via byte-offset seeking, polling every 0.5s.
- `extract_command()` splits each line on the last `|` and takes the tail — i.e. it relies on the honeypot's exact log format `date | SSH_CONNECTION | cmd`.
- `decode_if_encoded()` attempts, in order:
  1. base64 → UTF-8 (if printable, returns decoded)
  2. hex → UTF-8 (if printable, returns decoded)
  3. otherwise returns the raw command.
- Writes to `clean_commands.log` / `clean_syscalls.log` under `/agent/output`.

**Observations:**
- Prints only ONE startup line; unreliable if `OUTPUT_DIR` (`/agent/output`) is unavailable.
- Appends duplicates if the process restarts and positions reset to 0 while files persisted (re-tails from start, duplicating every prior line). The counters are in-memory and not persisted.
- `decode_if_encoded` may corrupt innocent commands that happen to decode to printable text (e.g. random alphanumeric strings). Full-command base64 decoding without a validity heuristic (padding, length multiple of 4, entropy) is aggressive.

### 4.3 Communication Agent — Level 2: Intent Engine (`file_listener.py`)

- On startup, loads the MITRE bundle via `MitreLoader`, then instantiates `IntentService`.
- Watches **`/agent/output/clean_commands.log`** (note: this is the agent's *own output* mount, not the honeypot volume) for new lines, polling every 1s.
- For each new command:
  1. Calls `intent_service.analyze_command("live_session", command)`.
  2. Computes the full per-tactic probability distribution.
  3. Appends a **summary** JSONL entry and a **full distribution** JSONL entry.
- Prints `[timestamp] command → TACTIC (conf=x)` to stdout.

**Flow (from `intent_service.py`):**
```
Command → EmbeddingModel.encode (all-MiniLM) 
        → IntentClassifier.predict → tactic + confidence
        → SessionManager.update_session (tactic history)
        → TransitionModel.get_next_tactics (top-3 likely next)
        → MitreMapper.get_techniques_by_tactic (top-10 techniques)
```

**Observations:**
- Hard-coded `session_id = "live_session"`; the SessionManager and transition logic are effectively exercised on a single session, and "previous tactic" always comes from that one session.
- The whole pipeline blocks on `classifier.predict` and the double embedding encode (once in `analyze_command`, once for full distribution) — processed serially, no batching.
- No error handling around the heavy ML calls; one failure (e.g. model IO) takes the listener down.

### 4.4 ML Components

**`embedding_model.py`** — Loads a local all-MiniLM `SentenceTransformer` from `models/minilm`, encodes text to a single-row numpy array. Model must be pre-downloaded/copied into the build context; it is not in the repo.

**`classifier.py`** — Loads `trained_models/classifier.pkl` (a scikit-learn model exposing `predict`/`predict_proba`) and `label_encoder.pkl` (maps indices → TAxxxx tactics). Provides `predict()` (top tactic + max confidence) and `predict_full_distribution()` (all tactic probabilities).

**`transition_model.py`** — Loads `data/transition_matrix.json` (dict `tactic_id → {next_tactic_id: probability}`) and returns the top-k most likely next tactics, or `[]` if the tactic is unknown.

**`session_manager.py`** — In-memory dict `session → [tactic IDs]`; exposes `update_session`, `get_last_tactic`, `get_full_session`. Pure in-memory; lost on restart.

**`mitre_loader.py` / `mitre_mapper.py`** — Parse the MITRE ATT&CK `enterprise-attack.json` STIX bundle:
- Extracts `x-mitre-tactic` objects → `TAxxxx` → name/description.
- Extracts **non-deprecated, Linux-platform** `attack-pattern` objects → `Txxxx` (including sub-techniques).
- Maps technique→tactic using `kill_chain_phases`. The phase-name→tactic lookup is done by fuzzy name matching (`name.lower().replace(" ","-") == phase_name`) — correct but fragile to naming drift between STIX phase names and tactic names.
- `intent_service`/`file_listener` require `mitre_data["tactics"]` to also contain **`tactic_id`** — but `MitreLoader` only writes `{"name", "description"}` keys. `intent_service.analyze_command` uses `self.tactics.get(predicted_tactic_id)` which works (keyed by TAxxxx) — actually consistent, since `tactics` dict is keyed by TAxxxx directly.

**`config.py`** — Central path config, but paths are relative to CWD. Key references:
```
trained_models/classifier.pkl
trained_models/label_encoder.pkl
data/transition_matrix.json
data/enterprise-attack.json
models/minilm
```

### 4.5 Container Orchestration (`docker-compose.yml`)

| Item | Value |
|---|---|
| Honeypot image build | `./honeypot` |
| comm-agent image build | `./comm_agent` |
| Ports | `"2222:22"` (SSH) |
| Honeypot caps | `SYS_PTRACE` (needed for strace) |
| Honeypot limits | mem 512m, pids 100 |
| Security opts | `no-new-privileges:true` (both) |
| Volumes | `honeypot_logs:/honeypot/logs` (rw) + `:ro` for comm-agent; `./agent_output:/agent/output` |
| Networks | `honeynet` (bridge, internal to compose) |
| Restart policy | `unless-stopped` |

Note: `depends_on: honeypot` only orders startup; comm-agent does **not** wait for the honeypot's files to exist (its cleaner polls `os.path.exists` and tolerates missing files, and the listener creates `clean_commands.log` if absent).

---

## 5. Data Flow & Formats

### Raw inputs (on shared volume, written by honeypot)

`commands.log` line format:
```
<ISO datetime> | <SSH_CONNECTION string> | <command>
```
Plus human-readable session banners (with `=== Session Started ===`, `Source:`, `---`).

`syscalls.log`: concatenated `strace` output, one trace after another with no separators.

### Clean outputs (`/agent/output`, bind-mapped to `./agent_output`)

- `clean_commands.log` — one decoded command per line (base64/hex payloads decoded).
- `clean_syscalls.log` — one syscall line per line.
- `intent_output_log.jsonl` — summary records:
  ```json
  {"timestamp":"...", "session_id":"live_session", "input_command":"whoami",
   "previous_tactic":null, "predicted_tactic_id":"TA0007",
   "predicted_tactic_name":"Discovery","confidence":0.374,
   "likely_next_tactics":[{"tactic_id":"TA0008","probability":0.636},
                          {"tactic_id":"TA0004","probability":0.364}],
   "possible_techniques":[{"technique_id":"T1033","name":"System Owner/User Discovery",...}],
   "session_progression":["TA0007"]}
  ```
- `intent_full_output.jsonl` — per-command full distribution over all 14 tactics (TA0001–TA0011, TA0040, TA0042, TA0043).

---

## 6. Sample Telemetry Analysis (from the 10 logged entries)

Commands captured: `whoami`, `id`, `netstat -an`, `ps aux`, `whoamiwhoami`, `nmap 0.0.0.0 -p-`.

| Command | Predicted tactic | Confidence | Notes |
|---|---|---|---|
| `whoami` | TA0007 Discovery | 0.374 | Correct; low confidence (14-way softmax) |
| `id` | TA0007 Discovery | 0.478 | Correct |
| `netstat -an` | TA0007 Discovery | 0.447 | Correct |
| `ps aux` | TA0007 Discovery | 0.441 | Correct |
| `whoamiwhoami` | TA0007 Discovery | 0.245 | Malformed concatenation; model still flags Discovery |
| `nmap 0.0.0.0 -p-` | TA0001 Initial Access | 0.273 | **Misclassification** — arguably Reconnaissance/Discovery or Command-and-Control; also the previously-chosen technique T1133 "External Remote Services" is a poor fit |

Key observations:
- Realistic "live session" reconstruction: Recon/Discovery commands dominate, then a `nmap` scan.
- The `nmap` example demonstrates a known classifier weakness: confidences are low (0.24–0.48), and the transition model nudges progression (e.g. after `nmap` it predicts next = TA0002 Execution with probability 1.0).
- `likely_next_tactics` for all Discovery commands is identical (`TA0008` 0.636 / `TA0004` 0.364), indicating a coarse/sticky transition matrix.
- The summary log is 139 KB vs full log 6 KB — the summary embeds MITRE technique descriptions (very verbose).

---

## 7. Security & Containment Assessment

Strengths:
- Honeypot runs unprivileged (`attacker`), with `no-new-privileges`.
- External exposure limited to SSH port 2222.
- comm-agent is not network-exposed and mounts honeypot data read-only.
- Log rotation bounded (10m × 3 files) on both containers.
- pids/RAM caps on honeypot.

Weaknesses:
- **Full remote code execution inside the honeypot by design** (`bash -c "$cmd"`). If the container lacks proper isolation from the host, an attacker could escape or abuse it. The README itself warns to use an isolated VM and restrict egress.
- **`SYS_PTRACE` + strace on a machine with network tools** (nmap/tcpdump/netcat) is a potent combination if the honeypot is reachable from the internet.
- **No outbound traffic control** (README lists as a known limitation; it also requires the honeypot to fetch packages at build time, which is fine, but at runtime containers share the default bridge egress).
- **Secrets in plaintext**: `attacker:password123` is hard-coded; acceptable for a honeypot but must never be deployed publicly verbatim.
- SSH host keys are not persisted; rotates on restart.
- `agent.py` duplicates appended data across restarts (in-memory offsets).

---

## 8. Missing Artifacts / Gaps (blockers to running the ML pipeline)

The intent engine cannot start until the following are present (all referenced by code, none committed):

| Artifact | Path (relative to comm_agent) | Referenced by |
|---|---|---|
| SentenceTransformer model `minilm` | `models/minilm/` | `embedding_model.py` |
| Trained tactic classifier | `trained_models/classifier.pkl` | `classifier.py`, `config.py` |
| Label encoder | `trained_models/label_encoder.pkl` | `classifier.py`, `config.py` |
| Tactic transition matrix | `data/transition_matrix.json` | `transition_model.py`, `config.py` |
| MITRE STIX bundle | `data/enterprise-attack.json` | `config.py`, `mitre_loader.py` |

Also not present / not committed:
- `agent_output/` directory (auto-created by `docker-compose` bind mount, but the README's manual `mkdir agent_output` step implies it should exist).
- No training scripts for the classifier or transition matrix in the repo.
- No git repository initialized (`Is directory a git repo: no`).

---

## 9. Recommendation Roadmap

Short term (hardening / runnability):
1. Commit (or provide a fetch script for) the five missing ML artifacts; add build steps that download `sentence-transformers` MiniLM and the MITRE bundle (`wget https://raw.githubusercontent.com/mitre/cti/.../enterprise-attack.json`).
2. Make log-tail offsets persistent (store position to disk) to avoid duplicate data on restart.
3. Add per-session grouping/hardening to `file_listener.py`: use real session IDs instead of `live_session`.

Medium term:
4. Add JSON structured telemetry (already partially done via JSONL) and move from prompts/`bash -c` to sandboxed execution (or no execution at all, as README suggests).
5. Restrict honeypot egress (e.g. `internal: true` network or iptables), persist SSH host keys, and rate-limit connections.
6. Add signal handling / error recovery to the listeners (currently single-point-of-failure).

Long term (matches README's own roadmap):
7. eBPF-based syscall capture instead of strace, real-time anomaly detection, SIEM/Kafka integration, per-IP dataset separation, TTY replay logging, behavioral clustering, and session correlation.

---

*Report generated automatically from a full review of the 20 project files.*