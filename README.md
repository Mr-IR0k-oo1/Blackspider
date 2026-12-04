# BlackSpider

BlackSpider is an SSH honeypot with a telemetry pipeline, written in Rust. It records what attackers type, captures the system calls behind each command, and predicts each command's MITRE ATT&CK tactic. The tactic is the attacker's goal, such as Discovery or Privilege Escalation.

> ⚠️ **For research and defensive experimentation only.** The honeypot runs attacker commands for real. Run it only in an isolated VM with outbound traffic restricted. Never expose it on a personal or production network.

## What it produces

| File (in `agent_output/`) | Contents |
|---|---|
| `clean_commands.log` | One executed command per line. Base64 and hex payloads are decoded. |
| `clean_events.jsonl` | Pre-execution commands (`command_id`, `session`, `cwd`, `src_ip`, decoded `cmd`, and typed `raw` when decoded) |
| `command_telemetry.jsonl` | Complete command lifecycle (`command_id`, `session_id`, typed/normalized command, `cwd`, start/end timestamps, `duration_ms`, exit status/error, `trace_status`, byte count, truncation, and `trace_ref`) |
| `clean_syscalls.jsonl` | Bounded `TraceEnvelope` JSONL chunks (`schema_version: 1`) tagged with `session_id` and `command_id` |
| `network_attempts.jsonl` | Attempted outbound IPv4/IPv6 network syscalls (`connect`, `sendto`, `sendmsg`) correlated to `session_id` and `command_id` |
| `auth_events.jsonl` | Versioned (`schema_version: 1`) failed/successful SSH logins, disconnects, and session-end records correlated with `fake-shell` session IDs |
| `detections.jsonl` | Session- and campaign-level behavioral detections (`schema_version: 1`, pinned ATT&CK mappings, rule version, severity, calibrated confidence rationale, supporting event IDs) |
| `intent_output_log.jsonl` | Per command: session, source IP, predicted tactic, confidence, likely next tactics, matching ATT&CK techniques, session progression |
| `intent_full_output.jsonl` | Per command: the probability of every tactic |
| `integrity_manifest.jsonl` | Hash-chained (and optional HMAC-SHA256) audit log of raw/output batches, rotations, prunes, and detected truncations |
| `storage_status.json` | Atomic combined disk-usage report for raw honeypot logs and `agent_output/` against configured budgets |

Every SSH login gets its own session id, so the predictions follow each attacker's progression separately.

## Architecture

```
┌──────────────────────────┐   writes   ┌──────────────────┐  read-only  ┌──────────────────────────────┐
│ honeypot container       │ ─────────▶ │ honeypot_logs    │ ──────────▶ │ comm-agent container         │
│ OpenSSH ──▶ auth-logger  │            │ (Docker volume)  │             │ blackspider run              │
│ fake-shell (login shell) │            └──────────────────┘             │  ├ cleaner: extract + auth   │
│  └ strace per command    │                                             │  │  correlation + net attempts │
└──────────────────────────┘                                             │  └ intent: embed → classify  │
                                                                         │     → transitions → ATT&CK   │
                                                                         └──────────────┬───────────────┘
                                                                                        ▼
                                                                                 agent_output/
```

One Cargo crate builds three binaries:

| Binary | Runs in | Does |
|---|---|---|
| `fake-shell` | honeypot | Attacker's login shell, installed as `/usr/local/bin/bash`. Generates a durable `command_id` and logs `command` to `events.jsonl` **before** execution, runs `/bin/bash -c` under `strace -f` in a private `0700` temp dir, writes bounded `TraceEnvelope` chunks to `syscalls.jsonl`, and emits `command_end` with exit status, duration, and trace status. |
| `auth-logger` | honeypot | Root-owned `/dev/log` syslog receiver (`0660 root:root`). Parses `sshd` auth/disconnect events into `auth.jsonl` (`0640 root:telemetry`), enforces raw size/age rotation & pruning (`0640` on rotated archives), writes `.storage_status.json`, and mirrors lines to stderr for `docker logs`. |
| `blackspider` | comm-agent | `run` (default) runs both workers. `cleaner` correlates shell/auth/syscall logs, evaluates deterministic behavioral rules into `detections.jsonl`, enforces output retention, and seals batches in `integrity_manifest.jsonl`; `intent` runs the ML pipeline; `verify-integrity`, `storage`, and `eval-detections` inspect chain integrity, disk usage, and rule benchmarks. |

Embeddings run in-process with [candle](https://github.com/huggingface/candle) and [tokenizers](https://github.com/huggingface/tokenizers). These ML crates sit behind the default `agent` feature, so the honeypot image builds `fake-shell` without them.

## Quick start

Prerequisites: Docker 20+ with Compose v2, on a Linux host or VM (recommended).

By default, [`docker-compose.yml`](docker-compose.yml) binds SSH **only to `127.0.0.1:2222`** (loopback only, never LAN or public interfaces). For remote capture inside a dedicated, firewall-isolated VM, see [Deployment profiles and hardening](#deployment-profiles-and-hardening).

1. Put the model assets in `assets/` (see [Assets](#assets)).
2. Choose the decoy's SSH password and start the stack. The image build fails without a password.

   ```bash
   echo 'DECOY_SSH_PASSWORD=<weak password, used nowhere else>' > .env   # git-ignored
   mkdir -p agent_output && sudo chown 10001 agent_output   # agent runs as UID 10001
   docker compose up --build -d
   docker ps        # expect: honeypot, comm-agent
   ```

3. Connect as an attacker would, with that password (from the host via loopback):

   ```bash
   ssh deploy@127.0.0.1 -p 2222
   ```

   ```
   whoami
   id
   cat /etc/passwd | head
   dW5hbWU=               # base64 for "uname"; decoded when it is the whole command
   ```

4. Watch the results:

   ```bash
   docker compose logs -f comm-agent
   tail -f agent_output/intent_output_log.jsonl
   ```

## Assets

The intent pipeline needs these files. They are git-ignored, and Docker copies `assets/` into `/agent`:

```
assets/
├── models/minilm/                  SentenceTransformer model folder
├── trained_models/classifier.json  see "Classifier format"
└── data/
    ├── transition_matrix.json      {"TA0007": {"TA0004": 0.6, ...}, ...}
    └── enterprise-attack.json      MITRE ATT&CK STIX bundle (MITRE CTI project)
```

Without them, the honeypot and the cleaner still run, but the intent worker stops at startup and `blackspider run` exits (Docker restarts it).

**Embedding model.** A BERT-family SentenceTransformer folder, such as `sentence-transformers/all-MiniLM-L6-v2` from Hugging Face. It needs `config.json`, `tokenizer.json`, and `model.safetensors` (or `pytorch_model.bin`). Pooling, normalization and the maximum sequence length are read from `modules.json`, `1_Pooling/config.json` and `sentence_bert_config.json`.

### Training the classifier & transition matrix in Rust

Once `assets/models/minilm/` is present, BlackSpider builds and trains `assets/trained_models/classifier.json`, `assets/data/transition_matrix.json`, and `assets/data/enterprise-attack.json` natively in Rust using [`src/train.rs`](src/train.rs) and the labeled command/session corpus [`data/intent_training_corpus.jsonl`](data/intent_training_corpus.jsonl):

```bash
cargo run --release --locked --bin blackspider -- train-intent
```

This encodes commands directly with `EmbeddingModel` (Candle BERT, guaranteeing zero training/inference embedding drift), selects L2 regularization via 5-fold stratified cross-validation, fits the multinomial logistic regression classifier + Laplace-smoothed Markov transition matrix, and prints a JSON validation & smoke-test report.

### Classifier format

`classifier.json` holds a linear (logistic-regression) model over the embedding vector:

```json
{
  "format": "blackspider-linear-v1",
  "mode": "multinomial",
  "classes": ["TA0002", "TA0004", "TA0007"],
  "coef": [[0.12, -0.03, ...], [...], [...]],
  "intercept": [0.4, -0.1, 0.2]
}
```

| Field | Meaning |
|---|---|
| `classes` | Tactic ids, one per probability column |
| `coef` | One row per class, each the length of the embedding (384 for MiniLM). `binary` mode has a single row. |
| `intercept` | One value per `coef` row |
| `mode` | `multinomial`: softmax over scores. `ovr`: per-class sigmoid, then normalized. `binary`: two classes, `[1 − σ(z), σ(z)]` |

The agent validates shapes at startup and refuses a malformed file.

## Honeypot log format & schema migration

`fake-shell` writes versioned (`schema_version: 1`) lifecycle JSONL events to `/var/log/sysstat/events.jsonl` and structured `TraceEnvelope` chunks to `/var/log/sysstat/syscalls.jsonl`:

```json
{"schema_version":1,"ts":"2026-11-30T05:21:51.061565Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"session_start","user":"deploy","mode":"interactive"}
{"schema_version":1,"ts":"2026-11-30T05:21:51.062254Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"command","command_id":"1a22ae6fdd5-4d68-c0001","cmd":"dW5hbWU=","cwd":"/home/deploy"}
{"schema_version":1,"ts":"2026-11-30T05:21:51.076410Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"command_end","command_id":"1a22ae6fdd5-4d68-c0001","start_ts":"2026-11-30T05:21:51.062254Z","end_ts":"2026-11-30T05:21:51.076410Z","duration_ms":14,"exit_code":0,"trace_status":"captured","trace_bytes":4182,"trace_truncated":false,"trace_ref":"syscalls.jsonl#1a22ae6fdd5-4d68-c0001"}
{"schema_version":1,"ts":"2026-11-30T05:21:52.187431Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"session_end","commands":1}
```

`mode` is `interactive` for a login and `exec` for `ssh host <cmd>`.

### Schema migration & failure semantics
- **Migration from `syscalls.log` / `clean_syscalls.log`**: Prior versions appended raw `strace` text to `syscalls.log`, which mixed concurrent sessions and lacked `command_id` boundaries. `syscalls.log` and `clean_syscalls.log` are replaced by structured JSONL `TraceEnvelope` files (`syscalls.jsonl` -> `clean_syscalls.jsonl`) plus `command_telemetry.jsonl` (which correlates `command` + `command_end` by exact `command_id` and rewrites `trace_ref` to `clean_syscalls.jsonl#<command_id>`). Legacy `events.jsonl` lines without `schema_version` or `command_id` continue to parse for `clean_commands.log` and `clean_events.jsonl`.
- **Pre-execution guarantee & symlink safety**: `command` is logged before execution; if `events.jsonl` cannot be written or is a symlink, the command does not run. Temp trace files are created in a per-shell `0700` private directory via `O_CREAT | O_EXCL`, verified by `(dev, ino)` before reading, and log appends refuse symlinks (`open_append_no_symlink`).
- **Visible failure & separation semantics**: `trace_status` explicitly distinguishes `captured`, `truncated`, `empty`, `untraced_builtin`, `simulated_persona`, `strace_unavailable`, and `failed`. Controlled decoy responses (`simulated_persona`) execute in-process without spawning `/bin/bash` or `strace`; real OS executions are traced via `strace`. If `syscalls.jsonl` persistence or trace integrity verification fails, `command_end` records `trace_status: "failed"`, `trace_ref: null`, and `trace_error` instead of mis-associating or dropping the failure silently. `cleaner` skips malformed lines non-fatally and logs skip counts to stderr.

### Authentication telemetry & chosen source of truth

`sshd` runs with `SyslogFacility AUTH`, `LogLevel VERBOSE`, and `UsePAM yes`, sending structured facility/PID auth messages directly to `/dev/log` inside the `honeypot` container instead of container stdout/Docker logs:

- **Why `/dev/log` + `fake-shell` correlation (and not Docker logs or PAM alone)**:
  - Scraping Docker container logs requires host log/Docker socket access and breaks `comm-agent`'s `network_mode: none` / named-volume isolation.
  - PAM (`pam_exec`) alone lacks client source port (`src_port`), SSH auth method (`password`/`publickey`/`none`), pre-PAM rejections (`AllowUsers`, `MaxAuthTries`, preauth disconnects), and post-auth disconnect events.
  - `sshd` over `/dev/log` provides `src_ip`, `src_port`, attempted `username`, `auth_method`, `sshd_pid`, policy/disconnect reasons, and **never logs plaintext passwords**. `auth-logger` binds `/dev/log` (`0660 root:root`) and writes `schema_version: 1` JSONL directly to `/var/log/sysstat/auth.jsonl` (`0640 root:telemetry`, tamper-resistant against `deploy`).
  - `cleaner` tails `auth.jsonl` and correlates successful logins and disconnects with `fake-shell`'s `session_id` via `(src_ip, src_port, username)` into `agent_output/auth_events.jsonl`. Malformed or partial lines are skipped/preserved non-fatally, and control characters in usernames/reasons are sanitized.

Sample sanitized `agent_output/auth_events.jsonl` records:

```json
{"schema_version":1,"ts":"2026-12-04T01:57:02.114021Z","event_id":"auth-19aea1c-2a-0","src_ip":"198.51.100.7","src_port":33221,"username":"admin","auth_result":"failed","auth_method":"password","sshd_pid":44,"invalid_user":true}
{"schema_version":1,"ts":"2026-12-04T01:57:05.002190Z","event_id":"auth-19aea1c-2a-1","src_ip":"10.0.0.9","src_port":55555,"username":"deploy","auth_result":"success","auth_method":"password","session_id":"1a22ae6fdd5-4d68","sshd_pid":47,"preauth":false}
{"schema_version":1,"ts":"2026-12-04T01:57:11.408712Z","event_id":"auth-19aea1c-2a-2","src_ip":"10.0.0.9","src_port":55555,"username":"deploy","auth_result":"disconnected","session_id":"1a22ae6fdd5-4d68","auth_event_id":"auth-19aea1c-2a-1","sshd_pid":47,"preauth":false,"reason":"disconnected","duration_ms":6406}
{"schema_version":1,"ts":"2026-12-04T01:57:11.410055Z","event_id":"auth-19aea1c-2a-3","src_ip":"10.0.0.9","src_port":55555,"username":"deploy","auth_result":"session_end","session_id":"1a22ae6fdd5-4d68","auth_event_id":"auth-19aea1c-2a-1","preauth":false,"reason":"session_end","commands":7,"duration_ms":6407}
```

## Configuration

Every path has a default that matches the container layout, and each one can be overridden:

| Variable | Used by | Default |
|---|---|---|
| `BLACKSPIDER_LOG_DIR` | both; don't set it in the honeypot, where `env` would show it | `/var/log/sysstat` |
| `BLACKSPIDER_OUTPUT_DIR` | agent | `/agent/output` |
| `BLACKSPIDER_EMBEDDING_MODEL` | agent | `models/minilm` |
| `BLACKSPIDER_CLASSIFIER` | agent | `trained_models/classifier.json` |
| `BLACKSPIDER_TRANSITION_MATRIX` | agent | `data/transition_matrix.json` |
| `BLACKSPIDER_MITRE_BUNDLE` | agent | `data/enterprise-attack.json` |
| `BLACKSPIDER_MAX_FILE_BYTES` | both (`auth-logger`, `comm-agent`) | `16777216` (16 MiB) |
| `BLACKSPIDER_MAX_ROTATED_FILES` | both | `5` rotated archives per stream |
| `BLACKSPIDER_MAX_AGE_SECS` | both | `604800` (7 days) |
| `BLACKSPIDER_RAW_MAX_TOTAL_BYTES` | `auth-logger` | `134217728` (128 MiB) |
| `BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES` | `comm-agent` | `268435456` (256 MiB) |
| `BLACKSPIDER_LIMIT_POLICY` | both | `rotate_and_prune` (`rotate_and_prune` or `halt_writes`) |
| `BLACKSPIDER_INTEGRITY_KEY` | `comm-agent` only (never set in `honeypot`) | unset (hash chain only; set for HMAC-SHA256) |
| `BLACKSPIDER_INTEGRITY_KEY_FILE` | `comm-agent` only (never set in `honeypot`) | unset (alternative path to secret key file, e.g. `/run/secrets/...`) |
| `BLACKSPIDER_FIREWALL_LOG` | `comm-agent` only (never mounted/set in `honeypot`) | unset (optional `:ro` host `BLACKSPIDER_EGRESS_DROP` log for non-shell/ICMP drops) |
| `BLACKSPIDER_ANALYST_BIND` | `blackspider analyst` (local host only) | `127.0.0.1:8787` (loopback only unless `--allow-remote`) |
| `BLACKSPIDER_ANALYST_ALLOW_REMOTE` | `blackspider analyst` | unset (`1` required alongside explicit token to bind non-loopback) |
| `BLACKSPIDER_ANALYST_TOKEN` / `_TOKEN_FILE` | `blackspider analyst` | ephemeral 256-bit local token if loopback; required (`>= 24` chars) if remote |
| `BLACKSPIDER_ANALYST_ALLOW_RAW` | `blackspider analyst` | unset (`1` / `--allow-raw-logs` required for `/api/v1/raw/*`) |

Relative paths are resolved against the working directory (`/agent` in the image).

## Telemetry storage, integrity, recovery & privacy

### Rotation, retention & disk-budget behavior

- **Raw logs (`/var/log/sysstat`, managed by root `auth-logger`)**: Every 2 seconds, `auth-logger` checks `events.jsonl`, `syscalls.jsonl`, and `auth.jsonl`. Files exceeding `BLACKSPIDER_MAX_FILE_BYTES` (default 16 MiB) are atomically rotated (`<stem>.<ts_ms>-<seq>.<ext>`) with `0640 root:telemetry` permissions on the archive — removing world write access (`o+w`) from historical raw logs while preserving active file permissions (`0662` on `events.jsonl`/`syscalls.jsonl`, `0640` on `auth.jsonl`).
- **Agent outputs (`agent_output/`, managed by `comm-agent`)**: All 8 output streams (`clean_commands.log`, `clean_events.jsonl`, `command_telemetry.jsonl`, `clean_syscalls.jsonl`, `auth_events.jsonl`, `network_attempts.jsonl`, `intent_output_log.jsonl`, `intent_full_output.jsonl`) obey the same per-file, generation (`BLACKSPIDER_MAX_ROTATED_FILES`), age (`BLACKSPIDER_MAX_AGE_SECS`), and directory budget (`BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES`) limits under ledger lock coordination.
- **Limit policies (`BLACKSPIDER_LIMIT_POLICY`)**:
  - `rotate_and_prune` (default): Rotates oversized files and deletes oldest rotated archives (recording `prune` entries in `integrity_manifest.jsonl`) to keep total usage within `BLACKSPIDER_RAW_MAX_TOTAL_BYTES` / `BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES`.
  - `halt_writes`: Prunes eligible rotated archives first; if total directory size still reaches budget, pauses new `auth.jsonl` appends and stops `comm-agent` from consuming queued raw batches (without advancing tailer offsets so queued data is not dropped) until space is freed.
- **Disk-usage visibility**: Both components emit warnings at `>= 80%` budget usage and transition warnings when halting/resuming. Live machine-readable status is written atomically to `agent_output/storage_status.json` (and `/var/log/sysstat/.storage_status.json`, `0640 root:telemetry` — never readable by `deploy`):

```bash
docker compose exec comm-agent /usr/local/bin/blackspider storage
```

### Tamper-evident integrity manifests

Every append batch to `agent_output/*` (along with raw batch digests `"raw:events.jsonl"`, `"raw:syscalls.jsonl"`, `"raw:auth.jsonl"`, `rotation`, `prune`, and `truncation_detected` lifecycle events) is sealed into `agent_output/integrity_manifest.jsonl`:

- Each `ManifestEntry` (`schema_version: 1`) computes a batch SHA-256 digest and links `chain_hash = SHA256("v1|seq|ts|kind|stream|file|byte_start|byte_end|line_count|batch_sha256|prev_chain_hash")`.
- When `BLACKSPIDER_INTEGRITY_KEY` or `BLACKSPIDER_INTEGRITY_KEY_FILE` is set on `comm-agent` (never exposed to `honeypot`), each entry also includes `hmac_sha256 = HMAC-SHA256(key, chain_hash)`.
- Verify the complete chain, optional HMAC tags, and retained active + rotated output file slices at any time:

```bash
docker compose exec comm-agent /usr/local/bin/blackspider verify-integrity
```

### Atomic writes & crash/restart recovery

- **Atomic metadata**: `.state/*.offset`, `.state/integrity.json`, `storage_status.json`, and `.storage_status.json` are written to unique `O_CREAT | O_EXCL` temp siblings (refusing symlinks), flushed with `sync_all()`, atomically renamed, and parent-directory synced.
- **Partial writes & flood protection**: `Tailer` buffers incomplete trailing lines without `\n` across polls up to `2 MiB` (advancing past malformed newline-less floods beyond 2 MiB) and bounds per-poll reads to `4 MiB` (`MAX_TAIL_BATCH_BYTES`) to prevent agent OOM.
- **Rotation & restart continuity**: `Tailer` stores `(dev, ino)` plus a 4 KiB header SHA-256 digest in `.state/*.offset`. After rotation or container restart, it drains any remaining lines from the matched rotated archive first before resetting to offset `0` on the new active file.
- **In-place truncation detection**: If a file shrinks below its saved offset (`new_len < offset`), `Tailer` rewinds to `0` and surfaces a truncation event, which `cleaner` logs prominently and seals as `truncation_detected` in `integrity_manifest.jsonl`.
- **Integrity ledger recovery & state migration**: `IntegrityLedger::open` reconciles `.state/integrity.json` against trailing valid entries in `integrity_manifest.jsonl` so a crash between manifest append and state commit never forks or breaks `seq` / `chain_hash`. Legacy bare-integer `.state/*.offset` files are automatically migrated to JSON state on first load.

### Data retention & privacy implications

- **Collected fields**: Telemetry stores source IP/port, attempted usernames, SSH auth result/method/reason, commands, decoded payloads, `cwd`, exit codes, syscall traces, and inferred MITRE ATT&CK classifications. **Plaintext SSH passwords are never logged.**
- **Retention bounds**: Under default settings, raw honeypot volumes stay bounded at `128 MiB` (`auth`, `events`, `syscalls`) and `agent_output/` at `256 MiB`, expiring rotated archives after `7 days` (`604800s`).
- **Privacy & audit tradeoff**: When archives are expired/pruned, `integrity_manifest.jsonl` retains **only** SHA-256 digests, byte ranges, filenames, and `prune` records (zero attacker commands, IPs, or usernames) so chain-of-custody verification still passes across legitimate deletions without retaining expired PII. Operators subject to strict privacy/GDPR deletion policies should account for metadata still retained in active logs (`max_file_bytes`) and off-host archives, and export/encrypt `agent_output/` alongside `BLACKSPIDER_INTEGRITY_KEY_FILE` if long-term forensic retention beyond 7 days is required.

## Building and testing without Docker

```bash
cargo test                                   # agent + shell
cargo test --no-default-features             # shell-only build
cargo clippy --all-targets
cargo build --release
BLACKSPIDER_LOG_DIR=./logs BLACKSPIDER_OUTPUT_DIR=./out ./target/release/blackspider cleaner
```

## Example output

`clean_commands.log`:

```
whoami
id
cat /etc/passwd | head
uname
```

`intent_output_log.jsonl` (one entry, formatted for reading):

```json
{
  "timestamp": "2026-11-28T10:15:02.418233",
  "command_ts": "2026-11-28T10:15:01.902114Z",
  "src_ip": "10.0.0.9",
  "session_id": "1a22ae6fdd5-4d68",
  "input_command": "whoami",
  "previous_tactic": null,
  "predicted_tactic_id": "TA0007",
  "predicted_tactic_name": "Discovery",
  "confidence": 0.9412,
  "likely_next_tactics": [{ "tactic_id": "TA0002", "probability": 0.41 }],
  "possible_techniques": [{ "technique_id": "T1033", "name": "System Owner/User Discovery", "description": "..." }],
  "session_progression": ["TA0007"]
}
```

The values are illustrative; real ones depend on your trained models.

## Behaviour notes

- **The shell looks real.** The prompt is `deploy@web-prod-01:~$` (hostname set in `docker-compose.yml`), and `cd`, `cd -` and `cd ~` persist between commands with bash's error messages. `/etc/passwd` shows the login shell as `/usr/local/bin/bash`.
- **A bare `bash` or `sh` stays inside the fake shell,** so each command typed in it is logged as it runs. This includes `ssh host bash`.
- **`bash` with a script or `-c`, or inside a longer command, is the real bash,** traced with the command that started it. As root in the container, use `/bin/bash`: plain `bash` is the fake shell.
- **SSH forwarding and key-based persistence are disabled** (`AllowTcpForwarding no`, `AllowStreamLocalForwarding no`, `AllowAgentForwarding no`, `X11Forwarding no`, `PermitTunnel no`, `GatewayPorts no`, `PubkeyAuthentication no`, `PermitRootLogin no`, `AllowUsers deploy`, `MaxAuthTries 4`, `MaxStartups 10:30:30`), because forwarded channels bypass the shell and public keys would let an intruder persist across `DECOY_SSH_PASSWORD` changes.
- **Ctrl-C stops the running command, not the session.** Ctrl-D, `exit` and `logout` end it.
- **Each command runs once,** under `strace`, with its own trace file, so concurrent sessions don't mix traces. Traces over 4 MiB per command are truncated with a marker line.
- **`ssh host <cmd>` is captured too:** the shell handles sshd's `-c <cmd>` form.
- **Raw shell/syscall logs are write-only (`0662`); auth logs are root-only (`0640`).** `deploy` cannot read, list, or delete any log in `/var/log/sysstat`, and cannot write or truncate `auth.jsonl`. Only the agent's group (GID 10001) can read them.
- **Symlink-safe file handling & atomic state**: `fake-shell` creates per-command traces inside a private `0700` temp directory (`O_CREAT | O_EXCL` + `(dev, ino)` verification) and refuses symlinks when appending to `events.jsonl` and `syscalls.jsonl`; `comm-agent` and `auth-logger` use `O_CREAT | O_EXCL` + `sync_all` + `rename` for state, status, and rotation staging.
- **Host keys are generated per deployment** on first start, stored in the `honeypot_hostkeys` volume, and survive rebuilds. To run several decoys as one server, mount the same volume at `/var/lib/ssh-hostkeys` in each. It can be `:ro` once the keys exist.
- **`DECOY_SSH_PASSWORD` is a build secret.** Docker doesn't rebuild when it changes, so run `docker compose build --no-cache honeypot` after changing it.
- **The agent has no network** (`network_mode: none`); it only reads and writes files, and `honeypot_logs` is mounted `:ro` so the agent is never writable from the honeypot.
- **Restarts don't duplicate data or lose rotated batches.** The agent atomically saves `(dev, ino)` + header-hash state for each log in `agent_output/.state/`, automatically migrates legacy integer offset files, and drains rotated archives before switching to fresh active logs.
- **Piped commands are kept whole** (`cat /etc/passwd | head`).
- **Encoded payloads are decoded only when they are the whole command.** `dW5hbWU=` becomes `uname`; `echo dW5hbWU=` is kept as typed.
- **Partial log lines wait** for the next poll, and truncated logs are re-read from the start.
- **A bad command doesn't stop the agent:** analysis errors are logged and skipped.

## Behavioral detection, ATT&CK pinning & measurement

Alongside isolated command embeddings (`intent_output_log.jsonl`, retained strictly as non-authoritative command-level context), `cleaner` runs a versioned (`RULE_ENGINE_VERSION = "1.0.0"`) deterministic rule layer ([`src/detect.rs`](src/detect.rs)) that correlates SSH auth, command lifecycles, `strace` process/file activity, and denied outbound network attempts into `agent_output/detections.jsonl`:

- **Pinned MITRE ATT&CK taxonomy**: Rules resolve only against BlackSpider's version-controlled, SHA-256-verified STIX bundle [`data/mitre_attack_pinned_v15_1.json`](data/mitre_attack_pinned_v15_1.json) (`ATT&CK-Enterprise-Linux-v15.1`), never an untracked live feed.
- **Conservative attribution**: Exact technique/subtechnique IDs are emitted only when concrete signals support them; ambiguous signals (such as an unknown binary triggering a denied outbound `connect`) emit `attribution_specificity: "tactic_only"` (`technique_ids: []`) rather than guessing a specific technique.
- **Correlated rule families (`RULE_CATALOG`)**:
  - Auth campaigns (300s window, event-timestamp driven): `BS-AUTH-001` Password Guessing (`T1110.001`), `BS-AUTH-002` Password Spraying (`T1110.003`), `BS-AUTH-003` Credential Stuffing (`T1110.004`), with compromise escalation when `Accepted` follows prior failures.
  - Session behavior: `BS-DISC-001` Multi-Domain Discovery (`TA0007`), `BS-OBF-001` Encoded/Obfuscated Execution (`T1027.010`/`T1027`), `BS-EXEC-001` Shell Chaining & Interpreters (`T1059.004`/`T1059.006`/`T1059`), `BS-C2-001` Download/Callback (`TA0011`/`T1105`/`T1071.001`/`T1095`), `BS-PERS-001` Persistence Modification (`T1053.003`/`T1098.004`/`T1543.002`/`T1546.004`/`T1136.001`), `BS-CRED-001` Credential Access (`T1003.008`/`T1552.001`/`T1552.004`), `BS-LAT-001` Tunneling/Proxy/Lateral Movement (`T1572`/`T1090`/`T1021.004`), and `BS-IMP-001` Destructive Impact & Indicator Removal (`T1485`/`T1489`/`T1499.001`/`T1070.002`/`T1070.003`).

### Measurement: precision, recall, calibration & blind spots

Run the offline labeled scenario suite (`10` scenarios across all 9 attack domains plus benign developer/ops edge cases):

```bash
blackspider eval-detections   # outputs JSON precision, recall, FPR, and mean confidence scores
```

- **Confidence calibration**: Rules use monotonic multi-modality tiers (`Tentative < 0.70`, `Moderate 0.70..0.85`, `High >= 0.85`). Command-only indicators stay `Tentative`/`Moderate`, while `strace` `execve`/`openat` corroboration (`+0.08`) and denied outbound `NetworkAttempt` syscalls (`+0.12`) promote detections to `High`. Single failed logins, local loopback healthchecks (`127.0.0.1`), `crontab -l`, `.env.example`, and single `whoami`/`ls` checks are explicitly gated to prevent false positives.
- **Known blind spots**:
  - Commands inside SFTP (`Subsystem sftp`), scripts read via stdin/heredocs (`bash -s`), or subshells spawned via `python3 -c 'pty.spawn(...)'` bypass per-command parsing until shell exit (`TraceEnvelope` captures syscalls, not interactive subshell keystrokes).
  - Traces truncated beyond 4 MiB or suppressed when `strace` is unavailable degrade trace corroboration cleanly (lowering rule confidence instead of fabricating evidence).
  - Pre-auth SSH windows assume clock-ordered `auth.jsonl` records and track up to `2048` active source IPs / sessions in bounded memory.

## Local analyst interface (API schema v1)

For investigating captured sessions without external frameworks or agent network exposure (`comm-agent` stays `network_mode: none`), [`src/analyst.rs`](src/analyst.rs) provides a built-in loopback-first HTTP/JSON + vanilla HTML/JS workbench reading `agent_output/` on the host (or the bundled [`fixtures/analyst_sample/`](fixtures/analyst_sample/) dataset):

```bash
cargo run --bin blackspider -- analyst --fixture          # bundled correlated fixture
blackspider analyst --output-dir ./agent_output         # live cleaned telemetry
```

- **Local-by-default & remote guardrails**: Binds `127.0.0.1:8787` (`DEFAULT_ANALYST_BIND`) and generates a 256-bit ephemeral Bearer token at startup unless `BLACKSPIDER_ANALYST_TOKEN` / `--token-file` is set. Non-loopback binds refuse to start unless **both** `--allow-remote` (`BLACKSPIDER_ANALYST_ALLOW_REMOTE=1`) and an explicit `>= 24`-character Bearer token are configured.
- **Versioned API (`ANALYST_API_SCHEMA_VERSION = 1`)**:
  - `GET /`: serves the static vanilla UI ([`src/analyst_ui.html`](src/analyst_ui.html)) with zero telemetry/secrets embedded, DOM `.textContent` XSS-safe rendering, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and strict CSP (`frame-ancestors 'none'`).
  - `GET /api/v1/schema`, `/api/v1/snapshot`, `/api/v1/detections`, `/api/v1/sessions`, `/api/v1/auth-campaigns`, `/api/v1/source-ips`, `/api/v1/commands`, `/api/v1/network`, `/api/v1/traces/<command_id>`, `/api/v1/export.json`: all require constant-time `Authorization: Bearer <token>` (`401 Unauthorized` otherwise), support severity (`min_severity`, `severity`), `session_id`, `src_ip`, and text filtering, and download versioned filtered JSON snapshots (`blackspider-investigation-v1.json`).
  - Every `DetectionView` carries `resolved_evidence`, mapping every `supporting_event_ids` entry back to its exact `auth_event`, `command`, `syscall_line` (`clean_syscalls.jsonl#<cid>#L<n>`), or `network_attempt` record.
- **No unauthenticated raw log exposure**: Raw honeypot logs (`GET /api/v1/raw/{events|syscalls|auth}`) remain disabled (`403 Forbidden`) by default, require both `--allow-raw-logs` (`BLACKSPIDER_ANALYST_ALLOW_RAW=1`) and valid Bearer auth, refuse symlinks, allowlist only `events`/`syscalls`/`auth`, and cap responses at 200 trailing lines.
- **Rich React/Bun analyst workbench (`frontend/`)**: An optional local-first React UI (`(cd frontend && bun install --frozen-lockfile && bun dev)`) that binds `127.0.0.1` by default, parses all v1 `agent_output/*.jsonl` streams or `fixtures/analyst_sample/`, and can connect to `blackspider analyst` via Bearer token or import exported `blackspider-investigation-v1.json` snapshots.

## Decoy persona & simulation boundaries

To reduce trivial honeypot fingerprinting without adding attacker tools or container privileges, the decoy presents a coherent **"small production web server"** persona (`web-prod-01.northstar-web.example`) defined declaratively in [`src/persona.rs`](src/persona.rs) and [`deploy/persona/`](deploy/persona/):

- **Host & accounts**: Hostname `web-prod-01` (Compose), SSH user `deploy` (`uid 1000`, `AllowUsers deploy`), standard `www-data`, and non-login service accounts (`svc_web`, `ops`, `postgres` with `/usr/sbin/nologin` and locked passwords — zero extra SSH logins or privileges).
- **Staged filesystem & read-only sample logs**: Read-only `/var/www/northstar-web/{current -> releases/2026-11-18,shared}`, `/etc/nginx/sites-enabled/northstar.conf`, `/var/log/nginx/{access,error}.log`, `/var/log/northstar/worker.log`, plus `/home/deploy` `tmpfs` fixtures (`NOTES.txt`, `.env.example`, `.bash_history`, `deploy-status.sh`, `.ssh/config`).
- **Safe inert artifacts**: All hostnames use RFC 2606 reserved suffixes (`.example`, `.invalid`), all remote IPs use RFC 5737 `TEST-NET` ranges (`192.0.2.*`, `198.51.100.*`, `203.0.113.*`) or `127.0.0.1`, `.ssh/config` enforces `PasswordAuthentication no` with **no private SSH keys**, and `.env.example` contains only disabled dummy placeholders (`northstar-signing-disabled-...`).

### Real vs. simulated behavior

| Interaction / Command | Execution Mode | `trace_status` | Behavior & Tradeoffs |
|---|---|---|---|
| Builtins (`cd`, `exit`, `logout`, bare `bash`/`sh`) | In-process shell builtin | `untraced_builtin` | Updates virtual shell state/nesting; never spawns a child binary. |
| Standalone read-only enumeration (`ps`/`ps aux`/`ps -ef`, `ss`, `netstat`, `systemctl status`/`list-units`/`is-active`, `service --status-all`, `df`, `mount`, `uptime`, `w`, `who`, `last`) | In-process deterministic persona simulator (`try_simulate_command`) | `simulated_persona` | Returns coherent `nginx`/`northstar-api`/`postgresql`/`sshd`/`cron` metadata and hides internal tells (`auth-logger`, `/var/log/sysstat`, container `overlay`). No extra services or capabilities run. |
| Filesystem inspection of `/var/www/northstar-web`, `/etc/nginx`, `/var/log/{nginx,northstar}`, `/home/deploy` (`cat`, `ls`, `grep`, `find`, `tail`) | Real `/bin/bash -c` under `strace -f` | `captured` / `truncated` | Real container files read and traced as normal syscalls. |
| Pipelines, scripts, compound commands (`ps aux \| grep nginx`, `uptime; id`), direct `/bin/ps`, mutating `systemctl`, `curl`, `python3`, etc. | Real `/bin/bash -c` under `strace -f` | `captured` / `truncated` / `empty` / `failed` | Runs for real in the restricted container. Compound pipelines or direct `/proc` reads bypass standalone command simulation and observe real container `/proc` and mounts; we keep interception narrow intentionally rather than emulating bash. |

## Deployment profiles and hardening

BlackSpider ships two explicit Compose files so local development is never publicly exposed by accident:

| Profile | File | SSH Bind | Intended Use |
|---|---|---|---|
| **Local (default)** | `docker-compose.yml` | `127.0.0.1:2222:22` | Local testing on loopback only (`docker compose up --build -d`) |
| **Research (isolated VM)** | `docker-compose.research.yml` | `${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222:22` | Dedicated, egress-firewalled lab VM (`docker compose -f docker-compose.research.yml up --build -d`) |

> Do **not** combine `-f docker-compose.yml -f docker-compose.research.yml`: Compose appends `ports` lists across files, which collides on port `2222`. Run `-f docker-compose.research.yml` standalone, optionally setting `BLACKSPIDER_RESEARCH_BIND_IP` to a specific VM interface IP.

### Container controls applied in both profiles

- **`honeypot`**:
  - Drops all Linux capabilities (`cap_drop: [ALL]`) and adds back only what `sshd` and `strace` require (`AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `KILL`, `NET_BIND_SERVICE`, `SETGID`, `SETUID`, `SYS_CHROOT`, `SYS_PTRACE`). Notably drops `NET_RAW`, `MKNOD`, `SETFCAP`, `SETPCAP`, and `FSETID`.
  - Sets `security_opt: [no-new-privileges:true]` (note: `sudo` and setuid binaries fail by design inside the container).
  - Sets `read_only: true` on the root filesystem with explicit bounded `tmpfs` mounts (`/run` 16 MiB `noexec,nosuid,nodev`, `/tmp` 64 MiB `noexec,nosuid,nodev`, `/var/tmp` 32 MiB `noexec,nosuid,nodev`, `/home/deploy` 64 MiB `nosuid,nodev`) and `shm_size: 16m`. Direct binary execution from `/tmp` fails (`noexec`), while scripts (`bash /tmp/x.sh`, `python3 /tmp/x.py`) and execution inside `/home/deploy` still work.
  - Enforces `cpus: 1.0`, `mem_limit: 512m`, `memswap_limit: 512m`, `pids_limit: 100`, `ulimits.nofile` (`1024`/`2048`), and `restart: unless-stopped`.
  - Mounts zero host paths and provides no Docker socket (`/var/run/docker.sock`) access; uses only named volumes (`honeypot_logs`, `honeypot_hostkeys`).
- **`comm-agent`**:
  - Preserves `network_mode: none`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `read_only: true`, `/tmp` 16 MiB `noexec,nosuid,nodev` `tmpfs`, and read-only access to `honeypot_logs`.
  - Enforces `cpus: 2.0`, `mem_limit: 1g`, `memswap_limit: 1g`, `pids_limit: 128`, `ulimits.nofile` (`1024`/`2048`), and `restart: unless-stopped`.

### Outbound network containment (defense in depth)

An attacker inside `honeypot` must never be able to reach the internet, host LAN, cloud metadata (`169.254.0.0/16`), host/Docker services, or `comm-agent`, while inbound SSH on port `2222` remains functional and without using privileged containers or `network_mode: host`.

#### Layer 1 — Docker & container configuration
- **`comm-agent`**: Uses `network_mode: none` (zero non-loopback interfaces; isolated from `honeypot` and all external networks).
- **Deterministic bridge (`honeynet`)**: Configures `br-honeynet` (`172.30.99.0/24`, gateway `172.30.99.1`), disables inter-container communication (`enable_icc: "false"`), disables outbound NAT (`enable_ip_masquerade: "false"`), and sets `enable_ipv6: false`.
- **Docker embedded DNS (`127.0.0.11`) sinkhole**: On user-defined bridges, `dockerd` forwards `127.0.0.11` DNS lookups from the host namespace, bypassing `DOCKER-USER`. Setting `dns: [192.0.2.53]` (RFC 5737 `TEST-NET-1`), `dns_search: [invalid]`, and `dns_opt: [timeout:1, attempts:1]` prevents `dockerd` from contacting the host's real upstream resolvers.
- **IPv6 disabled**: Container sysctls (`net.ipv6.conf.{all,default}.disable_ipv6=1`) and `sshd` `AddressFamily inet` prevent IPv6 egress paths.

#### Layer 2 — Host / VM firewall enforcement (mandatory)
Docker's `internal: true` removes the default gateway and breaks return routing for remote inbound SSH connections. On a Linux host/VM, enforce stateful default-deny egress on `br-honeynet` using [`deploy/egress-firewall.sh`](deploy/egress-firewall.sh):

```bash
sudo ./deploy/egress-firewall.sh apply
sudo ./deploy/egress-firewall.sh status
```

This hooks `BS_EGRESS_FWD` into `DOCKER-USER` (`FORWARD`) and `BS_EGRESS_IN` into `INPUT` for `br-honeynet` / `172.30.99.0/24`, installs `ip6tables` drop guards, and blackholes `192.0.2.53/32` (`OUTPUT` drop + `ip route replace blackhole 192.0.2.53/32`):
- **Permitted**: Only established SSH reply packets (`-p tcp --sport 22 -m conntrack --ctstate ESTABLISHED`).
- **Logged & dropped**: Every other packet from `br-honeynet` hits rate-limited kernel logging (`BLACKSPIDER_EGRESS_DROP: `) and unconditional `DROP`.

#### Threat model by protocol & evasion path

| Vector | How it is blocked | How attempts are observed |
|---|---|---|
| **DNS** (`127.0.0.11` stub, `@8.8.8.8` UDP/TCP, DoT/DoH) | `dockerd` stub points to blackholed `192.0.2.53`; direct DNS UDP/TCP/TLS dropped by `DOCKER-USER` + `INPUT`. | `BLACKSPIDER_EGRESS_DROP` / `BLACKSPIDER_DNS_SINK_DROP` kernel logs + DNS wire QNAME/QTYPE decoded in `network_attempts.jsonl`. |
| **TCP** (internet, RFC1918 LAN, cloud IMDS `169.254.169.254`, host gateway `172.30.99.1`, Docker ports) | No `MASQUERADE`; `BS_EGRESS_FWD` + `BS_EGRESS_IN` drop all non-`sport 22 ESTABLISHED` TCP. | Kernel `LOG` on dropped SYNs + `strace` `connect`/`getsockopt(SO_ERROR)`/`poll` in `network_attempts.jsonl`. |
| **UDP** (QUIC, WireGuard, OpenVPN, NTP, probes) | Dropped in `BS_EGRESS_FWD` + `BS_EGRESS_IN` (never matches TCP `sport 22`). | Kernel `LOG` + `connect`/`sendto`/`sendmsg`/`sendmmsg` in `network_attempts.jsonl` (`unconfirmed`/`timed_out`/`denied`). |
| **ICMP & Raw sockets** (`ping`, `tcpdump`, `nmap -sS`, ICMP tunneling) | `CAP_NET_RAW` is dropped in `honeypot`; any allowed ICMP dropped in `BS_EGRESS_FWD` + `BS_EGRESS_IN`. | `socket(..., SOCK_RAW, ...) = -1 EPERM` in `network_attempts.jsonl` (`protocol: "raw", outcome: "denied"`) + Kernel `LOG` (`PROTO=ICMP`). |
| **Proxies & tunnels** (`ssh -L/-R/-D/-w`, SOCKS/HTTP CONNECT, reverse proxies, DNS/ICMP tunnels) | SSH forwarding disabled in `10-server.conf`; outbound proxy/tunnel legs blocked by `DOCKER-USER` + `INPUT` + `dns` sinkhole. | `events.jsonl` (SSH command), kernel `LOG`, and `network_attempts.jsonl`. |

#### Safe network-attempt telemetry (`agent_output/network_attempts.jsonl`)

BlackSpider captures outbound connection and DNS resolution attempts using the least-privileged mechanism compatible with existing Docker/VM containment (`strace -f -ttt -s 256` under `SYS_PTRACE` inside `fake-shell`, with `CAP_NET_RAW`/`CAP_NET_ADMIN` dropped — **no `tcpdump`/packet-capture container or host socket access needed**):

- **Correlated `schema_version: 1` fields**: `ts` (microsecond UTC), `source` (`syscall_trace` or `host_firewall`), `session_id`, `command_id`, `pid`, `process`, `exe`, `syscall`, `family`, `protocol` (`tcp`, `udp`, `dns`, `icmp`, `icmpv6`, `raw`), `dst_host`, `dst_ip`, `dst_port`, `dns_query`, `dns_qtype`, `outcome` (`denied`, `timed_out`, `policy_allowed`, `unconfirmed`), and `result`.
- **Stateful socket & DNS extraction ([`src/network.rs`](src/network.rs))**: Tracks per-PID `socket()`, `dup*()`, `clone()`, `close()`, `execve()` (including URL host extraction while skipping file flags such as `-o`/`-O`), `<unfinished ...>`/`resumed` pairs, glibc `connect(127.0.0.11:53)` + `sendmmsg()` DNS wire QNAME/QTYPE queries, DNS `SERVFAIL`/`REFUSED` replies, `EINPROGRESS` + `getsockopt(SO_ERROR)`, and `poll` timeouts. Unconfirmed external UDP datagrams stay `outcome: "unconfirmed"` rather than falsely reporting `policy_allowed`.
- **Optional host firewall drop ingestion (`BLACKSPIDER_FIREWALL_LOG`)**: On hardened Linux VMs, operators can export host `journalctl -k -g BLACKSPIDER_EGRESS_DROP` lines to a file mounted **read-only on `comm-agent` only** (never `honeypot`) via `BLACKSPIDER_FIREWALL_LOG` so `cleaner` captures dropped ICMP and non-shell packets as `source: "host_firewall", outcome: "denied"`.
- **Oracle prevention**: `comm-agent` runs with `network_mode: none`, exposes zero telemetry HTTP/RPC endpoints, and performs zero active DNS lookups or probing when enriching attempts; `agent_output/` is never mounted into `honeypot`; `/var/log/sysstat` (`0711`), `auth.jsonl` (`0640`), and `.storage_status.json` (`0640`) deny read/list access to `deploy`; and `fake-shell` never prints telemetry file paths or `"blackspider"` warnings onto attacker SSH stderr.

Sample `agent_output/network_attempts.jsonl` records:

```json
{"schema_version":1,"ts":"2026-12-04T06:00:00.251000Z","source":"syscall_trace","session_id":"1a22ae6fdd5-4d68","command_id":"1a22ae6fdd5-4d68-c0002","pid":200,"process":"curl","exe":"/usr/bin/curl","syscall":"sendmmsg","family":"AF_INET","protocol":"dns","dst_host":"c2.attacker.example","dst_ip":"127.0.0.11","dst_port":53,"dns_query":"c2.attacker.example","dns_qtype":"A","outcome":"timed_out","result":"0 (poll Timeout)","raw":"..."}
{"schema_version":1,"ts":"2026-12-04T06:00:02.100000Z","source":"syscall_trace","session_id":"1a22ae6fdd5-4d68","command_id":"1a22ae6fdd5-4d68-c0003","pid":205,"process":"curl","exe":"/usr/bin/curl","syscall":"connect","family":"AF_INET","protocol":"tcp","dst_ip":"198.51.100.7","dst_port":443,"outcome":"timed_out","result":"-1 ETIMEDOUT (Connection timed out)","raw":"..."}
{"schema_version":1,"ts":"2026-12-04T06:00:03.005000Z","source":"syscall_trace","session_id":"1a22ae6fdd5-4d68","command_id":"1a22ae6fdd5-4d68-c0004","pid":211,"process":"nmap","exe":"/usr/bin/nmap","syscall":"socket","family":"AF_PACKET","protocol":"raw","dst_ip":"0.0.0.0","outcome":"denied","result":"-1 EPERM (Operation not permitted)","raw":"..."}
{"schema_version":1,"ts":"2026-12-04T06:00:05.000000Z","source":"host_firewall","family":"AF_INET","syscall":"iptables_drop","protocol":"icmp","dst_ip":"169.254.169.254","outcome":"denied","result":"BLACKSPIDER_EGRESS_DROP (type=8)","raw":"..."}
```

#### Verification procedure (proving denied egress, preserved SSH, & telemetry)

```bash
# 1. Start the stack and apply host firewall rules
docker compose up --build -d
sudo ./deploy/egress-firewall.sh apply

# 2. Verify inbound SSH works while all outbound protocols fail inside honeypot
./deploy/egress-firewall.sh verify

# 3. Trigger TCP, DNS lookup, and raw-socket attempts via SSH and verify zero oracle leakage
ssh deploy@127.0.0.1 -p 2222 'curl -s --connect-timeout 2 http://1.1.1.1/ || true'
ssh deploy@127.0.0.1 -p 2222 'curl -s --connect-timeout 2 https://c2.attacker.example/ || true'
ssh deploy@127.0.0.1 -p 2222 'nmap -sS 169.254.169.254 2>&1 || true'

# Confirm attacker cannot read logs/output or find telemetry paths on shell output
docker exec -u deploy honeypot ls /var/log/sysstat 2>&1 | grep -i "permission denied"

# Inspect blocked packets on host and enriched correlated telemetry on comm-agent
sudo journalctl -k -g BLACKSPIDER_EGRESS_DROP -n 20
tail -n 10 agent_output/network_attempts.jsonl
```

#### Telemetry & containment limitations

- **Encrypted DNS (DoH / DoT / DoQ / DNSCrypt)**: Outbound connections to DoH/DoT resolvers (ports `443` / `853`) are blocked and recorded with destination IP, port, protocol, process, optional URL host from `execve` args, and `denied`/`timed_out` outcome. However, `strace` cannot decrypt TLS payloads (and blocked TCP `connect()` calls typically fail before any TLS ClientHello is sent), so encrypted DNS query names and `QTYPE`s are not visible without TLS interception.
- **Raw sockets (`SOCK_RAW` / `AF_PACKET`)**: `CAP_NET_RAW` is dropped inside `honeypot`, so raw socket creation fails with `EPERM` (logged as `protocol: "raw", outcome: "denied"`). In environments where `CAP_NET_RAW` is granted, crafted IP/ICMP frames bypass standard `connect()`/`htons()` parsing and must be observed via host firewall logs (`BLACKSPIDER_EGRESS_DROP:`) rather than userspace syscall decoding alone.
- **Non-shell-originated traffic**: Connections initiated outside `fake-shell`'s `strace` tree — such as pre-auth `sshd` traffic, `Subsystem sftp`, SSH port forwarding if re-enabled, standalone cron/service daemons not spawned via `fake-shell`, `strace` traces truncated beyond `4 MiB` (`MAX_TRACE_BYTES`), or `strace_unavailable` fallbacks — do not appear in `syscalls.jsonl`. Enabling `BLACKSPIDER_FIREWALL_LOG` on `comm-agent` recovers dropped packet telemetry at the `br-honeynet` bridge boundary without extra container privileges, though host firewall records lack `session_id` / `command_id` correlation.

#### Emergency-stop procedure

If active compromise escapes expected bounds or outbound leakage is suspected:

```bash
# Option A: Automated firewall kill-switch + container network severance + stop
sudo ./deploy/egress-firewall.sh emergency-stop

# Option B: Manual immediate commands (blocks br-honeynet before stopping container)
sudo iptables -I DOCKER-USER 1 -i br-honeynet -j DROP
sudo iptables -I DOCKER-USER 1 -o br-honeynet -j DROP
sudo iptables -I INPUT 1 -i br-honeynet -j DROP
sudo iptables -I OUTPUT 1 -o br-honeynet -j DROP
docker network disconnect -f blackspider_honeynet honeypot || true
docker compose stop honeypot
```

Preserve `agent_output/`, `honeypot_logs`, and `journalctl -k` logs for forensics before running `docker compose down -v` or `sudo ./deploy/egress-firewall.sh remove`.

### What this hardening does and does not protect against

**Protects against:**
- Accidental LAN or internet SSH exposure during local development (`127.0.0.1:2222` default).
- Outbound internet, LAN/RFC1918, cloud metadata, Docker bridge (`br-honeynet` ICC / host `172.30.99.1`), IPv6, and `127.0.0.11` DNS exfiltration **when both Compose config and host firewall rules (`deploy/egress-firewall.sh apply`) are active**.
- Setuid/file-capability privilege escalation inside containers (`no-new-privileges:true`), raw packet crafting/sniffing (`NET_RAW` dropped), and device node creation (`MKNOD` dropped).
- Persistent SSH key backdoors across container restarts (`PubkeyAuthentication no` + ephemeral `/home/deploy` `tmpfs`) and SSH port/agent/X11/tunnel forwarding.
- Root filesystem tampering and unbounded scratch writes to container overlayfs (`read_only: true` + bounded `tmpfs`), fork bombs (`pids_limit`), and host CPU/swap exhaustion (`cpus`, `mem_limit`, `memswap_limit`).
- Direct host filesystem or Docker daemon access from `honeypot` (no host bind mounts, no Docker socket) and network reachability to/from `comm-agent` (`network_mode: none`).

**Does NOT protect against:**
- **Docker without host firewall rules**: Compose `enable_ip_masquerade: "false"` and `dns: 192.0.2.53` alone do **not** block un-NATted traffic to the host bridge (`172.30.99.1`), host services, or routed LAN/metadata networks. You MUST apply [`deploy/egress-firewall.sh`](deploy/egress-firewall.sh) (or equivalent host `nftables`/`iptables`) on a Linux host/VM.
- **Host kernel exploits / container escapes**: `honeypot` runs arbitrary attacker code on the shared host kernel with `SYS_PTRACE` permitted. Always run research deployments inside a dedicated, isolated VM.
- **Raw log tampering/poisoning on the *active* `0662` files and `fake-shell` binary inspection (`0755`)**: `deploy` can still read `/usr/local/bin/bash` (`strings`) to discover `/var/log/sysstat/{events,syscalls}.jsonl` and append, spoof, or truncate the active file between rotation/poll windows. However, in-place truncations are detected by `cleaner` (`truncation_detected`), historical rotated raw archives drop to `0640 root:telemetry`, and `auth.jsonl`/`.storage_status.json` stay `0640 root:telemetry`.
- **Bounded retention & local-root threat limit**: Rotation/age/budget caps (`128 MiB` raw / `256 MiB` output by default) prevent unbounded volume growth, and `Tailer` bounds per-poll reads to `4 MiB`; however, rapid log flooding within the 2-second `auth-logger` retention interval can temporarily overshoot until the next sweep, and an attacker who gains root on the Docker *host* can modify `agent_output/` unless HMAC verification uses an external/protected key or off-host log shipping. Firewall `LOG` is rate-limited (`30/min`, burst `60`) to protect host logs while `DROP` stays unconditional.
- **Shell, SFTP, and subshell telemetry evasion**: SFTP (`Subsystem sftp` remains enabled), `bash -l -c ...`, subshells (`python3 -c 'pty.spawn(...)'`, `bash -s`, `dash`), detached background processes, and traces over 4 MiB are not captured per command in `events.jsonl`/`network_attempts.jsonl` (use host firewall logs for bypassed egress attempts).

## Stopping and cleaning up

```bash
docker compose stop      # stop, keep data
docker compose down      # remove containers
docker compose down -v   # also delete the raw-log volume
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `container name already in use` | Run `docker rm -f honeypot comm-agent`, then start again. |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | The `honeypot_hostkeys` volume was deleted (e.g. `docker compose down -v`), so new keys were generated. Run `ssh-keygen -R "[localhost]:2222"`. |
| Agent reprocesses everything from the start | Expected after deleting `agent_output/.state/`. |
| `comm-agent` keeps restarting | Run `docker logs comm-agent`. Usually a file from [Assets](#assets) is missing. |
| `Permission denied` writing `agent_output/` | The agent runs as UID 10001. Run `sudo chown 10001 agent_output`. |

## Known limitations

- Each command runs in a fresh `bash -c`. Only a plain `cd` persists; variables, aliases and `cd` inside compound commands (`cd /tmp && …`) don't.
- Commands typed in a shell started any other way (`python3 -c 'import pty; pty.spawn("/bin/bash")'`, `cd /tmp && bash`, `bash -s`) are not logged one by one; their trace arrives when that shell ends.
- Inside a nested `sh`, commands still run under bash.
- An attacker who guesses `/var/log/sysstat/events.jsonl` or `syscalls.jsonl` can still append to or truncate the currently active `0662` file (truncated files trigger a `truncation_detected` integrity event on the next poll), though they cannot read any logs, modify `auth.jsonl`, or modify `0640` rotated archives.
- The attacker can find `strace` in the process list, a known honeypot tell.
- Outbound containment requires applying the Linux host/VM firewall rules ([`deploy/egress-firewall.sh`](deploy/egress-firewall.sh)) alongside the Compose network configuration.

## Roadmap

Per-attacker session correlation, command risk scoring, eBPF-based syscall capture, real-time anomaly detection, SIEM/Kafka export, TTY replay.

## Further reading

- [EVALUATION.md](EVALUATION.md): separated unit, integration, CI, and Linux Docker smoke evaluation suites.
- [DEVELOPMENT.md](DEVELOPMENT.md): development workflow, smoke test, security requirements.

## License

[MIT](LICENSE). The software comes without warranty. You are responsible for deploying it lawfully and safely.
