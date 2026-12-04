# BlackSpider

BlackSpider is an SSH honeypot with a telemetry pipeline, written in Rust. It records what attackers type, captures the system calls behind each command, and predicts each command's MITRE ATT&CK tactic. The tactic is the attacker's goal, such as Discovery or Privilege Escalation.

> ⚠️ **For research and defensive experimentation only.** The honeypot runs attacker commands for real. Run it only in an isolated VM with outbound traffic restricted. Never expose it on a personal or production network.

## What it produces

| File (in `agent_output/`) | Contents |
|---|---|
| `clean_commands.log` | One executed command per line. Base64 and hex payloads are decoded. |
| `clean_events.jsonl` | The same commands with timestamp, session id, source IP and the typed form when decoding changed it |
| `clean_syscalls.log` | Raw `strace` output for every command |
| `intent_output_log.jsonl` | Per command: session, source IP, predicted tactic, confidence, likely next tactics, matching ATT&CK techniques, session progression |
| `intent_full_output.jsonl` | Per command: the probability of every tactic |

Every SSH login gets its own session id, so the predictions follow each attacker's progression separately.

## Architecture

```
┌──────────────────────────┐   writes   ┌──────────────────┐  read-only  ┌──────────────────────────────┐
│ honeypot container       │ ─────────▶ │ honeypot_logs    │ ──────────▶ │ comm-agent container         │
│ OpenSSH                  │            │ (Docker volume)  │             │ blackspider run              │
│ fake-shell (login shell) │            └──────────────────┘             │  ├ cleaner: extract + decode │
│  └ strace per command    │                                             │  └ intent: embed → classify  │
└──────────────────────────┘                                             │     → transitions → ATT&CK   │
                                                                         └──────────────┬───────────────┘
                                                                                        ▼
                                                                                 agent_output/
```

One Cargo crate builds two binaries:

| Binary | Runs in | Does |
|---|---|---|
| `fake-shell` | honeypot | Attacker's login shell, installed as `/usr/local/bin/bash`. Shows a bash-style prompt and logs each command as an event to `events.jsonl`. Runs the command under `strace -f` and appends the trace to `syscalls.log`. |
| `blackspider` | comm-agent | `run` (default) runs both workers. `cleaner` turns the honeypot logs into clean datasets; `intent` runs the ML pipeline over the clean commands. |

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

## Honeypot log format

`fake-shell` writes one JSON event per line to `/var/log/sysstat/events.jsonl`:

```json
{"ts":"2026-11-30T05:21:51.061565Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"session_start","user":"deploy","mode":"interactive"}
{"ts":"2026-11-30T05:21:51.062254Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"command","cmd":"cd /tmp","cwd":"/home/deploy"}
{"ts":"2026-11-30T05:21:52.187431Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"session_end","commands":7}
```

`mode` is `interactive` for a login and `exec` for `ssh host <cmd>`. sshd's own auth log (logins, failed passwords, source IPs) goes to `docker logs honeypot`.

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

Relative paths are resolved against the working directory (`/agent` in the image).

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
- **Logs are write-only to the attacker.** They can't read, list or delete them; only the agent's group (GID 10001) can read them.
- **Host keys are generated per deployment** on first start, stored in the `honeypot_hostkeys` volume, and survive rebuilds. To run several decoys as one server, mount the same volume at `/var/lib/ssh-hostkeys` in each. It can be `:ro` once the keys exist.
- **`DECOY_SSH_PASSWORD` is a build secret.** Docker doesn't rebuild when it changes, so run `docker compose build --no-cache honeypot` after changing it.
- **The agent has no network** (`network_mode: none`); it only reads and writes files.
- **Restarts don't duplicate data.** The agent saves its read position for each log in `agent_output/.state/`.
- **Piped commands are kept whole** (`cat /etc/passwd | head`).
- **Encoded payloads are decoded only when they are the whole command.** `dW5hbWU=` becomes `uname`; `echo dW5hbWU=` is kept as typed.
- **Partial log lines wait** for the next poll, and truncated logs are re-read from the start.
- **A bad command doesn't stop the agent:** analysis errors are logged and skipped.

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

### What this hardening does and does not protect against

**Protects against:**
- Accidental LAN or internet SSH exposure during local development (`127.0.0.1:2222` default).
- Setuid/file-capability privilege escalation inside containers (`no-new-privileges:true`), raw packet crafting/sniffing (`NET_RAW` dropped), and device node creation (`MKNOD` dropped).
- Persistent SSH key backdoors across container restarts (`PubkeyAuthentication no` + ephemeral `/home/deploy` `tmpfs`) and SSH port/agent/X11/tunnel forwarding.
- Root filesystem tampering and unbounded scratch writes to container overlayfs (`read_only: true` + bounded `tmpfs`), fork bombs (`pids_limit`), and host CPU/swap exhaustion (`cpus`, `mem_limit`, `memswap_limit`).
- Direct host filesystem or Docker daemon access from `honeypot` (no host bind mounts, no Docker socket) and network reachability to/from `comm-agent` (`network_mode: none`).

**Does NOT protect against:**
- **Outbound network abuse or lateral movement from `honeypot`**: `honeynet` is a standard bridge network (Docker `internal: true` blocks published port ingress). Once authenticated, attackers retain `curl`, `wget`, `nmap`, `netcat-traditional`, `dnsutils`, `python3`, `git`, and `gcc`. Block outbound traffic (internet, RFC1918, `169.254.0.0/16`, and DNS) at the VM/host firewall (`DOCKER-USER` / `nftables`).
- **Host kernel exploits / container escapes**: `honeypot` runs arbitrary attacker code on the shared host kernel with `SYS_PTRACE` permitted. Always run research deployments inside a dedicated, isolated VM.
- **Raw log tampering/poisoning (`0662`) and `fake-shell` binary inspection (`0755`)**: `deploy` can still read `/usr/local/bin/bash` (`strings`) to discover `/var/log/sysstat/*` and append, spoof, or truncate `events.jsonl` and `syscalls.log`.
- **`comm-agent` memory/disk exhaustion via log flooding**: `honeypot_logs` and `agent_output/` grow without rotation, and `Tailer` loads unread appended chunks into memory (`mem_limit: 1g` can OOM under log floods).
- **Shell, SFTP, and subshell telemetry evasion**: SFTP (`Subsystem sftp` remains enabled), `bash -l -c ...`, subshells (`python3 -c 'pty.spawn(...)'`, `bash -s`, `dash`), detached background processes, and traces over 4 MiB are not captured per command.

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
- An attacker who guesses the log path can still append to or truncate the logs; they just can't read or delete them.
- The attacker can find `strace` in the process list, a known honeypot tell.
- Logs are not rotated.
- There is no egress control: restrict outbound traffic at the VM or host firewall.

## Roadmap

Per-attacker session correlation, command risk scoring, eBPF-based syscall capture, real-time anomaly detection, SIEM/Kafka export, TTY replay.

## Further reading

[DEVELOPMENT.md](DEVELOPMENT.md): development workflow, smoke test, security requirements.

## License

[MIT](LICENSE). The software comes without warranty. You are responsible for deploying it lawfully and safely.
