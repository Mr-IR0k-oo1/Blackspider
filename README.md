# BlackSpider

BlackSpider is an SSH honeypot with a telemetry pipeline. It records what attackers type, captures the system calls behind each command, and predicts each command's MITRE ATT&CK tactic. The tactic is the attacker's goal, such as Discovery or Privilege Escalation.

> ⚠️ **For research and defensive experimentation only.** The honeypot runs attacker commands for real. Run it only in an isolated VM with outbound traffic restricted. Never expose it on a personal or production network.

## What it produces

| File (in `rust/agent_output/`) | Contents |
|---|---|
| `clean_commands.log` | One executed command per line. Base64 and hex payloads are decoded. |
| `clean_syscalls.log` | Raw `strace` output for every command |
| `intent_output_log.jsonl` | Per command: predicted tactic, confidence, likely next tactics, matching ATT&CK techniques, session progression |
| `intent_full_output.jsonl` | Per command: the probability of every tactic |

## Architecture

```
┌──────────────────────────┐   writes   ┌──────────────────┐  read-only  ┌──────────────────────────────┐
│ honeypot container       │ ─────────▶ │ honeypot_logs    │ ──────────▶ │ comm-agent container         │
│ OpenSSH · fake shell     │            │ (Docker volume)  │             │ 1. cleaner                   │
│ strace capture           │            └──────────────────┘             │    extract + decode commands │
└──────────────────────────┘                                             │ 2. intent-listener           │
                                                                         │    embedding → classifier →  │
                                                                         │    transitions → ATT&CK map  │
                                                                         └──────────────┬───────────────┘
                                                                                        ▼
                                                                                 agent_output/
```

## Built with Rust

Everything lives in [`rust/`](rust/): the honeypot image, the comm-agent and the `docker-compose.yml`. The comm-agent is two native binaries, `cleaner` and `intent-listener`. Embeddings run in-process with [candle](https://github.com/huggingface/candle) and [tokenizers](https://github.com/huggingface/tokenizers). Build and configuration details are in [rust/README.md](rust/README.md).

## Quick start

Prerequisites: Docker 20+ with Compose v2, on a Linux host or VM (recommended).

1. Put the model assets in `rust/assets/`. They are not in git; see [artifacts/README.md](artifacts/README.md) for where to get them.

   | Asset | Location |
   |---|---|
   | SentenceTransformer model | `rust/assets/models/minilm/` |
   | Classifier | `rust/assets/trained_models/classifier.json` ([format](rust/README.md#classifier-format)) |
   | Transition matrix + MITRE bundle | `rust/assets/data/` |

2. Start the stack:

   ```bash
   cd rust
   mkdir -p agent_output && sudo chown 10001 agent_output   # agent runs as UID 10001
   docker compose up --build -d
   docker ps        # expect: honeypot, comm-agent
   ```

3. Connect as an attacker would. The password is `password123`; change it in `rust/honeypot/Dockerfile` before any use beyond a throwaway test.

   ```bash
   ssh attacker@localhost -p 2222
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
  "session_id": "live_session",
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

## Stopping and cleaning up

Run these from `rust/`:

```bash
docker compose stop      # stop, keep data
docker compose down      # remove containers
docker compose down -v   # also delete the raw-log volume
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `container name already in use` | Run `docker rm -f honeypot comm-agent`, then start again. |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | The image was rebuilt with new host keys. Run `ssh-keygen -R "[localhost]:2222"`. |
| `comm-agent` keeps restarting | Run `docker logs comm-agent`. Usually a model asset is missing from step 1. |
| `Permission denied` writing `agent_output/` | The agent runs as UID 10001. Run `sudo chown 10001 agent_output`. |

## Known limitations

- All commands go into a single `live_session`, so sessions are not separated per attacker.
- Tail offsets live in memory, so a restart reprocesses logs from the start.
- Concurrent SSH sessions share `/tmp/trace.log` inside the honeypot.
- Logs are not rotated, and `strace` output grows quickly.
- There is no egress control and no persistent SSH host keys.

## Roadmap

Per-attacker session correlation, command risk scoring, eBPF-based syscall capture, real-time anomaly detection, SIEM/Kafka export, TTY replay.

## Further reading

- [rust/README.md](rust/README.md): building, testing and configuring the agent
- [DEVELOPMENT.md](DEVELOPMENT.md): development workflow, smoke test, security requirements
- [REPORT.md](REPORT.md): original project report

## License

[MIT](LICENSE). The software comes without warranty. You are responsible for deploying it lawfully and safely.
