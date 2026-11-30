# BlackSpider: Rust agent

This folder holds the whole stack: the honeypot image (`honeypot/`), the comm-agent and `docker-compose.yml`. For the project overview and quick start, see the [root README](../README.md).

| Binary | Does |
|---|---|
| `cleaner` | Tails `commands.log` and `syscalls.log` and writes `clean_commands.log` and `clean_syscalls.log` |
| `intent-listener` | Tails `clean_commands.log` and writes the two intent JSONL logs |

## Prepare the assets

Lay out `assets/` like this; Docker copies it into `/agent`:

```
assets/
├── models/minilm/                  SentenceTransformer model folder
├── trained_models/classifier.json  see "Classifier format"
└── data/
    ├── transition_matrix.json      {"TA0007": {"TA0004": 0.6, ...}, ...}
    └── enterprise-attack.json      MITRE ATT&CK STIX bundle
```

**Embedding model.** A BERT-family SentenceTransformer folder such as `sentence-transformers/all-MiniLM-L6-v2`. It needs `config.json`, `tokenizer.json`, and `model.safetensors` (or `pytorch_model.bin`). Pooling, normalization and the maximum sequence length are read from `modules.json`, `1_Pooling/config.json` and `sentence_bert_config.json`, so the vectors match what the classifier was trained on.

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

## Run

With Docker:

```bash
mkdir -p agent_output && sudo chown 10001 agent_output   # agent runs as UID 10001
docker compose up --build -d
```

Without Docker:

```bash
cargo build --release
BLACKSPIDER_LOG_DIR=./logs BLACKSPIDER_OUTPUT_DIR=./out ./target/release/cleaner
```

## Configuration

Every path has a default that matches the container layout, and each one can be overridden:

| Variable | Default |
|---|---|
| `BLACKSPIDER_LOG_DIR` | `/honeypot/logs` |
| `BLACKSPIDER_OUTPUT_DIR` | `/agent/output` |
| `BLACKSPIDER_EMBEDDING_MODEL` | `models/minilm` |
| `BLACKSPIDER_CLASSIFIER` | `trained_models/classifier.json` |
| `BLACKSPIDER_TRANSITION_MATRIX` | `data/transition_matrix.json` |
| `BLACKSPIDER_MITRE_BUNDLE` | `data/enterprise-attack.json` |

Relative paths are resolved against the working directory (`/agent` in the image).

## Test

```bash
cargo test
cargo clippy --all-targets
```

## Behaviour notes

- **Piped commands are kept whole.** Everything after the second `|` of a log line is the command, so `cat /etc/passwd | head` survives intact.
- **Encoded payloads are decoded only when they are the whole command.** `dW5hbWU=` becomes `uname`; `echo dW5hbWU=` is kept as typed.
- **Partial lines wait.** A line still being written is read on the next poll instead of being split in two.
- **Truncated logs are re-read.** If a log file shrinks, reading restarts from the beginning.
- **A bad command doesn't stop the listener.** Analysis errors are logged and the listener moves on.
