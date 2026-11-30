# artifacts/

This is the staging area for **large, untracked runtime assets**. Nothing under `artifacts/` is committed to git (see `.gitignore`). `.gitkeep` files keep the directory layout stable.

## Layout

```
artifacts/
├── models/           SentenceTransformer embedding model (all-MiniLM class)
├── trained_models/   classifier.json (format: rust/README.md#classifier-format)
├── data/             transition_matrix.json + enterprise-attack.json
└── raw/              optional captured honeypot logs and syscall dumps
```

## How artifacts are consumed

The comm-agent image copies `rust/assets/` into `/agent`. Copy the files from here into `rust/assets/` **before** `docker compose build`:

| Artifact | Copy to | Runtime path (in image) |
|---|---|---|
| SentenceTransformer model | `rust/assets/models/minilm/` | `/agent/models/minilm` |
| Trained classifier | `rust/assets/trained_models/classifier.json` | `/agent/trained_models/classifier.json` |
| Tactic transition matrix | `rust/assets/data/transition_matrix.json` | `/agent/data/transition_matrix.json` |
| MITRE ATT&CK STIX bundle | `rust/assets/data/enterprise-attack.json` | `/agent/data/enterprise-attack.json` |

`rust/assets/` is git-ignored as well. To use other locations, set the `BLACKSPIDER_*` environment variables listed in `rust/README.md`.

## Getting the data

None of these are vendored in the repo:

- `enterprise-attack.json`: published by the MITRE CTI project.
- `transition_matrix.json`: project-specific, generated from training data.
- `classifier.json`: project-specific trained weights, in the format given in `rust/README.md`.
- `models/minilm`: a SentenceTransformer model saved locally, e.g. `sentence-transformers/all-MiniLM-L6-v2` from Hugging Face.

## Rules

- Never stage files under `artifacts/*/`. `.gitignore` already blocks this; keep it that way.
- Large model and config data goes here; committed *source* goes in `rust/`.
