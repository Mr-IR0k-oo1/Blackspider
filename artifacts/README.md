# artifacts/

Staging area for **large, untracked runtime assets** required by the system.
Nothing under `artifacts/` is committed to git (see `.gitignore`); directory
skeletons are kept via `.gitkeep` so the layout is stable.

## Layout

```
artifacts/
├── models/           SentenceTransformer embedding model (all-MiniLM class)
│                     → copied to /agent/models/minilm in the build context
├── trained_models/   classifier.pkl + label_encoder.pkl (scikit-learn)
│                     → copied to /agent/trained_models/
├── data/             transition_matrix.json + enterprise-attack.json
│                     → copied to /agent/data/
└── raw/              optional captured honeypot logs / syscall dumps
                      (never committed)
```

## How artifacts are consumed

The comm-agent code references these assets via **hard-coded relative paths**
(see `comm_agent/config.py`, `comm_agent/classifier.py`,
`comm_agent/embedding_model.py`). Because `WORKDIR /agent` is set in
`comm_agent/Dockerfile` and the build does `COPY . /agent`, the expected
runtime locations inside the image are:

| Artifact                         | Runtime path (in image) |
|----------------------------------|-------------------------|
| SentenceTransformer model        | `/agent/models/minilm`  |
| Trained classifier               | `/agent/trained_models/classifier.pkl` |
| Label encoder                    | `/agent/trained_models/label_encoder.pkl` |
| Tactic transition matrix         | `/agent/data/transition_matrix.json` |
| MITRE ATT&CK STIX bundle         | `/agent/data/enterprise-attack.json` |

`comm_agent.models/`, `comm_agent/trained_models/`, and `comm_agent/data/`
are git-ignored so they can hold working copies during development. To run
the intent pipeline, mirror artifacts from here into the comm-agent build
context (or place them there directly) **before** `docker compose build`.

## Getting the data

These are **not** vendored in the repo:

- `enterprise-attack.json` — published by the MITRE CTI project.
- `transition_matrix.json` — project-specific, generated from training data.
- `classifier.pkl` / `label_encoder.pkl` — project-specific, trained models.
- `models/minilm` — SentenceTransformer embedding model (typically pulled
  from Hugging Face: `SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")`
  saved locally).

## Rules

- Never stage files that match `artifacts/*/` content — `.gitignore` does
  this already; keep it that way.
- Large model/config data goes here, small committed *source* files go in
  the code trees.
- Do not point production builds at `artifacts/` until a fetch script and
  Docker integration exist (future work; do not hack imports today).