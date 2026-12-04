#!/usr/bin/env bash
# Master driver for run-20261205-r2. Run from the repo root:
#   benchmarks/results/run-20261205-r2/drivers/run_all.sh > benchmarks/results/run-20261205-r2/logs/run_all.log 2>&1
# Sequential (no concurrent experiments). Offline only: synthetic files in benchmarks/.scratch,
# release `blackspider` binary; fake-shell / SSH / Docker / firewall are NOT used.
set -u
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"; cd "$ROOT"
RUN="$ROOT/benchmarks/results/run-20261205-r2"
PY="$ROOT/benchmarks/.venv/bin/python"
CMDS="$RUN/commands.log"
step() { echo "[step] $1 start $(date -u +%FT%TZ)"; echo "\$ $2" >> "$CMDS"; bash -c "$2"; rc=$?; echo "[step] $1 exit=$rc end $(date -u +%FT%TZ)"; echo "#   -> exit=$rc" >> "$CMDS"; }

echo "# Exact commands executed for run-20261205-r2 (cwd = repo root unless a cd is shown)" > "$CMDS"
echo "\$ cargo build --release --locked --offline --bins   (run before this script; log in logs/cargo_build_release.log)" >> "$CMDS"
echo "\$ (cd benchmarks && .venv/bin/python -m collectors.environment) > raw/environment.json   (run before this script)" >> "$CMDS"

step test_default      "time cargo test --locked --offline > '$RUN/logs/cargo_test_default.log' 2>&1"
step test_no_default   "time cargo test --locked --offline --no-default-features > '$RUN/logs/cargo_test_no_default.log' 2>&1"
step test_ml_ignored   "time cargo test --locked --offline --test eval_suite -- --ignored > '$RUN/logs/cargo_test_eval_suite_ignored_ml.log' 2>&1"
step eval_detections   "$PY '$RUN/drivers/eval_detections_timing.py' '$RUN/raw' 10 > '$RUN/logs/eval_detections.log' 2>&1"

# Existing harness: benchmarks/runners/pipeline.py (warm-up first, then every experiment, 3 reps each)
cd "$ROOT/benchmarks"
step pipeline_warmup   "BS_BENCH_CONFIG='$RUN/config/warmup_backlog.json' $PY -m runners.pipeline --exp backlog > '$RUN/logs/pipeline_warmup.log' 2>&1 && mkdir -p '$RUN/raw/warmup' && mv results/raw/pipeline/backlog.* '$RUN/raw/warmup/'"
for exp in null_harness backlog trace_size scaling rate_sweep auth_flood sustained; do
  step "pipeline_$exp" "BS_BENCH_CONFIG='$RUN/config/run.json' $PY -m runners.pipeline --exp $exp >> '$RUN/logs/pipeline.log' 2>&1"
done
step copy_pipeline_raw "cp -a results/raw/pipeline '$RUN/raw/pipeline'"

# Supplementary driver (written for run-20261205; drives the real cleaner only)
step reliability_detection "$PY '$RUN/drivers/reliability_detection.py' '$RUN/raw' 3 > '$RUN/logs/reliability_detection.log' 2>&1"
step trace_drain           "$PY '$RUN/drivers/reliability_detection.py' '$RUN/raw' 3 trace_drain > '$RUN/logs/trace_drain.log' 2>&1"
step aggregate             "$PY '$RUN/drivers/aggregate.py' '$RUN' > '$RUN/logs/aggregate.log' 2>&1"
echo DONE
