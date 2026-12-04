#!/usr/bin/env bash
# Master driver for run-20261205-r3 (commit after `git pull`). Run from anywhere:
#   benchmarks/results/run-20261205-r3/drivers/run_all.sh > benchmarks/results/run-20261205-r3/logs/run_all.log 2>&1
# Sequential, offline: synthetic files in scratch dirs + release `blackspider`. No fake-shell, SSH, Docker, firewall, sudo.
set -u
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"; cd "$ROOT"
RUN="$ROOT/benchmarks/results/run-20261205-r3"
PY="$ROOT/benchmarks/.venv/bin/python"
CMDS="$RUN/commands.log"
step() { echo "[step] $1 start $(date -u +%FT%TZ)"; echo "\$ $2" >> "$CMDS"; bash -c "$2"; rc=$?; echo "[step] $1 exit=$rc end $(date -u +%FT%TZ)"; echo "#   -> exit=$rc" >> "$CMDS"; }
echo "# Exact commands executed for run-20261205-r3 (cwd = repo root unless a cd is shown)" > "$CMDS"

step build             "time cargo build --release --locked --offline --bins > '$RUN/logs/cargo_build_release.log' 2>&1"
step environment       "cd benchmarks && $PY -m collectors.environment > '$RUN/raw/environment.json'"
step test_default      "time cargo test --locked --offline > '$RUN/logs/cargo_test_default.log' 2>&1"
step test_no_default   "time cargo test --locked --offline --no-default-features > '$RUN/logs/cargo_test_no_default.log' 2>&1"
step test_ml_ignored   "time cargo test --locked --offline --test eval_suite -- --ignored > '$RUN/logs/cargo_test_eval_suite_ignored_ml.log' 2>&1"
step eval_detections   "$PY '$RUN/drivers/eval_detections_timing.py' '$RUN/raw' 10 > '$RUN/logs/eval_detections.log' 2>&1"

cd "$ROOT/benchmarks"
[ -d results/raw/pipeline ] && mv results/raw/pipeline "results/raw/pipeline.before-r3-$(date +%s)"
step pipeline_warmup   "BS_BENCH_CONFIG='$RUN/config/warmup_backlog.json' $PY -m runners.pipeline --exp backlog > '$RUN/logs/pipeline_warmup.log' 2>&1 && mkdir -p '$RUN/raw/warmup' && mv results/raw/pipeline/backlog.* '$RUN/raw/warmup/'"
for exp in null_harness backlog trace_size scaling rate_sweep auth_flood sustained; do
  step "pipeline_$exp" "BS_BENCH_CONFIG='$RUN/config/run.json' $PY -m runners.pipeline --exp $exp >> '$RUN/logs/pipeline.log' 2>&1"
done
step move_pipeline_raw "mv results/raw/pipeline '$RUN/raw/pipeline'"

step reliability_detection "$PY '$RUN/drivers/reliability_detection.py' '$RUN/raw' 3 > '$RUN/logs/reliability_detection.log' 2>&1"
step trace_drain16         "$PY '$RUN/drivers/trace_drain16.py' '$RUN/raw' > '$RUN/logs/trace_drain.log' 2>&1"
step aggregate             "$PY '$RUN/drivers/aggregate.py' '$RUN' > '$RUN/logs/aggregate.log' 2>&1 && mv '$RUN/benchmark-results.json' '$RUN/raw/aggregate_intermediate.json'"
step followup_checks       "BS_BENCH_KEEP_SCRATCH=1 BS_BENCH_SCRATCH='$RUN/raw/followup/scratch' $PY '$RUN/drivers/followup_checks.py' '$RUN/raw' > '$RUN/logs/followup_checks.log' 2>&1; rc=\$?; find '$RUN/raw/followup/scratch' -type f ! -name 'integrity_manifest.jsonl' ! -name 'cleaner.*.log' ! -name 'storage_status.json' -delete; exit \$rc"
step batch_probe           "BS_BENCH_KEEP_SCRATCH=1 BS_BENCH_SCRATCH='$RUN/raw/batch_probe/scratch' BS_BENCH_CONFIG='$RUN/config/batch_probe.json' $PY -m runners.pipeline --exp backlog,rate_sweep > '$RUN/logs/batch_probe.log' 2>&1 && mv results/raw/pipeline/* '$RUN/raw/batch_probe/' && rmdir results/raw/pipeline && $PY '$RUN/drivers/batch_sizes.py' '$RUN/raw/batch_probe' >> '$RUN/logs/batch_probe.log' 2>&1"
echo DONE
