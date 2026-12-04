#!/usr/bin/env bash
# Runs the existing benchmarks/runners/pipeline.py experiments for run-20261205.
set -u
RUN="$1"; cd "$(dirname "$0")/../../.."   # -> benchmarks/
PY=.venv/bin/python
rm -rf results/raw/pipeline && mkdir -p results/raw/pipeline   # prior contents archived in results/archive/
echo "[warmup] backlog 2000 x1"; BS_BENCH_CONFIG="$RUN/config/warmup_backlog.json" $PY -m runners.pipeline --exp backlog
mkdir -p "$RUN/raw/warmup" && mv results/raw/pipeline/backlog.* "$RUN/raw/warmup/"
for exp in null_harness backlog trace_size scaling rate_sweep auth_flood sustained; do
  echo "[exp] $exp start $(date -u +%FT%TZ)"
  BS_BENCH_CONFIG="$RUN/config/run.json" $PY -m runners.pipeline --exp "$exp"; echo "[exp] $exp exit=$? end $(date -u +%FT%TZ)"
done
cp -a results/raw/pipeline "$RUN/raw/pipeline"
echo DONE
