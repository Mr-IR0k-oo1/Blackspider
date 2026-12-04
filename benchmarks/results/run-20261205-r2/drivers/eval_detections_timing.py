"""Times the project's own `blackspider eval-detections` (built-in labeled scenarios).
1 discarded warm-up + N measured invocations; wall time per process via perf_counter.
Usage (repo root): python <this> <raw_dir> [N]
"""
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

raw = Path(sys.argv[1])
n = int(sys.argv[2]) if len(sys.argv) > 2 else 10
BIN = "target/release/blackspider"

subprocess.run([BIN, "eval-detections"], capture_output=True, check=True)  # warm-up
runs, outputs = [], set()
for i in range(n):
    t0 = time.perf_counter()
    p = subprocess.run([BIN, "eval-detections"], capture_output=True, text=True)
    dt = (time.perf_counter() - t0) * 1000
    runs.append({"rep": i, "exit_code": p.returncode, "wall_ms": dt})
    outputs.add(p.stdout)
    if i == 0:
        (raw / "eval_detections.json").write_text(p.stdout)
ws = [r["wall_ms"] for r in runs]
(raw / "eval_detections_timing.json").write_text(json.dumps({
    "command": f"{BIN} eval-detections", "warmup_runs": 1, "measured_runs": n, "runs": runs,
    "wall_ms": {"mean": statistics.fmean(ws), "stdev": statistics.stdev(ws), "min": min(ws), "max": max(ws),
                "median": statistics.median(ws)},
    "identical_output_across_runs": len(outputs) == 1,
    "note": "wall time includes process start-up; it is not a per-scenario detection latency",
}, indent=2))
print("eval-detections:", n, "runs, median", statistics.median(ws), "ms, deterministic output:", len(outputs) == 1)
