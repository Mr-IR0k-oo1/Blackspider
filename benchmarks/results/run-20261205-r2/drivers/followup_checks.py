"""Follow-up checks for run-20261205-r2 (diagnostic, single repetition each).
1. trace_rotation: is the trace_drain plateau (1555 / 155 delivered) a harness artefact of
   output rotation? Preload 5000 cmds x 160 trace lines, run the cleaner for a fixed time,
   then count distinct command_ids across clean_syscalls.jsonl AND its rotated archives.
2. which missing-field / oversized records were emitted as clean events.
Usage (repo root): BS_BENCH_KEEP_SCRATCH=1 python <this> <raw_dir>
"""
import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from runners.common import Agent, fresh_dirs, read_jsonl  # noqa: E402
from runners.pipeline import READY, sessions_schedule  # noqa: E402
import reliability_detection as R  # noqa: E402

raw = Path(sys.argv[1])
report = {}

# 1. rotation
for tl, run_s in ((160, 30), (1600, 120)):
    base, logs, out = fresh_dirs(f"rotchk{tl}")
    sched = sessions_schedule(f"rot{tl}", 50, 50.0, 5000 / (50 * 50.0), tl, random.Random(7000))
    exp_ids = {x[3][1] for x in sched if x[3] and x[3][0] == "end"}
    by = {"events.jsonl": [], "syscalls.jsonl": [], "auth.jsonl": []}
    for _, f, line, _ in sched:
        by[f].append(line.encode())
    for f, lines in by.items():
        R.write_bytes(logs, f, lines)
    a = Agent("cleaner", logs, out, base).start()
    t_ready = a.wait_stdout(READY, 30)
    # poll all clean_syscalls* files until every id is present or run_s elapses
    t_done = None
    while time.monotonic() - t_ready < run_s:
        ids = set()
        for p in sorted(out.glob("clean_syscalls*")):
            if p.is_file() and not p.name.endswith((".gz", ".zst")):
                for ln in p.read_text(errors="replace").splitlines():
                    try:
                        ids.add(json.loads(ln).get("command_id"))
                    except ValueError:
                        pass
        if exp_ids <= ids:
            t_done = time.monotonic()
            break
        time.sleep(1.0)
    a.stop()
    files = sorted((p.name, p.stat().st_size) for p in out.iterdir() if p.name.startswith("clean_syscalls"))
    report[f"trace_rotation_{tl}"] = {
        "commands": len(exp_ids), "distinct_ids_across_all_clean_syscalls_files": len(exp_ids & ids),
        "all_delivered": exp_ids <= ids, "drain_s_from_ready_1s_poll_granularity": (t_done - t_ready) if t_done else None,
        "clean_syscalls_files": files, "scratch": str(base)}
    print(tl, report[f"trace_rotation_{tl}"], flush=True)

# 2. unexpected clean events
for name, build in (("missing_fields", R.b_missing(20261205)), ("oversized_line", R.b_oversized(20261205))):
    base, logs, out = fresh_dirs(f"unexp-{name}")
    exp, _ = build(logs)
    R.run_cleaner(base, logs, out, exp, 60)
    unexpected = [r for r in read_jsonl(out / "clean_events.jsonl") if r.get("command_id") not in exp["cmd"]]
    kinds = {}
    for r in unexpected:
        cid = str(r.get("command_id"))
        k = cid.rsplit("-", 1)[0] if cid.startswith("bad-") else cid
        kinds[k] = kinds.get(k, 0) + 1
    report[f"unexpected_clean_events_{name}"] = {
        "count": len(unexpected), "by_kind": kinds,
        "sample_keys": sorted({k for r in unexpected[:1] for k in r}),
        "sample_cmd_len": [len(str(r.get("cmd", ""))) for r in unexpected[:3]]}
    print(name, report[f"unexpected_clean_events_{name}"], flush=True)

(raw / "followup_checks.json").write_text(json.dumps(report, indent=2, default=str))
