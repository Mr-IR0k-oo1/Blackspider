"""Aggregates run-20261205 raw outputs into benchmark-results.json.

Every value is either copied from a raw file ("measured") or computed from raw
values by the formula named beside it ("calculated"). Nothing is estimated.
Usage (from benchmarks/): .venv/bin/python results/run-20261205/drivers/aggregate.py results/run-20261205
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from analysis.stats import ci95, describe  # noqa: E402

RUN = Path(sys.argv[1]).resolve()
RAW = RUN / "raw"


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def rows(name):
    p = RAW / "pipeline" / f"{name}.csv"
    return list(csv.DictReader(open(p))) if p.exists() and p.stat().st_size else []


METRICS = ["commands", "offered_cmd_per_s", "achieved_cmd_per_s", "drain_s", "drain_throughput_cmd_per_s", "drain_throughput_raw_mb_per_s",
           "lat_clean_mean_ms", "lat_clean_p50_ms", "lat_clean_p95_ms", "lat_clean_p99_ms", "lat_clean_max_ms",
           "lat_tel_p50_ms", "lat_tel_p95_ms", "lat_tel_p99_ms", "lat_auth_p50_ms", "lat_auth_p95_ms", "lat_auth_p99_ms",
           "cpu_pct_mean", "cpu_pct_max", "cpu_s", "rss_mb_mean", "rss_mb_max", "wchar_mb", "detections", "raw_input_mb",
           "delivery_lag_after_last_write_s", "startup_ms"]
LOSS = ["clean_lost", "clean_dup", "tel_lost", "tel_dup", "auth_lost", "auth_dup"]


def group(name, level_key, extra_key=None):
    out = {}
    for r in rows(name):
        if r.get("warmup") == "True":
            continue
        lvl = r[level_key] if not extra_key else f"{r[level_key]}@{extra_key}={r[extra_key]}"
        out.setdefault(lvl, []).append(r)
    agg = {}
    for lvl, rs in out.items():
        a = {"repetitions": len(rs)}
        for m in METRICS:
            vals = [f(r.get(m)) for r in rs if f(r.get(m)) is not None]
            if vals:
                a[m] = ci95(vals)
        for m in LOSS:
            a[m + "_sum"] = sum(int(float(r[m])) for r in rs if r.get(m) not in (None, ""))
        a["crashed_runs"] = sum(1 for r in rs if r.get("crashed") == "True")
        a["integrity_ok_runs"] = sum(1 for r in rs if r.get("integrity_ok") == "True")
        agg[lvl] = a
    return agg


def pooled_latency(prefix_glob):
    vals = []
    for p in sorted((RAW / "pipeline").glob(prefix_glob)):
        for r in csv.DictReader(open(p)):
            if r.get("kind", "capture_to_clean") == "capture_to_clean":
                vals.append(float(r["latency_ms"]))
    return describe(vals)


def main():
    env = json.loads((RAW / "environment.json").read_text())
    res = {
        "run_id": RUN.name,
        "labels": {"measured": "read directly from a raw output file", "calculated": "derived from measured values by the stated formula",
                   "unavailable": "not measured in this run; reason given"},
        "environment": {"cpu_model": env["cpu"]["model"], "logical_cpus": env["cpu"]["logical_cpus"], "scaling_governors": env["cpu"]["scaling_governors"],
                        "memory": env["memory"], "os": env["os"], "runtimes": env["runtimes"], "git_commit": env["blackspider"]["git_commit"],
                        "binaries": env["blackspider"]["binaries"], "load_avg_at_start": env["load_avg_at_start"], "captured_at_utc": env["captured_at_utc"]},
        "pipeline": {
            "null_harness": [{k: f(v) if k != "experiment" else v for k, v in r.items()} for r in rows("null_harness")],
            "backlog_by_size": group("backlog", "backlog_commands"),
            "trace_size_by_lines_INVALID_THROUGHPUT": group("trace_size", "trace_lines"),
            "scaling_by_sessions": group("scaling", "sessions"),
            "rate_sweep_by_target_rate": group("rate_sweep", "target_rate"),
            "auth_flood_by_rate_and_ips": group("auth_flood", "auth_rate", "distinct_ips"),
            "sustained": [dict(r) for r in rows("sustained")],
            "pooled_capture_to_clean_latency_ms": {
                "scaling_all_levels_all_reps": pooled_latency("scaling_s*_rep*_latencies.csv"),
                "rate_sweep_all_levels_all_reps": pooled_latency("rate_sweep_r*_rep*_latencies.csv"),
                "sustained": pooled_latency("sustained_latencies.csv"),
                "_calculated": "percentiles over the concatenation of per-command latencies from all non-warm-up runs",
            },
        },
    }
    # backlog sizes are slightly off the nominal value (schedule jitter): map nominal -> actual
    for name in ("trace_drain.json", "reliability.json", "detection_live.json", "eval_detections.json", "eval_detections_timing.json"):
        p = RAW / name
        res[name.removesuffix(".json")] = json.loads(p.read_text()) if p.exists() else {"unavailable": f"{name} not produced"}
    td = res.get("trace_drain")
    if isinstance(td, list):
        summ = {}
        for tl in sorted({r["trace_lines"] for r in td}):
            rs = [r for r in td if r["trace_lines"] == tl]
            summ[tl] = {"syscalls_mb": ci95([r["raw_bytes"]["syscalls.jsonl"] / 1e6 for r in rs]),
                        "trace_drain_s": ci95([r["trace_drain_s_from_ready"] for r in rs if r["trace_drain_s_from_ready"]]),
                        "syscalls_mb_per_s": ci95([r["syscalls_mb_per_s"] for r in rs if r["syscalls_mb_per_s"]]),
                        "cmd_per_s_incl_traces": ci95([r["cmd_per_s_incl_traces"] for r in rs if r["cmd_per_s_incl_traces"]]),
                        "rss_mb_max": ci95([r["resources"]["rss_kb_max"] / 1024 for r in rs if r["resources"].get("rss_kb_max")]),
                        "traces_lost": sum(r["traces_lost_at_timeout"] for r in rs)}
        res["trace_drain_summary"] = summ
    dl = res.get("detection_live")
    if isinstance(dl, list):
        lat = [t["latency_ms"] for d in dl for t in d["trials"] if t["latency_ms"] is not None and t["detected_expected"]]
        per_rule = {}
        for d in dl:
            for t in d["trials"]:
                k = t["kind"]
                pr = per_rule.setdefault(k, {"trials": 0, "expected_detected": 0, "trials_with_any_detection": 0, "latencies_ms": [], "rules_fired": set()})
                pr["trials"] += 1
                pr["expected_detected"] += 1 if t["detected_expected"] else 0
                pr["trials_with_any_detection"] += 1 if t["rules_fired"] else 0
                pr["rules_fired"] |= set(t["rules_fired"])
                if t["latency_ms"] is not None and t["detected_expected"]:
                    pr["latencies_ms"].append(t["latency_ms"])
        for k, pr in per_rule.items():
            pr["latency_ms"] = describe(pr.pop("latencies_ms"))
            pr["rules_fired"] = sorted(pr["rules_fired"])
        res["detection_live_summary"] = {"pooled_latency_ms": describe(lat), "per_kind": per_rule,
                                         "tp": sum(d["tp"] for d in dl), "fn": sum(d["fn"] for d in dl),
                                         "negative_trials": sum(d["negative_trials"] for d in dl),
                                         "negative_trials_with_detection": sum(d["negative_trials_with_detection"] for d in dl)}
    (RUN / "benchmark-results.json").write_text(json.dumps(res, indent=2, default=str))
    print("wrote", RUN / "benchmark-results.json")


if __name__ == "__main__":
    main()
