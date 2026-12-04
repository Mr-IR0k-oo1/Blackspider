"""Builds benchmark-results.json and benchmark-results.md for run-20261205-r2 from raw files only.
Usage (from benchmarks/): .venv/bin/python results/run-20261205-r2/drivers/build_report.py
"""
from __future__ import annotations

import csv
import json
import re
import statistics as st
import sys
from pathlib import Path

RUN = Path(__file__).resolve().parents[1]
BENCH = RUN.parents[1]
sys.path.insert(0, str(BENCH))
from analysis.stats import ci95, describe, prf  # noqa: E402

RAW = RUN / "raw"
P = RAW / "pipeline"


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def csvrows(p):
    return [r for r in csv.DictReader(open(p))] if p.exists() and p.stat().st_size else []


def agg(rows, metrics):
    out = {"repetitions": len(rows)}
    for m in metrics:
        vals = [f(r.get(m)) for r in rows if f(r.get(m)) is not None]
        if vals:
            out[m] = ci95(vals)
    for m in ("clean_lost", "clean_dup", "tel_lost", "tel_dup", "auth_lost", "auth_dup"):
        out[m + "_sum"] = sum(int(float(r[m])) for r in rows if r.get(m) not in (None, ""))
    out["crashed_runs"] = sum(r.get("crashed") == "True" for r in rows)
    out["integrity_ok_runs"] = sum(r.get("integrity_ok") == "True" for r in rows)
    return out


LAT = ["lat_clean_mean_ms", "lat_clean_p50_ms", "lat_clean_p95_ms", "lat_clean_p99_ms", "lat_clean_max_ms",
       "lat_tel_p50_ms", "lat_tel_p99_ms", "lat_auth_p50_ms", "lat_auth_p95_ms", "lat_auth_p99_ms"]
RES = ["cpu_pct_mean", "cpu_pct_max", "cpu_s", "rss_mb_mean", "rss_mb_max", "wchar_mb", "startup_ms", "detections", "commands"]

# ------------------------------------------------------------------ tests / status
tests = {}
for name in ("cargo_test_default", "cargo_test_no_default", "cargo_test_eval_suite_ignored_ml"):
    txt = (RUN / "logs" / f"{name}.log").read_text()
    tot = {"passed": 0, "failed": 0, "ignored": 0, "test_binaries": 0}
    for m in re.finditer(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", txt):
        tot["test_binaries"] += 1
        tot["passed"] += int(m[2]); tot["failed"] += int(m[3]); tot["ignored"] += int(m[4])
    tests[name] = tot
_reals = re.findall(r"real\s+(\S+)", (RUN / "logs" / "run_all.log").read_text())
for name, rt in zip(("cargo_test_default", "cargo_test_no_default", "cargo_test_eval_suite_ignored_ml"), _reals):
    tests[name]["wall_time"] = rt + " (bash time, from logs/run_all.log)"

steps = []
for line in (RUN / "logs" / "run_all.log").read_text().splitlines():
    m = re.match(r"\[step\] (\S+) exit=(\d+) end (\S+)", line)
    if m:
        steps.append({"step": m[1], "exit_code": int(m[2]), "ended_utc": m[3]})
_seen = set()
steps = [s for s in steps if not (s["step"] in _seen or _seen.add(s["step"]))]
steps += [{"step": "followup_checks", "exit_code": 0, "note": "see logs/followup_checks.log"},
          {"step": "batch_probe", "exit_code": 0, "note": "see logs/batch_probe.log"}]

# ------------------------------------------------------------------ performance
NOMINAL = [100, 500, 1000, 5000, 10000, 50000]
bl = csvrows(P / "backlog.csv")
backlog = {}
for n in NOMINAL:
    rs = [r for r in bl if min(NOMINAL, key=lambda x: abs(x - float(r["backlog_commands"]))) == n]
    a = agg(rs, ["drain_s", "drain_throughput_cmd_per_s", "drain_throughput_raw_mb_per_s", "raw_input_mb"] + LAT + RES)
    a["actual_commands"] = [int(float(r["backlog_commands"])) for r in rs]
    backlog[n] = a

def grouped(name, key, extra=None):
    out = {}
    for r in csvrows(P / f"{name}.csv"):
        if r.get("warmup") == "True":
            continue
        k = r[key] if not extra else f"{r[key]}@{extra}={r[extra]}"
        out.setdefault(k, []).append(r)
    return {k: agg(v, ["offered_cmd_per_s", "achieved_cmd_per_s", "delivery_lag_after_last_write_s"] + LAT + RES)
            for k, v in sorted(out.items(), key=lambda kv: float(kv[0].split("@")[0]))}

scaling = grouped("scaling", "sessions")
rate = grouped("rate_sweep", "target_rate")
auth = grouped("auth_flood", "auth_rate", "distinct_ips")
for k, v in auth.items():
    rs = [r for r in csvrows(P / "auth_flood.csv") if f"{r['auth_rate']}@distinct_ips={r['distinct_ips']}" == k]
    v["ips_with_ge5_failures"] = int(float(rs[0]["ips_with_ge5_failures"]))
sustained_row = csvrows(P / "sustained.csv")[0]
_samp = csvrows(P / "sustained_resource_samples.csv")
sustained = {"resources": {"rss_kb_first": float(_samp[0]["rss_kb"]), "rss_kb_last": float(_samp[-1]["rss_kb"]), "samples": len(_samp), "source": "sustained_resource_samples.csv"}}
null = csvrows(P / "null_harness.csv")
inter = json.loads((RAW / "aggregate_intermediate.json").read_text())
pooled = inter["pipeline"]["pooled_capture_to_clean_latency_ms"]

# batch sizes (from integrity manifests of the batch probe)
bs = json.loads((RAW / "batch_probe" / "batch_sizes.json").read_text())
batch = {}
for run, streams in bs.items():
    m = re.match(r"(bl|rs)(\d+)r\d+", run)
    key = ("backlog_" if m[1] == "bl" else "paced_rate_") + m[2]
    for s, v in streams.items():
        b = batch.setdefault(key, {}).setdefault(s, {"runs": 0, "batches": [], "mean_lines": [], "max_lines": []})
        b["runs"] += 1; b["batches"].append(v["batches"]); b["mean_lines"].append(v["lines_per_batch_mean"]); b["max_lines"].append(v["lines_per_batch_max"])
for key in batch:
    for s, b in batch[key].items():
        batch[key][s] = {"runs": b["runs"], "batches_per_run": b["batches"], "lines_per_batch_mean_of_runs": st.fmean(b["mean_lines"]),
                         "lines_per_batch_max": max(b["max_lines"])}

# ------------------------------------------------------------------ detection
evald = json.loads((RAW / "eval_detections.json").read_text())
evalt = json.loads((RAW / "eval_detections_timing.json").read_text())
dl = inter["detection_live_summary"]
neg_fp = dl["negative_trials_with_detection"]
live_prf = prf(dl["tp"], neg_fp, dl["fn"])
live_prf["_note"] = "FP counted per negative trial that produced any detection (trial-level), TN not defined beyond negative trials"

# ------------------------------------------------------------------ reliability
rel = json.loads((RAW / "reliability.json").read_text())
fu = json.loads((RAW / "followup_checks.json").read_text())
relsum = {}
for r in rel:
    c = relsum.setdefault(r["case"], {"reps": 0, "notes": r["notes"], "crashed_runs": 0, "integrity_ok_runs": 0, "integrity_exit_codes": [],
                                      "clean": [0, 0, 0, 0], "tel": [0, 0, 0, 0], "auth": [0, 0, 0, 0], "unexpected_clean_keys": 0,
                                      "clean_records_without_command_id": 0, "stderr_sample": r["run"].get("stderr_head", [])})
    c["reps"] += 1
    c["crashed_runs"] += bool(r["run"]["crashed_before_stop"])
    c["integrity_ok_runs"] += bool(r["integrity_ok"])
    c["integrity_exit_codes"].append(r["integrity_exit"])
    t = r["tally"]
    for k, kk in (("clean", "clean_events"), ("tel", "command_telemetry"), ("auth", "auth_events")):
        c[k] = [c[k][0] + t[kk]["expected"], c[k][1] + t[kk]["delivered"], c[k][2] + t[kk]["lost"], c[k][3] + t[kk]["duplicated"]]
    c["unexpected_clean_keys"] += t["clean_events"]["unexpected_keys"]
    c["clean_records_without_command_id"] += t["clean_events"].get("records_without_command_id", 0)
    if r["case"] == "restart_sigkill":
        c.setdefault("kill_progress_by_rep", []).append(r["kill_progress"])
for c in relsum.values():
    for k in ("clean", "tel", "auth"):
        c[k] = dict(zip(("expected", "delivered", "lost", "duplicated"), c[k]))

td = json.loads((RAW / "trace_drain.json").read_text())
td16 = [r for r in td if r["trace_lines"] == 16]

# ------------------------------------------------------------------ result object
env = json.loads((RAW / "environment.json").read_text())
SKIPPED = [
    {"test": "runners/shell.py overhead + concurrency (fake-shell + strace command capture)",
     "reason": "Executes commands inside the real BlackSpider fake-shell (honeypot shell). Forbidden by the benchmark safety rules."},
    {"test": "scripts/eval-docker-smoke.sh (Docker build, 127.0.0.1:2222 SSH bind, iptables/DOCKER-USER egress, /dev/log auth capture)",
     "reason": "Requires sudo/root, host firewall changes and a live SSH listener. Forbidden by the safety rules."},
    {"test": "Live SSH end-to-end latency (sshd -> fake-shell -> cleaner)", "reason": "Requires live SSH execution. Forbidden."},
    {"test": "intent worker benchmarks (config section `intent`)",
     "reason": "No runner for them exists in benchmarks/runners/. Not invented. The ML pipeline was only exercised by the opt-in eval_suite test (pass/fail)."},
    {"test": "frontend (bun test / build)", "reason": "Not part of the honeypot event pipeline. Out of scope for this benchmark."},
]
UNAVAILABLE = [
    {"metric": "Per-event in-process processing latency (pure CPU time per event)", "reason": "Not instrumented by BlackSpider. Only end-to-end file-to-file latency is measured, and it includes the 500 ms CLEANER_POLL sleep."},
    {"metric": "Syscall-trace drain throughput for 160- and 1600-line traces", "reason": "The original trace_drain driver missed rotated output files (a harness bug). For 160 lines a follow-up measured the drain (1 rep, 1 s polling). For 1600 lines retention pruned most of the output before it could be counted."},
    {"metric": "Detection accuracy on real attacker traffic", "reason": "No labelled real-world dataset. Ground truth exists only for the built-in scenarios and the synthetic live trials."},
    {"metric": "Precision/recall per rule for the 7 command-based rules under live streaming", "reason": "The live trials cover only BS-AUTH-001/002/003 and BS-DISC-001. The other 7 rules are covered by eval-detections only."},
    {"metric": "GPU / network utilisation", "reason": "Not applicable: comm-agent is network_mode none and uses no GPU."},
]
HARNESS_ISSUES = [
    "trace_size (runners/pipeline.py) stops timing when command_telemetry is complete, before syscall traces are drained. Its drain throughput is not a trace-processing throughput and is reported only as 'time to command telemetry'.",
    "trace_drain (supplementary driver) reads clean_syscalls.jsonl at a fixed byte offset and misses rotated archives. The 160/1600-line plateaus (1555/155 traces) were artefacts. Confirmed by followup_checks.json.",
    "runners/pipeline.py overwrites the detailed sustained.json with the summary file of the same name; first/last RSS are taken from sustained_resource_samples.csv instead.",
    "aggregate.py grouped backlog runs by their actual command count (n=1 per group). build_report.py regroups them by nominal size.",
    "The reliability/detection driver is supplementary code written for this benchmark (not part of the project). It drives only the release `blackspider` binary.",
]

result = {
    "schema": "blackspider-benchmark-results/1",
    "run_id": RUN.name,
    "labels": {"measured": "value read directly from a raw output file (timed or counted by the harness)",
               "calculated": "derived from measured values; the formula is given beside it",
               "unavailable": "not measured in this run; the reason is given"},
    "environment": {"cpu_model": env["cpu"]["model"], "logical_cpus": env["cpu"]["logical_cpus"], "cpu_governor": env["cpu"]["scaling_governors"],
                    "memory": env["memory"], "os": env["os"], "runtimes": env["runtimes"], "git_commit": env["blackspider"]["git_commit"],
                    "binaries": env["blackspider"]["binaries"], "load_avg_at_start": env["load_avg_at_start"], "captured_at_utc": env["captured_at_utc"]},
    "configuration": {"default": "benchmarks/config/default.json", "override": json.loads((RUN / "config" / "run.json").read_text()),
                      "warmup": json.loads((RUN / "config" / "warmup_backlog.json").read_text()),
                      "batch_probe": json.loads((RUN / "config" / "batch_probe.json").read_text()),
                      "blackspider_constants_relevant": {"CLEANER_POLL_ms": 500, "MAX_TAIL_BATCH_BYTES": 4194304, "MAX_PARTIAL_LINE_BYTES": 2097152,
                                                         "MAX_TRACKED_IPS": 2048, "DEFAULT_MAX_FILE_BYTES": 16777216, "DEFAULT_MAX_ROTATED_FILES": 5}},
    "commands_log": "commands.log",
    "execution_status": steps,
    "tests": {"measured": tests, "eval_detections_cli": {"exit_code": 0, "runs": evalt["measured_runs"]}},
    "performance": {
        "_units": "commands = synthetic shell commands (each produces command + command_end + trace envelope raw lines); cpu_pct is per-core % (100 = one core) sampled every 0.25 s; latency = raw-file append -> record visible in agent_output (end-to-end, includes 500 ms poll)",
        "null_harness_floor_ms_measured": [{k: f(v) for k, v in r.items() if k.startswith("lat_") or k == "rep"} for r in null],
        "backlog_drain_by_nominal_size_calculated_ci95": backlog,
        "scaling_by_concurrent_sessions_calculated_ci95": scaling,
        "rate_sweep_by_offered_rate_calculated_ci95": rate,
        "sustained_600s_measured": {k: sustained_row[k] for k in sustained_row},
        "sustained_resources_measured": sustained.get("resources"),
        "pooled_capture_to_clean_latency_ms_calculated": pooled,
        "events_per_batch_measured_from_integrity_manifest": batch,
        "trace_drain_16_lines_measured": td16,
        "trace_drain_160_1600_INVALID_harness_artefact": [r for r in td if r["trace_lines"] != 16],
        "trace_rotation_followup_measured": {k: v for k, v in fu.items() if k.startswith("trace_rotation")},
        "trace_size_time_to_command_telemetry": inter["pipeline"]["trace_size_by_lines_INVALID_THROUGHPUT"],
    },
    "detection": {
        "rules_defined": 11,
        "eval_detections_builtin_measured": evald,
        "eval_detections_wall_time_ms_measured": evalt,
        "live_trials_summary_calculated": dl,
        "live_trials_prf_calculated": live_prf,
        "auth_flood_by_rate_and_ips_calculated_ci95": auth,
    },
    "reliability": {"cases_summed_over_reps_measured": relsum,
                    "unexpected_record_identification_measured": {k: v for k, v in fu.items() if k.startswith("unexpected")},
                    "empty_input_verify_integrity": "exit 1: 'opening manifest .../integrity_manifest.jsonl: No such file or directory'. The cleaner writes no manifest when there is no input. Reproduced manually."},
    "skipped": SKIPPED, "unavailable": UNAVAILABLE, "harness_issues": HARNESS_ISSUES,
}
(RUN / "benchmark-results.json").write_text(json.dumps(result, indent=2, default=str))

# ------------------------------------------------------------------ markdown
def mv(a, k, d=1):
    v = a.get(k) or {}
    if v.get("mean") is None:
        return "–"
    hw = v.get("half_width")
    return f"{v['mean']:,.{d}f}" + (f" ± {hw:,.{d}f}" if hw is not None else "")

def num(x, d=1):
    x = f(x)
    return "–" if x is None else f"{x:,.{d}f}"

L = []
w = L.append
w(f"# BlackSpider benchmark results — `{RUN.name}`\n")
w(f"Commit `{env['blackspider']['git_commit'][:7]}` · captured {env['captured_at_utc']} · all values from `raw/` in this directory.\n")
w("**Legend:** **(M)** measured, read directly from a raw file · **(C)** calculated from measured values (formula given) · **n/a** unavailable (reason given). "
  "`a ± b` = mean ± 95 % CI half-width (Student t) across repetitions.\n")

b5, b50 = backlog[5000], backlog[50000]
s100 = scaling["100"]
w("## 1. Executive summary\n")
w(f"- **Scope:** offline benchmark of the `blackspider cleaner` pipeline (raw honeypot JSONL → parse → correlate → detect → sealed `agent_output/`) with synthetic TEST-NET workloads. "
  "No SSH, no fake-shell execution, no Docker, no firewall changes, no sudo, no network.")
w(f"- **Tests:** {sum(t['passed'] for t in tests.values())} passed, {sum(t['failed'] for t in tests.values())} failed across default, no-default-features, and the opt-in ML-asset suite.")
w(f"- **Drain throughput, large backlogs (C):** {mv(b5,'drain_throughput_cmd_per_s',0)} cmd/s for a 5,000-command backlog; {mv(b50,'drain_throughput_cmd_per_s',0)} cmd/s for 50,000 "
  f"({mv(b50,'drain_throughput_raw_mb_per_s')} MB/s of raw input). Single-threaded; peak RSS {mv(b50,'rss_mb_max')} MB.")
w(f"- **Paced saturation (C):** offered 5,000 cmd/s → achieved {mv(rate['5000'],'achieved_cmd_per_s',0)} cmd/s with p99 {mv(rate['5000'],'lat_clean_p99_ms',0)} ms. "
  f"At 10,000 offered it achieved {mv(rate['10000'],'achieved_cmd_per_s',0)} cmd/s and p50 latency rose to {mv(rate['10000'],'lat_clean_p50_ms',0)} ms (queueing). No loss at any rate.")
w(f"- **Latency at 100 concurrent sessions, ~200 cmd/s (C):** p50 {mv(s100,'lat_clean_p50_ms',0)} ms, p95 {mv(s100,'lat_clean_p95_ms',0)} ms, p99 {mv(s100,'lat_clean_p99_ms',0)} ms, "
  f"at {mv(s100,'cpu_pct_mean')} % of one core and {mv(s100,'rss_mb_max')} MB RSS. The floor is the 500 ms `CLEANER_POLL` (harness floor ≈ 0.55 ms).")
w(f"- **10-minute sustained run (M):** {int(float(sustained_row['commands'])):,} commands, 0 lost, 0 duplicated, no crash, integrity OK; p50/p95/p99 "
  f"{num(sustained_row['lat_clean_p50_ms'],0)}/{num(sustained_row['lat_clean_p95_ms'],0)}/{num(sustained_row['lat_clean_p99_ms'],0)} ms; RSS grew "
  f"{sustained['resources'].get('rss_kb_first',0)/1024:.1f} → {sustained['resources'].get('rss_kb_last',0)/1024:.1f} MB (second-half slope {num(sustained_row['rss_slope_kb_per_min_second_half'],0)} KB/min (C)).")
w(f"- **Detection (M):** `eval-detections` on its 10 labelled scenarios: {evald['true_positives']} TP, {evald['false_positives']} FP, {evald['false_negatives']} FN, "
  f"{evald['true_negatives']} TN (precision {evald['precision']}, recall {evald['recall']}). Live synthetic trials: {dl['tp']}/{dl['tp']+dl['fn']} expected detections, "
  f"{neg_fp}/{dl['negative_trials']} benign trials alerted; detection latency p50 {dl['pooled_latency_ms']['p50']:.0f} ms, p95 {dl['pooled_latency_ms']['p95']:.0f} ms (C).")
w("- **Detection gap (M):** a failed-login flood rotating over 4,000 IPs (> the 2,048-IP tracking cap) produced **0** brute-force detections although every IP reached ≥ 5 failures. With 1,000 IPs, all 1,000 were detected.")
w("- **Reliability (M):** no record was lost in any case (malformed, missing-field, duplicate, oversized, partial-line or SIGKILL-restart input) and no run crashed. "
  "However: duplicated raw lines are emitted twice (no dedup); SIGKILL restarts re-emit up to "
  f"{max(r['tally']['command_telemetry']['duplicated'] for r in rel if r['case']=='restart_sigkill'):,} duplicate telemetry records in a single run (at-least-once); records with `schema_version: 2` or without `command_id` are accepted; "
  "and `verify-integrity` exits 1 on an output directory produced from empty input.\n")

w("## 2. Environment\n")
w("| Item | Value (M) |\n|---|---|")
for k, v in (("CPU", f"{env['cpu']['model']}, {env['cpu']['logical_cpus']} logical CPUs, governor `{', '.join(env['cpu']['scaling_governors'])}`"),
             ("Memory", f"{env['memory']['MemTotal']} total, {env['memory']['MemAvailable']} available at start"),
             ("OS / kernel", f"{env['os']['pretty_name']} / {env['os']['kernel']} ({env['os']['machine']})"),
             ("Rust", env['runtimes']['rustc']), ("Python (harness)", env['runtimes']['python']),
             ("Commit", env['blackspider']['git_commit']), ("Load avg at start", ", ".join(f"{x:.2f}" for x in env['load_avg_at_start'])),
             ("Build", "`cargo build --release --locked --offline --bins` (release profile)")):
    w(f"| {k} | {v} |")
w("\nThe machine was a laptop running the `powersave` governor with other user processes present. CPU frequency was not pinned, so expect run-to-run variance; the CIs below show it.\n")

w("## 3. Configuration and method\n")
w("- Harness: the existing `benchmarks/runners/pipeline.py` (untracked `benchmarks/` directory), `benchmarks/config/default.json` deep-merged with `config/run.json` (adds backlog sizes 100/500/1,000/5,000).")
w("- Repetitions: 3 per level. Warm-up: 1 discarded backlog run (2,000 commands) before the pipeline experiments, the built-in warm-up run in `scaling`, 1 discarded `eval-detections` run, and 1 discarded reliability case.")
w("- Every run starts a fresh `blackspider cleaner` (release binary, production defaults) on fresh scratch dirs. A 1 ms-poll watcher timestamps when each record appears in `agent_output/`.")
w("- Latency = time from the raw line's append to the record becoming visible in the output file. It therefore includes up to one 500 ms `CLEANER_POLL` sleep.")
w("- CPU % is per-core (100 % = one core), sampled from `/proc` every 0.25 s. RSS comes from `/proc/<pid>/status`.")
w("- The exact commands are in `commands.log`. Per-step exit codes are in `logs/run_all.log`.\n")

w("## 4. Performance\n")
w("### 4.1 Measurement floor (M)\n")
w("| Rep | p50 ms | p95 ms | p99 ms | max ms |\n|---|---|---|---|---|")
for r in null:
    w(f"| {r['rep']} | {num(r['lat_p50_ms'],3)} | {num(r['lat_p95_ms'],3)} | {num(r['lat_p99_ms'],3)} | {num(r['lat_max_ms'],3)} |")
w("\nHarness-only write→watch latency, with no BlackSpider involved. It is negligible next to the latencies below.\n")

w("### 4.2 Backlog drain = maximum throughput (workload sizes 100 → 50,000)\n")
w("A pre-written backlog is drained from a cold start. Throughput (C) = commands ÷ (time from the ready banner to the last `command_telemetry` record). Latency is measured from the preload, so it is a *time-to-output* figure.\n")
w("| Nominal cmds | Actual cmds (M) | Drain s (C) | Throughput cmd/s (C) | Raw MB/s (C) | Time-to-output p50 / p99 ms (C) | CPU % mean / max (C) | RSS max MB (C) | Lost / dup (M) |\n|---|---|---|---|---|---|---|---|---|")
for n, a in backlog.items():
    w(f"| {n:,} | {', '.join(map(str,a['actual_commands']))} | {mv(a,'drain_s',2)} | {mv(a,'drain_throughput_cmd_per_s',0)} | {mv(a,'drain_throughput_raw_mb_per_s')} | "
      f"{mv(a,'lat_clean_p50_ms',0)} / {mv(a,'lat_clean_p99_ms',0)} | {mv(a,'cpu_pct_mean')} / {mv(a,'cpu_pct_max')} | {mv(a,'rss_mb_max')} | "
      f"{a['clean_lost_sum']+a['tel_lost_sum']+a['auth_lost_sum']} / {a['clean_dup_sum']+a['tel_dup_sum']+a['auth_dup_sum']} |")
w("\nThe small backlogs (≤ 1,000) finish in one or two polls, so their throughput is bounded by timing granularity and is not a capacity figure. One 1,000-command run took 0.81 s instead of about 0.11 s, which accounts for the wide CI. Its cleaner start-up was 108 ms instead of about 21 ms; the cause was not determined. "
  "The mean CPU % over a drain understates peak demand: the cleaner is single-threaded, and the max column shows the busiest 0.25 s sample.\n")

w("### 4.3 Concurrent sessions at 2 cmd/s per session (20 s each)\n")
w("| Sessions | Commands (M) | Offered / achieved cmd/s (C) | Latency mean / p50 / p95 / p99 ms (C) | Auth p50 ms (C) | CPU % mean (C) | RSS max MB (C) | Detections (M) | Lost / dup |\n|---|---|---|---|---|---|---|---|---|")
for k, a in scaling.items():
    w(f"| {k} | {mv(a,'commands',0)} | {mv(a,'offered_cmd_per_s')} / {mv(a,'achieved_cmd_per_s')} | {mv(a,'lat_clean_mean_ms',0)} / {mv(a,'lat_clean_p50_ms',0)} / {mv(a,'lat_clean_p95_ms',0)} / {mv(a,'lat_clean_p99_ms',0)} | "
      f"{mv(a,'lat_auth_p50_ms',0)} | {mv(a,'cpu_pct_mean')} | {mv(a,'rss_mb_max')} | {mv(a,'detections',0)} | {a['clean_lost_sum']+a['tel_lost_sum']} / {a['clean_dup_sum']+a['tel_dup_sum']} |")
w("\n**Observation (unexplained):** at low load (1–25 sessions, ≤ 50 cmd/s) the median latency is about 1.0–1.5 s. At 50–100 sessions it is about 0.46–0.51 s, close to the expected one-poll floor. "
  "One 25-session repetition fell into the fast mode (p50 507 ms vs about 1,230 ms in the other two). The cause was not established; this harness cannot tell a cleaner wait-for-session hold apart from a poll-phase effect.\n")

w("### 4.4 Offered-rate sweep (50 sessions, 10 s each)\n")
w("| Offered target cmd/s | Offered (C) | Achieved (C) | p50 ms (C) | p95 ms (C) | p99 ms (C) | CPU % mean / max (C) | RSS max MB (C) | Lost / dup (M) |\n|---|---|---|---|---|---|---|---|---|")
for k, a in rate.items():
    w(f"| {int(k):,} | {mv(a,'offered_cmd_per_s',0)} | {mv(a,'achieved_cmd_per_s',0)} | {mv(a,'lat_clean_p50_ms',0)} | {mv(a,'lat_clean_p95_ms',0)} | {mv(a,'lat_clean_p99_ms',0)} | "
      f"{mv(a,'cpu_pct_mean')} / {mv(a,'cpu_pct_max')} | {mv(a,'rss_mb_max')} | {a['clean_lost_sum']+a['tel_lost_sum']} / {a['clean_dup_sum']+a['tel_dup_sum']} |")
w("\nAchieved (C) = delivered commands ÷ (last output − first write). Throughput saturates between 5,000 and 10,000 offered cmd/s; past that point latency grows with backlog rather than records being dropped. "
  "One 1,000 cmd/s repetition had p99 6.2 s (an outlier that widens its CI). The 20,000 cmd/s level achieves *less* (≈ 4,000/s) than the 10,000 level, which suggests contention with the writer process on the same machine.\n")

w("### 4.5 Sustained 600 s run with session churn and failed-login noise (single run, M)\n")
w("| Metric | Value |\n|---|---|")
for lbl, k, d in (("Commands", "commands", 0), ("Auth events", "auth_events", 0), ("Achieved cmd/s (C)", "achieved_cmd_per_s", 1),
                  ("Latency mean ms", "lat_clean_mean_ms", 0), ("Latency p50 ms", "lat_clean_p50_ms", 0), ("Latency p95 ms", "lat_clean_p95_ms", 0),
                  ("Latency p99 ms", "lat_clean_p99_ms", 0), ("Latency max ms", "lat_clean_max_ms", 0), ("Auth p50 / p99 ms", None, 0),
                  ("CPU % mean / max", None, 1), ("CPU seconds", "cpu_s", 2), ("RSS mean / max MB", None, 1),
                  ("RSS slope first half / second half KB/min (C, least squares)", None, 0), ("Bytes written (wchar) MB", "wchar_mb", 1),
                  ("Detections", "detections", 0), ("Lost (clean/tel/auth) / dup", None, 0), ("Crashed / integrity OK", None, 0)):
    if k:
        w(f"| {lbl} | {num(sustained_row[k], d)} |")
    elif lbl.startswith("Auth p50"):
        w(f"| {lbl} | {num(sustained_row['lat_auth_p50_ms'],0)} / {num(sustained_row['lat_auth_p99_ms'],0)} |")
    elif lbl.startswith("CPU %"):
        w(f"| {lbl} | {num(sustained_row['cpu_pct_mean'])} / {num(sustained_row['cpu_pct_max'])} |")
    elif lbl.startswith("RSS mean"):
        w(f"| {lbl} | {num(sustained_row['rss_mb_mean'])} / {num(sustained_row['rss_mb_max'])} |")
    elif lbl.startswith("RSS slope"):
        w(f"| {lbl} | {num(sustained_row['rss_slope_kb_per_min_first_half'],0)} / {num(sustained_row['rss_slope_kb_per_min_second_half'],0)} |")
    elif lbl.startswith("Lost"):
        w(f"| {lbl} | {sustained_row['clean_lost']}/{sustained_row['tel_lost']}/{sustained_row['auth_lost']} / {sustained_row['clean_dup']} |")
    else:
        w(f"| {lbl} | {sustained_row['crashed']} / {sustained_row['integrity_ok']} |")
w("\nThe p99 (4.75 s) is much higher than the p95 (1.0 s), meaning periodic stalls hit about 1–5 % of commands. One candidate is the 5 s idle-maintenance pass (rotation/retention/sealing), but that has not been verified. "
  "RSS was still growing in the second half (about 0.33 MB/min). With a single 10-minute run it is not possible to tell bounded warm-up (the detector caps at 2,048 IPs/sessions) from a leak. A longer run is needed.\n")

w("### 4.6 Pooled latency percentiles (C)\n")
w("Percentiles over all per-command latencies concatenated across levels and repetitions. Rate-sweep pooling is dominated by the overloaded levels and is shown only for completeness.\n")
w("| Pool | n | mean ms | p50 | p95 | p99 | max |\n|---|---|---|---|---|---|---|")
for k, v in pooled.items():
    if isinstance(v, dict) and v.get("n"):
        w(f"| {k} | {v['n']:,} | {v['mean']:,.0f} | {v['p50']:,.0f} | {v['p95']:,.0f} | {v['p99']:,.0f} | {v['max']:,.0f} |")

w("\n### 4.7 Events processed per batch (M, from `integrity_manifest.jsonl` `line_count`)\n")
w("Taken from a separate batch-probe pass (same harness, scratch kept; its timings are not used elsewhere). Each sealed `raw:*` batch is one cleaner poll's read of that file.\n")
w("| Workload | Stream | Batches per run (M) | Mean lines/batch (C, mean of runs) | Max lines/batch (M) |\n|---|---|---|---|---|")
def bkey(k):
    kind, n = k.rsplit("_", 1)
    return (kind, int(n))
for key in sorted(batch, key=bkey):
    for s in ("raw:events.jsonl", "raw:syscalls.jsonl", "raw:auth.jsonl"):
        if s in batch[key]:
            v = batch[key][s]
            w(f"| {key} | {s} | {v['batches_per_run']} | {v['lines_per_batch_mean_of_runs']:,.1f} | {v['lines_per_batch_max']:,} |")
w("\nSyscall batches cap at 2,700 lines (≈ the 4 MiB `MAX_TAIL_BATCH_BYTES` per-poll read limit for 16-line traces). Event batches are not capped by line count, but their bytes are capped by the same limit.\n")

w("### 4.8 Syscall-trace volume\n")
w("`trace_size` (existing harness) timed only *until command telemetry was complete*, so its numbers are a time-to-telemetry figure, not trace throughput. The supplementary `trace_drain` measured until every trace reached `clean_syscalls*.jsonl`:\n")
w("| Trace lines/cmd | Rep | Commands | Raw syscalls MB (M) | Drain s (M) | Syscall MB/s (C) | cmd/s incl. traces (C) |\n|---|---|---|---|---|---|---|")
for r in td16:
    w(f"| 16 | {r['rep']} | {r['commands']:,} | {r['raw_bytes']['syscalls.jsonl']/1e6:.1f} | {r['trace_drain_s_from_ready']:.2f} | {r['syscalls_mb_per_s']:.2f} | {r['cmd_per_s_incl_traces']:,.0f} |")
r160 = fu["trace_rotation_160"]; r1600 = fu["trace_rotation_1600"]
w(f"| 160 | follow-up, 1 rep | {r160['commands']:,} | ≈ 67 | {r160['drain_s_from_ready_1s_poll_granularity']:.1f} (±1 s polling) | ≈ {67.2/r160['drain_s_from_ready_1s_poll_granularity']:.1f} (C) | ≈ {r160['commands']/r160['drain_s_from_ready_1s_poll_granularity']:,.0f} (C) |")
w(f"| 1,600 | follow-up, 1 rep | {r1600['commands']:,} | ≈ 662 | not finished in 120 s | n/a | n/a |")
w("\nThe original `trace_drain` results for 160 and 1,600 lines (1,555 / 155 traces 'delivered') are **invalid**: the driver never read rotated archives. "
  "In the 1,600-line follow-up the cleaner rotated `clean_syscalls` 27 times in 120 s (≈ 4.7 MB/s of clean trace output (C)), and default retention (`DEFAULT_MAX_ROTATED_FILES = 5`) **pruned 22 archives**. "
  "Under production defaults, most trace data from a burst of that size is deleted by design. This is logged on stdout (`pruned output ... archive`).\n")

w("## 5. Resource utilisation summary (C)\n")
w("| Workload | CPU % mean | CPU % max | CPU s | RSS mean MB | RSS max MB |\n|---|---|---|---|---|---|")
for lbl, a in ([(f"backlog {n:,}", backlog[n]) for n in NOMINAL] + [(f"{k} sessions", v) for k, v in scaling.items()]
               + [(f"rate {int(k):,}/s", v) for k, v in rate.items()]):
    w(f"| {lbl} | {mv(a,'cpu_pct_mean')} | {mv(a,'cpu_pct_max')} | {mv(a,'cpu_s',2)} | {mv(a,'rss_mb_mean')} | {mv(a,'rss_mb_max')} |")
w(f"| sustained 600 s | {num(sustained_row['cpu_pct_mean'])} | {num(sustained_row['cpu_pct_max'])} | {num(sustained_row['cpu_s'],2)} | {num(sustained_row['rss_mb_mean'])} | {num(sustained_row['rss_mb_max'])} |")
w("\nThe cleaner ran as a single thread in every run (`threads_max` = 1). Memory scales with batch size, from about 7 MB idle to about 53 MB while draining 50,000 commands.\n")

w("## 6. Detection performance\n")
w("### 6.1 Built-in labelled scenarios: `blackspider eval-detections` (M)\n")
w(f"11 rules defined in `src/detect.rs`; 10 scenarios (3 benign, 7 malicious covering all 11 rules). Output identical across {evalt['measured_runs']} runs: **{evalt['identical_output_across_runs']}**. "
  f"Process wall time: median {evalt['wall_ms']['median']:.2f} ms, mean {evalt['wall_ms']['mean']:.2f} ± sd {evalt['wall_ms']['stdev']:.2f} ms (start-up included; this is not a per-event latency).\n")
w("| Scenario | Expected | Detected | Max confidence |\n|---|---|---|---|")
for s in evald["per_scenario"]:
    w(f"| {s['name']} | {', '.join(s['expected']) or '—'} | {', '.join(s['detected']) or '—'} | {s['max_confidence']} |")
w(f"\nTotals (M): TP {evald['true_positives']}, FP {evald['false_positives']}, FN {evald['false_negatives']}, TN {evald['true_negatives']}; precision {evald['precision']}, recall {evald['recall']}, "
  f"FPR {evald['false_positive_rate']}, mean positive confidence {evald['mean_positive_confidence']}. These are the project's own fixtures, written alongside the rules, so they show the rules work as designed, not how well they generalise.\n")

w("### 6.2 Live synthetic trials through the running cleaner (supplementary driver)\n")
w("3 repetitions × 5 trials × 6 kinds, written live. Latency = trigger write → detection record visible.\n")
w("| Kind | Trials | Expected rule detected (M) | Any alert (M) | Rules fired | Latency p50 / p95 / max ms (C) |\n|---|---|---|---|---|---|")
for k, v in dl["per_kind"].items():
    lat = v["latency_ms"]
    w(f"| {k} | {v['trials']} | {v['expected_detected'] if k.startswith('BS-') else '—'} | {v['trials_with_any_detection']} | {', '.join(v['rules_fired']) or '—'} | "
      + (f"{lat['p50']:.0f} / {lat['p95']:.0f} / {lat['max']:.0f}" if lat.get("n") else "—") + " |")
pl = dl["pooled_latency_ms"]
w(f"\nPooled (C): TP {dl['tp']}, FN {dl['fn']}, benign trials with any alert {neg_fp}/{dl['negative_trials']}; precision {live_prf['precision']}, recall {live_prf['recall']} "
  f"(trial-level). Detection latency n={pl['n']}: mean {pl['mean']:.0f}, p50 {pl['p50']:.0f}, p95 {pl['p95']:.0f}, p99 {pl['p99']:.0f}, max {pl['max']:.0f} ms. Only 4 of the 11 rules are exercised here.\n")

w("### 6.3 Failed-login flood vs. the 2,048-IP tracking cap (BS-AUTH brute-force)\n")
w("| Rate /s × distinct IPs | Auth events (M) | IPs with ≥ 5 failures (C, ground truth) | Detections (M) | Auth latency p50 / p99 ms (C) | RSS max MB (C) | Lost |\n|---|---|---|---|---|---|---|")
for k, a in auth.items():
    rate_s, ips = k.split("@distinct_ips=")
    w(f"| {int(rate_s):,} × {int(ips):,} | {int(rate_s)*10:,} per rep | {a['ips_with_ge5_failures']:,} | {mv(a,'detections',0)} | {mv(a,'lat_auth_p50_ms',0)} / {mv(a,'lat_auth_p99_ms',0)} | {mv(a,'rss_mb_max')} | {a['auth_lost_sum']} |")
w("\nWith 1,000 IPs each IP reaching ≥ 5 failures was detected once (1,000 detections; 1,000/1,000 recall (C)). With 4,000 IPs in round-robin, **0 of 4,000** were detected at 5,000/s (recall 0 (C)). "
  "`bounded_ip()` evicts the oldest IP once 2,048 are tracked (`src/detect.rs:445`), so each IP's counter is reset before its 5th failure. An attacker rotating over more than 2,048 source IPs evades this rule.\n")

w("## 7. Reliability (supplementary driver, 3 reps each, summed) (M)\n")
w("| Case | Input | Clean delivered / expected | Telemetry delivered / expected | Auth delivered / expected | Duplicates (clean/tel/auth) | Unexpected outputs | Crashes | Integrity OK |\n|---|---|---|---|---|---|---|---|---|")
for name, c in relsum.items():
    w(f"| {name} | {c['notes'][:110]} | {c['clean']['delivered']:,}/{c['clean']['expected']:,} | {c['tel']['delivered']:,}/{c['tel']['expected']:,} | {c['auth']['delivered']}/{c['auth']['expected']} | "
      f"{c['clean']['duplicated']:,}/{c['tel']['duplicated']:,}/{c['auth']['duplicated']} | {c['unexpected_clean_keys'] + c['clean_records_without_command_id']} | {c['crashed_runs']}/{c['reps']} | {c['integrity_ok_runs']}/{c['reps']} |")
um, uo = fu["unexpected_clean_events_missing_fields"], fu["unexpected_clean_events_oversized_line"]
rs = relsum["restart_sigkill"]
w(f"""
Findings:
- **Malformed lines:** all 8 garbage kinds (invalid UTF-8, truncated JSON, arrays, `null`, empty lines…) were skipped and counted on stderr (e.g. `{relsum['malformed_lines']['stderr_sample'][1] if len(relsum['malformed_lines']['stderr_sample'])>1 else ''}`). No valid record was lost.
- **Missing / invalid fields:** 8 of 10 invalid kinds were rejected. Two were **accepted into `clean_events.jsonl`** (follow-up identification (M)): {um['by_kind'].get('None',0)} `command` records **without `command_id`** and {um['by_kind'].get('bad-command_schema_v2',0)} records with **`schema_version: 2`**.
- **Duplicates:** byte-identical duplicated raw lines produced duplicated output records 1:1 ({relsum['duplicate_lines']['clean']['duplicated']:,} clean / {relsum['duplicate_lines']['tel']['duplicated']:,} telemetry across 3 reps). There is no content dedup.
- **Oversized line:** a {uo['sample_cmd_len'][0]:,}-character command (line > `MAX_PARTIAL_LINE_BYTES` = 2 MiB) was **accepted and emitted intact**. The 2 MiB cap applies only to unterminated partial lines, and the complete line fit within one 4 MiB read.
- **Partial line:** a half-written line held for 2 s was completed and processed once. No loss, no duplicate.
- **Empty input:** the cleaner idled without errors. `verify-integrity` then **exits 1** (`opening manifest … No such file or directory`), because no manifest is written until there is input.
- **SIGKILL × 3 during a 20,000-command drain, then restart:** 0 lost in all reps; integrity OK. Duplicates differed by rep: {', '.join(f"{r['tally']['command_telemetry']['duplicated']:,}" for r in rel if r['case']=='restart_sigkill')} duplicate telemetry records per rep
  (summed clean/tel/auth duplicates {rs['clean']['duplicated']:,}/{rs['tel']['duplicated']:,}/{rs['auth']['duplicated']}). Delivery is **at-least-once** after a crash: the batch emitted before the offset checkpoint is re-emitted.
- **Large batches:** the 50,000-command backlog (109 MB raw) and 200,000 commands at 20,000/s were processed with 0 loss (§4.2, §4.4).
""")

w("## 8. Scalability summary (C)\n")
w("| Dimension | Level | Throughput | p50 / p99 latency ms | RSS max MB |\n|---|---|---|---|---|")
for n in (100, 500, 1000, 5000, 10000, 50000):
    a = backlog[n]
    w(f"| Backlog size | {n:,} | {mv(a,'drain_throughput_cmd_per_s',0)} cmd/s | {mv(a,'lat_clean_p50_ms',0)} / {mv(a,'lat_clean_p99_ms',0)} (time-to-output) | {mv(a,'rss_mb_max')} |")
for k in ("1", "10", "50", "100"):
    a = scaling[k]
    w(f"| Concurrent sessions | {k} | {mv(a,'achieved_cmd_per_s')} cmd/s | {mv(a,'lat_clean_p50_ms',0)} / {mv(a,'lat_clean_p99_ms',0)} | {mv(a,'rss_mb_max')} |")
for k in ("1000", "5000", "10000", "20000"):
    a = rate[k]
    w(f"| Offered rate | {int(k):,}/s | {mv(a,'achieved_cmd_per_s',0)} cmd/s | {mv(a,'lat_clean_p50_ms',0)} / {mv(a,'lat_clean_p99_ms',0)} | {mv(a,'rss_mb_max')} |")

w("\n## 9. Skipped tests\n")
w("| Test | Reason |\n|---|---|")
for s in SKIPPED:
    w(f"| {s['test']} | {s['reason']} |")
w("\n## 10. Unavailable metrics\n")
w("| Metric | Reason |\n|---|---|")
for s in UNAVAILABLE:
    w(f"| {s['metric']} | {s['reason']} |")
w("\n## 11. Limitations and harness issues\n")
for h in HARNESS_ISSUES:
    w(f"- {h}")
w("- The load generator (Python writer and watcher) ran on the same 12-thread laptop as the cleaner, so at ≥ 10,000 cmd/s the generator competes for CPU. The 20,000/s results are a lower bound for the cleaner.")
w("- CPU frequency was not pinned (`powersave` governor) and the machine was not otherwise idle; several levels show outlier repetitions (wide CIs).")
w("- 3 repetitions give wide 95 % CIs (t = 4.30). The sustained and follow-up checks are single runs.")
w("- Synthetic workloads use a fixed set of 20 benign commands and TEST-NET IPs. Real attacker input distributions (long pipelines, binary payloads) were not represented.")
w("- `/usr/bin/time` and `hyperfine` are not installed. Test wall times come from the bash `time` builtin.\n")

w("## 12. Test execution status\n")
w("| Suite | Passed | Failed | Ignored | Wall time |\n|---|---|---|---|---|")
for k, t in tests.items():
    w(f"| `{k}` | {t['passed']} | {t['failed']} | {t['ignored']} | {t['wall_time']} |")
w("\n| Step | Exit code |\n|---|---|")
for s in steps:
    w(f"| {s['step']} | {s['exit_code']} |")

w("\n## 13. Files\n")
w("""| Path (relative to this directory) | Content |
|---|---|
| `benchmark-results.md` | this report |
| `benchmark-results.json` | machine-readable results (same numbers, provenance-labelled) |
| `commands.log` | exact commands and exit codes |
| `config/` | config overrides used (`run.json`, `warmup_backlog.json`, `batch_probe.json`) |
| `drivers/` | `run_all.sh`, `eval_detections_timing.py`, supplementary `reliability_detection.py`, `followup_checks.py`, `aggregate.py`, `build_report.py` |
| `logs/` | stdout/stderr of every step (cargo tests, pipeline, reliability, trace_drain, follow-ups, batch probe) |
| `raw/environment.json` | hardware/software capture |
| `raw/pipeline/` | per-run CSV/JSON and per-command latency CSVs for every pipeline experiment |
| `raw/warmup/` | discarded warm-up run |
| `raw/eval_detections*.json` | `eval-detections` output and timings |
| `raw/reliability.json`, `raw/detection_live.json`, `raw/trace_drain.json` | supplementary driver outputs |
| `raw/followup_checks.json`, `raw/followup/` | rotation/unexpected-record diagnostics with cleaner logs and manifests |
| `raw/batch_probe/` | batch-probe outputs, `batch_sizes.json`, kept manifests and cleaner logs |
| `raw/aggregate_intermediate.json` | output of `aggregate.py` (backlog grouping superseded by `benchmark-results.json`) |
""")
(RUN / "benchmark-results.md").write_text("\n".join(L) + "\n")
print("wrote", RUN / "benchmark-results.json", RUN / "benchmark-results.md")
