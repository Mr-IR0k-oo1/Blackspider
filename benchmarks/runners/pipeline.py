"""Agent pipeline benchmarks: the real `blackspider cleaner` fed synthetic raw logs.

What is measured is BlackSpider's own processing path: raw honeypot JSONL ->
tail -> parse -> correlate (auth/command/trace/network) -> rules -> sealed append
to agent_output/ (the PHANTOM hand-off boundary). The SSH/sshd layer is excluded
(offline mode chosen by the user); real fake-shell/strace capture is in shell.py.

Experiments (python -m runners.pipeline --exp <name>[,<name>...]):
  null_harness  harness-only latency (writer -> file -> watcher), no BlackSpider
  scaling       1..100 concurrent sessions at a fixed per-session command rate
  rate_sweep    fixed sessions, offered command rate swept to saturation
  backlog       pre-written backlog drained from cold start (max throughput)
  trace_size    backlog drain vs per-command strace volume
  auth_flood    failed-login flood, below/above the 2048 tracked-IP cap
  sustained     long run with session churn: memory growth, degradation, loss
"""

from __future__ import annotations

import argparse
import json
import os
import random
import time
from pathlib import Path

from runners.common import (RAW, Agent, cleanup, fresh_dirs, load_config, log, output_files,
                            require_binaries, verify_integrity, write_csv, write_json)
from analysis.stats import describe
from collectors.procstat import Sampler, summarize
from collectors.watcher import Watcher
from workloads import synthetic as S

READY = "[+] Command Cleaner Running"


# ----------------------------------------------------------------- schedules

def sessions_schedule(run_tag: str, n_sessions: int, rate_per_session: float, duration_s: float,
                      trace_lines: int, rng: random.Random, ip_offset: int = 0,
                      lifetime_s: float | None = None):
    """[(t_off, file, line, key)] for n concurrent sessions issuing commands at a rate.

    With lifetime_s, each slot ends its session after lifetime_s and starts a new one
    (session churn). Keys: ("cmd", cid) at the pre-exec `command` line, ("end", cid)
    at `command_end`, ("auth", event_id) at the successful login."""
    sched = []
    base_epoch = time.time()
    sess_counter = 0
    for slot in range(n_sessions):
        t = rng.uniform(0, 1.0 / rate_per_session) if rate_per_session > 0 else 0.0
        while t < duration_s:
            end_t = min(duration_s, t + lifetime_s) if lifetime_s else duration_s
            sid = f"{run_tag}-s{sess_counter}"
            ip = S.test_net_ip(ip_offset + sess_counter)
            port = 20000 + (sess_counter % 40000)
            sess_counter += 1
            ev_id = f"auth-{sid}"
            ep = base_epoch + t
            sched.append((t, "auth.jsonl", S.auth(ev_id, ip, port, "deploy", "success", ep), ("auth", ev_id)))
            sched.append((t + 1e-6, "events.jsonl", S.session_start(sid, ip, port, ep), None))
            k = 0
            tc = t + 0.001
            while tc < end_t:
                cid = f"{sid}-c{k:05d}"
                cmd = S.PERF_COMMANDS[rng.randrange(len(S.PERF_COMMANDS))]
                ep = base_epoch + tc
                sched.append((tc, "events.jsonl", S.command(sid, ip, port, cid, cmd, ep), ("cmd", cid)))
                env, nb = S.trace_envelope(sid, cid, S.trace_lines(cmd, ep, 1000 + k, trace_lines), ep + 0.005)
                sched.append((tc + 0.005, "syscalls.jsonl", env, None))
                sched.append((tc + 0.005 + 1e-6, "events.jsonl", S.command_end(sid, ip, port, cid, ep, ep + 0.005, nb), ("end", cid)))
                k += 1
                gap = 1.0 / rate_per_session
                tc += gap * rng.uniform(0.9, 1.1)
            te = end_t
            sched.append((te, "events.jsonl", S.session_end(sid, ip, port, k, base_epoch + te), None))
            sched.append((te + 1e-6, "auth.jsonl", S.auth(f"disc-{sid}", ip, port, "deploy", "disconnected", base_epoch + te), None))
            t = end_t + 0.01 if lifetime_s else duration_s
    sched.sort(key=lambda x: x[0])
    return sched


def auth_flood_schedule(run_tag, rate, duration_s, distinct_ips):
    sched = []
    n = int(rate * duration_s)
    base_epoch = time.time()
    for i in range(n):
        t = i / rate
        ip = f"10.{(i % distinct_ips) // 65536 % 256}.{(i % distinct_ips) // 256 % 256}.{(i % distinct_ips) % 256}"
        ev = f"af-{run_tag}-{i}"
        sched.append((t, "auth.jsonl", S.auth(ev, ip, 30000 + i % 30000, "deploy", "failed", base_epoch + t, invalid=False), ("auth", ev)))
    return sched


# ----------------------------------------------------------------- engine

class Progress:
    """Incrementally reads the watcher's output file to know when the drain is done."""

    def __init__(self, path: Path):
        self.path, self.off, self.seen = path, 0, {}

    def update(self):
        try:
            with open(self.path) as f:
                f.seek(self.off)
                data = f.read()
        except FileNotFoundError:
            return
        cut = data.rfind("\n")
        if cut < 0:
            return
        self.off += len(data[: cut + 1].encode())
        for line in data[: cut + 1].splitlines():
            r = json.loads(line)
            key = r.get("command_id") or r.get("event_id")
            if key:
                self.seen.setdefault(r["f"], set()).add(key)


def write_schedule(writer: S.RawWriter, sched, writes: dict, lags: list, t0: float, stop_at: float | None = None):
    i, n = 0, len(sched)
    while i < n:
        now = time.monotonic() - t0
        if sched[i][0] > now:
            time.sleep(min(sched[i][0] - now, 0.0005))
            continue
        j = i
        while j < n and sched[j][0] <= now and j - i < 20000:
            j += 1
        # Preserve cross-file order: coalesce consecutive same-file runs only.
        k = i
        while k < j:
            fname = sched[k][1]
            m = k
            while m < j and sched[m][1] == fname:
                m += 1
            writer.write(fname, [x[2] for x in sched[k:m]])
            tw = time.monotonic()
            for x in sched[k:m]:
                if x[3] is not None:
                    writes[x[3]] = tw
                    lags.append(tw - (t0 + x[0]))
            k = m
        i = j


def run_cleaner_workload(tag: str, sched, cfg: dict, preload: bool = False, env_overrides: dict | None = None,
                         keep_samples: bool = False, verify: bool = True) -> dict:
    base, logs, out = fresh_dirs(tag)
    files = {k: v for k, v in output_files(out).items() if k in ("clean_events", "command_telemetry", "auth_events", "detections")}
    watch_path = base / "watch.jsonl"
    writes: dict = {}
    lags: list = []
    expected_cmd = {x[3][1] for x in sched if x[3] and x[3][0] == "cmd"}
    expected_end = {x[3][1] for x in sched if x[3] and x[3][0] == "end"}
    expected_auth = {x[3][1] for x in sched if x[3] and x[3][0] == "auth"}

    writer = S.RawWriter(logs)
    if preload:
        write_schedule(writer, [(0.0, *x[1:]) for x in sched], writes, lags, time.monotonic())
    raw_bytes = sum(os.path.getsize(logs / f) for f in ("events.jsonl", "syscalls.jsonl", "auth.jsonl"))

    watcher = Watcher(files, watch_path, cfg["watcher_poll_s"]).start()
    agent = Agent("cleaner", logs, out, base, env_overrides).start()
    t_ready = agent.wait_stdout(READY, 30)
    sampler = Sampler(lambda: [agent.pid], cfg["sampler_interval_s"]).start()
    startup_ms = (t_ready - agent.t_start) * 1000 if t_ready else None

    t0 = time.monotonic()
    if not preload:
        write_schedule(writer, sched, writes, lags, t0)
    t_write_done = time.monotonic()

    prog = Progress(watch_path)
    deadline = time.monotonic() + cfg["drain_timeout_s"]
    while time.monotonic() < deadline and agent.alive():
        prog.update()
        if (expected_cmd <= prog.seen.get("clean_events", set())
                and expected_end <= prog.seen.get("command_telemetry", set())
                and expected_auth <= prog.seen.get("auth_events", set())):
            break
        time.sleep(0.05)
    t_drained = time.monotonic()
    time.sleep(0.6)  # one more cleaner poll: catches late duplicates
    samples = sampler.stop()
    crashed = not agent.alive()
    agent.stop()
    recs = watcher.stop()
    writer.close()
    integ = verify_integrity(out, logs) if verify else {"ok": None, "skipped": True}

    res = analyze(recs, writes, expected_cmd, expected_end, expected_auth)
    res.update({
        "tag": tag, "preload": preload, "raw_input_bytes": raw_bytes,
        "startup_ms": startup_ms, "crashed": crashed, "cleaner_stderr_tail": agent.stderr()[-1500:],
        "write_phase_s": t_write_done - t0, "drain_wait_s": t_drained - t_write_done,
        "writer_lag": describe([x * 1000 for x in lags]) if lags else None,
        "resources": summarize(samples), "integrity_ok": integ["ok"],
        "output_bytes": sum(p.stat().st_size for p in out.iterdir() if p.is_file()),
        "detections_seen": sum(1 for r in recs if r["f"] == "detections"),
    })
    if preload:
        last = res.get("_last_seen_tel")
        res["drain_s"] = (last - agent.t_start) if last else None
        res["drain_from_ready_s"] = (last - t_ready) if last and t_ready else None
        n = len(expected_end)
        res["drain_throughput_cmd_per_s"] = n / res["drain_from_ready_s"] if res.get("drain_from_ready_s") else None
        res["drain_throughput_raw_mb_per_s"] = raw_bytes / 1e6 / res["drain_from_ready_s"] if res.get("drain_from_ready_s") else None
    else:
        first_w = min(writes.values()) if writes else t0
        last = res.get("_last_seen_tel")
        span = (last - first_w) if last else None
        res["achieved_cmd_per_s"] = len(res["_tel_lat"]) / span if span else None
        res["offered_cmd_per_s"] = len(expected_end) / max(t_write_done - first_w, 1e-9)
        last_w = max((v for k, v in writes.items() if k[0] == "end"), default=None)
        res["delivery_lag_after_last_write_s"] = (last - last_w) if last and last_w else None
    if keep_samples:
        res["_samples"] = samples
    cleanup(base)
    return res


def analyze(recs, writes, expected_cmd, expected_end, expected_auth) -> dict:
    seen: dict[str, dict[str, list[float]]] = {}
    for r in recs:
        key = r.get("command_id") if r["f"] in ("clean_events", "command_telemetry") else r.get("event_id")
        if key is None:
            continue
        seen.setdefault(r["f"], {}).setdefault(key, []).append(r["t"])
    ce, ct, ae = seen.get("clean_events", {}), seen.get("command_telemetry", {}), seen.get("auth_events", {})
    clean_lat = [(min(ce[c]) - writes[("cmd", c)]) * 1000 for c in expected_cmd if c in ce and ("cmd", c) in writes]
    tel_lat = [(min(ct[c]) - writes[("end", c)]) * 1000 for c in expected_end if c in ct and ("end", c) in writes]
    auth_lat = [(min(ae[a]) - writes[("auth", a)]) * 1000 for a in expected_auth if a in ae and ("auth", a) in writes]
    last_tel = max((min(ct[c]) for c in expected_end if c in ct), default=None)
    unexpected_clean = len(set(ce) - expected_cmd)
    return {
        "commands_expected": len(expected_cmd),
        "clean_events_delivered": len(expected_cmd & set(ce)),
        "clean_events_lost": len(expected_cmd - set(ce)),
        "clean_events_duplicated": sum(len(ce[c]) - 1 for c in ce if len(ce[c]) > 1),
        "clean_events_unexpected": unexpected_clean,
        "telemetry_expected": len(expected_end),
        "telemetry_delivered": len(expected_end & set(ct)),
        "telemetry_lost": len(expected_end - set(ct)),
        "telemetry_duplicated": sum(len(ct[c]) - 1 for c in ct if len(ct[c]) > 1),
        "auth_expected": len(expected_auth),
        "auth_delivered": len(expected_auth & set(ae)),
        "auth_lost": len(expected_auth - set(ae)),
        "auth_duplicated": sum(len(ae[a]) - 1 for a in ae if a in expected_auth and len(ae[a]) > 1),
        "latency_capture_to_clean_ms": describe(clean_lat),
        "latency_lifecycle_ms": describe(tel_lat),
        "latency_auth_ms": describe(auth_lat),
        "_clean_lat": clean_lat, "_tel_lat": tel_lat, "_auth_lat": auth_lat,
        "_last_seen_tel": last_tel,
    }


def _strip(res: dict) -> dict:
    return {k: v for k, v in res.items() if not k.startswith("_")}


def _row(exp, level_name, level, rep, res, warmup=False) -> dict:
    lc, lt, la = res["latency_capture_to_clean_ms"], res["latency_lifecycle_ms"], res["latency_auth_ms"]
    rs = res["resources"]
    return {
        "experiment": exp, level_name: level, "rep": rep, "warmup": warmup,
        "commands": res["commands_expected"], "auth_events": res["auth_expected"],
        "offered_cmd_per_s": res.get("offered_cmd_per_s"), "achieved_cmd_per_s": res.get("achieved_cmd_per_s"),
        "delivery_lag_after_last_write_s": res.get("delivery_lag_after_last_write_s"),
        "drain_throughput_cmd_per_s": res.get("drain_throughput_cmd_per_s"),
        "drain_throughput_raw_mb_per_s": res.get("drain_throughput_raw_mb_per_s"),
        "clean_lost": res["clean_events_lost"], "clean_dup": res["clean_events_duplicated"],
        "tel_lost": res["telemetry_lost"], "tel_dup": res["telemetry_duplicated"],
        "auth_lost": res["auth_lost"], "auth_dup": res["auth_duplicated"],
        "lat_clean_mean_ms": lc.get("mean"), "lat_clean_p50_ms": lc.get("p50"), "lat_clean_p95_ms": lc.get("p95"), "lat_clean_p99_ms": lc.get("p99"), "lat_clean_max_ms": lc.get("max"),
        "lat_tel_mean_ms": lt.get("mean"), "lat_tel_p50_ms": lt.get("p50"), "lat_tel_p95_ms": lt.get("p95"), "lat_tel_p99_ms": lt.get("p99"),
        "lat_auth_p50_ms": la.get("p50"), "lat_auth_p95_ms": la.get("p95"), "lat_auth_p99_ms": la.get("p99"),
        "cpu_pct_mean": rs.get("cpu_pct_mean"), "cpu_pct_max": rs.get("cpu_pct_max"), "cpu_s": rs.get("cpu_seconds_total"),
        "rss_mb_mean": rs["rss_kb_mean"] / 1024 if rs.get("rss_kb_mean") else None,
        "rss_mb_max": rs["rss_kb_max"] / 1024 if rs.get("rss_kb_max") else None,
        "disk_write_mb": rs.get("disk_write_bytes", 0) / 1e6, "wchar_mb": rs.get("wchar_bytes", 0) / 1e6,
        "threads_max": rs.get("threads_max"), "procs_max": rs.get("procs_max"),
        "writer_lag_p99_ms": (res.get("writer_lag") or {}).get("p99"),
        "startup_ms": res.get("startup_ms"), "crashed": res["crashed"], "integrity_ok": res["integrity_ok"],
        "detections": res["detections_seen"], "raw_input_mb": res["raw_input_bytes"] / 1e6,
    }


# ----------------------------------------------------------------- experiments

def exp_null_harness(cfg, outdir):
    """Harness-only latency: writer appends to a file, watcher timestamps it. No BlackSpider.
    This is the measurement floor to subtract mentally from every latency below."""
    p = cfg["pipeline"]["null_harness"]
    rows = []
    for rep in range(cfg["repetitions"]):
        base, logs, out = fresh_dirs("null")
        target = out / "clean_events.jsonl"
        w = Watcher({"clean_events": target}, base / "w.jsonl", cfg["watcher_poll_s"]).start()
        fd = os.open(target, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        writes = {}
        t0 = time.monotonic()
        for i in range(p["lines"]):
            due = t0 + i / p["rate_per_s"]
            while time.monotonic() < due:
                time.sleep(0.0002)
            os.write(fd, (json.dumps({"command_id": f"n{i}"}) + "\n").encode())
            writes[f"n{i}"] = time.monotonic()
        os.close(fd)
        time.sleep(0.2)
        recs = w.stop()
        lat = [(r["t"] - writes[r["command_id"]]) * 1000 for r in recs if r.get("command_id") in writes]
        d = describe(lat)
        rows.append({"experiment": "null_harness", "rep": rep, "lines": p["lines"], "observed": len(lat), **{f"lat_{k}_ms" if k != "n" else "n": v for k, v in d.items()}})
        write_csv(outdir / f"null_harness_rep{rep}_latencies.csv", [{"latency_ms": x} for x in lat])
        cleanup(base)
        log(f"null_harness rep{rep}: p50={d['p50']:.3f}ms p99={d['p99']:.3f}ms n={d['n']}")
    return rows


def exp_scaling(cfg, outdir):
    p = cfg["pipeline"]["scaling"]
    rng = random.Random(cfg["seed"])
    rows = []
    for w in range(cfg["warmup_runs"]):
        res = run_cleaner_workload("warm", sessions_schedule("warm", 10, p["rate_per_session"], 5, p["trace_lines"], rng), cfg)
        rows.append(_row("scaling", "sessions", 10, w, res, warmup=True))
    for lvl in p["session_levels"]:
        for rep in range(cfg["repetitions"]):
            tag = f"sc{lvl}r{rep}"
            sched = sessions_schedule(tag, lvl, p["rate_per_session"], p["duration_s"], p["trace_lines"], rng, ip_offset=lvl * 7)
            res = run_cleaner_workload(tag, sched, cfg)
            rows.append(_row("scaling", "sessions", lvl, rep, res))
            write_csv(outdir / f"scaling_s{lvl}_rep{rep}_latencies.csv",
                      [{"kind": "capture_to_clean", "latency_ms": x} for x in res["_clean_lat"]]
                      + [{"kind": "lifecycle", "latency_ms": x} for x in res["_tel_lat"]]
                      + [{"kind": "auth", "latency_ms": x} for x in res["_auth_lat"]])
            write_json(outdir / f"scaling_s{lvl}_rep{rep}.json", _strip(res))
            r = rows[-1]
            log(f"scaling sessions={lvl} rep{rep}: {r['commands']} cmds, achieved={r['achieved_cmd_per_s']:.1f}/s "
                f"p50={r['lat_clean_p50_ms']:.1f} p95={r['lat_clean_p95_ms']:.1f} p99={r['lat_clean_p99_ms']:.1f}ms "
                f"lost={r['clean_lost']}/{r['tel_lost']} dup={r['clean_dup']} cpu={r['cpu_pct_mean']:.1f}% rss={r['rss_mb_max']:.1f}MB")
    return rows


def exp_rate_sweep(cfg, outdir):
    p = cfg["pipeline"]["rate_sweep"]
    rng = random.Random(cfg["seed"] + 1)
    rows = []
    for rate in p["total_rates"]:
        for rep in range(cfg["repetitions"]):
            tag = f"rs{rate}r{rep}"
            sched = sessions_schedule(tag, p["sessions"], rate / p["sessions"], p["duration_s"], p["trace_lines"], rng)
            res = run_cleaner_workload(tag, sched, cfg)
            row = _row("rate_sweep", "target_rate", rate, rep, res)
            rows.append(row)
            write_csv(outdir / f"rate_sweep_r{rate}_rep{rep}_latencies.csv", [{"kind": "capture_to_clean", "latency_ms": x} for x in res["_clean_lat"]])
            log(f"rate_sweep target={rate}/s rep{rep}: offered={row['offered_cmd_per_s']:.0f}/s achieved={row['achieved_cmd_per_s'] or 0:.0f}/s "
                f"p50={row['lat_clean_p50_ms']} p99={row['lat_clean_p99_ms']} lost={row['clean_lost']}/{row['tel_lost']} cpu={row['cpu_pct_mean']}")
    return rows


def exp_backlog(cfg, outdir):
    p = cfg["pipeline"]["backlog"]
    rng = random.Random(cfg["seed"] + 2)
    rows = []
    for size in p["sizes"]:
        rate_per_session = 50.0
        dur = size / (p["sessions"] * rate_per_session)
        for rep in range(cfg["repetitions"]):
            tag = f"bl{size}r{rep}"
            sched = sessions_schedule(tag, p["sessions"], rate_per_session, dur, p["trace_lines"], rng)
            res = run_cleaner_workload(tag, sched, cfg, preload=True)
            row = _row("backlog", "backlog_commands", res["telemetry_expected"], rep, res)
            row["drain_s"] = res.get("drain_from_ready_s")
            rows.append(row)
            log(f"backlog {res['telemetry_expected']} cmds rep{rep}: drain={row['drain_s']}s -> {row['drain_throughput_cmd_per_s']} cmd/s "
                f"({row['drain_throughput_raw_mb_per_s']} MB/s raw) rss_max={row['rss_mb_max']:.1f}MB lost={row['clean_lost']}/{row['tel_lost']} dup={row['clean_dup']}/{row['tel_dup']}")
    return rows


def exp_trace_size(cfg, outdir):
    p = cfg["pipeline"]["trace_size"]
    rng = random.Random(cfg["seed"] + 3)
    rows = []
    for tl in p["trace_lines"]:
        dur = p["commands"] / (p["sessions"] * 50.0)
        for rep in range(cfg["repetitions"]):
            tag = f"ts{tl}r{rep}"
            sched = sessions_schedule(tag, p["sessions"], 50.0, dur, tl, rng)
            res = run_cleaner_workload(tag, sched, cfg, preload=True)
            row = _row("trace_size", "trace_lines", tl, rep, res)
            row["drain_s"] = res.get("drain_from_ready_s")
            rows.append(row)
            log(f"trace_size lines={tl} rep{rep}: raw={row['raw_input_mb']:.1f}MB drain={row['drain_s']}s "
                f"{row['drain_throughput_cmd_per_s']} cmd/s {row['drain_throughput_raw_mb_per_s']} MB/s lost={row['tel_lost']}")
    return rows


def exp_auth_flood(cfg, outdir):
    p = cfg["pipeline"]["auth_flood"]
    rows = []
    ip_levels = p["distinct_ips"] if isinstance(p["distinct_ips"], list) else [1000, p["distinct_ips"]]
    for ips in ip_levels:
        for rate in p["rates"]:
            for rep in range(cfg["repetitions"]):
                tag = f"af{rate}i{ips}r{rep}"
                sched = auth_flood_schedule(tag, rate, p["duration_s"], ips)
                res = run_cleaner_workload(tag, sched, cfg)
                row = _row("auth_flood", "auth_rate", rate, rep, res)
                n = len(sched)
                per_ip = [n // ips + (1 if i < n % ips else 0) for i in range(min(ips, n))]
                row.update({"distinct_ips": ips, "ips_with_ge5_failures": sum(1 for c in per_ip if c >= 5),
                            "achieved_auth_per_s": (res["auth_delivered"] / ((max(res["_auth_lat"]) / 1000 if res["_auth_lat"] else 0) + p["duration_s"]))})
                rows.append(row)
                log(f"auth_flood rate={rate}/s ips={ips} rep{rep}: delivered={res['auth_delivered']}/{n} p50={row['lat_auth_p50_ms']} p99={row['lat_auth_p99_ms']} "
                    f"detections={row['detections']} (IPs with >=5 fails: {row['ips_with_ge5_failures']}) rss={row['rss_mb_max']:.1f}MB")
    return rows


def exp_sustained(cfg, outdir):
    p = cfg["pipeline"]["sustained"]
    rng = random.Random(cfg["seed"] + 4)
    sched = sessions_schedule("sus", p["concurrent_sessions"], p["rate_per_session"], p["duration_s"], p["trace_lines"], rng,
                              lifetime_s=p["session_lifetime_s"])
    # Background failed-login noise from a rotating set of IPs (grows detector IP state).
    base_epoch = time.time()
    n_fail = int(p["auth_fail_per_s"] * p["duration_s"])
    for i in range(n_fail):
        t = i / p["auth_fail_per_s"]
        ip = f"10.9.{(i // 7) // 256 % 256}.{(i // 7) % 256}"
        sched.append((t, "auth.jsonl", S.auth(f"susf-{i}", ip, 40000 + i % 20000, "root", "failed", base_epoch + t, invalid=False), ("auth", f"susf-{i}")))
    sched.sort(key=lambda x: x[0])
    log(f"sustained: {sum(1 for x in sched if x[3] and x[3][0]=='end')} commands over {p['duration_s']}s")
    res = run_cleaner_workload("sustained", sched, cfg, keep_samples=True)
    samples = res.pop("_samples")
    write_csv(outdir / "sustained_resource_samples.csv",
              [{"t_s": s["t"], "cpu_pct": s["cpu_pct"], "rss_kb": s["rss_kb"], "threads": s["threads"],
                "write_bytes": s["write_bytes"], "wchar": s["wchar"]} for s in samples])
    # Memory growth: least-squares slope of RSS over the second half of the run.
    half = [s for s in samples if s["t"] >= p["duration_s"] / 2]
    slope = _slope([s["t"] for s in half], [s["rss_kb"] for s in half]) if len(half) > 2 else None
    first_half = [s for s in samples if s["t"] < p["duration_s"] / 2]
    res["rss_slope_kb_per_min_second_half"] = slope * 60 if slope is not None else None
    res["rss_slope_kb_per_min_first_half"] = (_slope([s["t"] for s in first_half], [s["rss_kb"] for s in first_half]) or 0) * 60 if len(first_half) > 2 else None
    write_csv(outdir / "sustained_latencies.csv", [{"kind": "capture_to_clean", "latency_ms": x} for x in res["_clean_lat"]])
    write_json(outdir / "sustained.json", _strip(res))
    row = _row("sustained", "duration_s", p["duration_s"], 0, res)
    row["rss_slope_kb_per_min_second_half"] = res["rss_slope_kb_per_min_second_half"]
    row["rss_slope_kb_per_min_first_half"] = res["rss_slope_kb_per_min_first_half"]
    log(f"sustained: lost={row['clean_lost']}/{row['tel_lost']}/{row['auth_lost']} dup={row['clean_dup']} p99={row['lat_clean_p99_ms']} "
        f"rss first={res['resources'].get('rss_kb_first')}KB last={res['resources'].get('rss_kb_last')}KB slope2={row['rss_slope_kb_per_min_second_half']}KB/min crashed={row['crashed']}")
    return [row]


def _slope(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den if den else None


EXPERIMENTS = {
    "null_harness": exp_null_harness, "scaling": exp_scaling, "rate_sweep": exp_rate_sweep,
    "backlog": exp_backlog, "trace_size": exp_trace_size, "auth_flood": exp_auth_flood, "sustained": exp_sustained,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", default=",".join(EXPERIMENTS))
    args = ap.parse_args()
    require_binaries()
    cfg = load_config()
    outdir = RAW / "pipeline"
    outdir.mkdir(parents=True, exist_ok=True)
    for name in args.exp.split(","):
        log(f"=== pipeline/{name}")
        rows = EXPERIMENTS[name](cfg, outdir)
        write_csv(outdir / f"{name}.csv", rows)
        write_json(outdir / f"{name}.json", {"config": cfg["pipeline"].get(name, cfg["pipeline"].get(name)), "repetitions": cfg["repetitions"], "rows": rows})


if __name__ == "__main__":
    main()
