"""Real command-capture benchmarks: the actual `fake-shell` binary + `strace -f`.

The SSH transport is excluded (offline mode). Each "session" is a real fake-shell
process in interactive mode reading commands from a pipe, exactly as sshd would
start it, with SSH_CONNECTION set so it records a TEST-NET source address.

SAFETY: only commands in config shell.allowlist are ever executed. They are
read-only, run in a throwaway sandbox cwd/HOME/TMPDIR, and `ps aux`/`uptime` are
answered by BlackSpider's in-process persona simulator (never executed).

Experiments (python -m runners.shell --exp overhead,concurrency):
  overhead     per-command wall time: plain `bash -c` vs `fake-shell -c` (sensor overhead)
  concurrency  1..100 concurrent interactive sessions, with a live cleaner on the same logs
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import threading
import time
from pathlib import Path

from runners.common import (BIN, RAW, Agent, cleanup, fresh_dirs, load_config, log, output_files,
                            read_jsonl, require_binaries, write_csv, write_json)
from analysis.stats import describe
from collectors.procstat import Sampler, snapshot, summarize
from collectors.watcher import Watcher


def _check_allowlist(cfg):
    """Executed commands must be single read-only programs: no shell metacharacters,
    and the program must be in a fixed read-only set."""
    read_only_programs = {"whoami", "id", "uname", "hostname", "pwd", "ls", "cat", "date", "echo", "true", "ps", "uptime", "df", "w"}
    for c in cfg["shell"]["allowlist"]:
        if any(ch in c for ch in "|;&<>`$(){}\n\\*?"):
            raise SystemExit(f"refusing allowlist entry {c!r}: shell metacharacter")
        if c.split()[0] not in read_only_programs:
            raise SystemExit(f"refusing allowlist entry {c!r}: {c.split()[0]!r} is not a known read-only program")
        if c.split()[0] == "cat" and not all(a.startswith("/etc/") for a in c.split()[1:]):
            raise SystemExit(f"refusing allowlist entry {c!r}: cat only of /etc files")


def sandbox_env(base: Path, logs: Path, port: int) -> tuple[dict, Path]:
    home = base / "home"
    tmp = base / "tmp"
    home.mkdir(exist_ok=True)
    tmp.mkdir(exist_ok=True)
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(home), "USER": "deploy", "LOGNAME": "deploy", "TMPDIR": str(tmp),
        "LANG": "C.UTF-8", "BLACKSPIDER_LOG_DIR": str(logs),
        "SSH_CONNECTION": f"198.51.100.{port % 250 + 1} {port} 127.0.0.1 22",
    }
    return env, home


def exp_overhead(cfg, outdir):
    reps = cfg["shell"]["overhead"]["repetitions_per_command"]
    rows, raw = [], []
    base, logs, _ = fresh_dirs("shell-ovh")
    env, home = sandbox_env(base, logs, 30000)
    cmds = cfg["shell"]["allowlist"]
    # Warm-up: page cache for bash/strace/fake-shell.
    for c in cmds:
        subprocess.run(["/bin/bash", "-c", c], cwd=home, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([str(BIN / "fake-shell"), "-c", c], cwd=home, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for rep in range(reps):
        order = cmds[:]
        random.Random(rep).shuffle(order)  # interleave to spread drift across commands
        for c in order:
            for mode, argv in (("bash", ["/bin/bash", "-c", c]), ("fake-shell", [str(BIN / "fake-shell"), "-c", c])):
                t0 = time.monotonic()
                p = subprocess.run(argv, cwd=home, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                dt = (time.monotonic() - t0) * 1000
                raw.append({"command": c, "mode": mode, "rep": rep, "wall_ms": dt, "exit_code": p.returncode})
    ev = [e for e in read_jsonl(logs / "events.jsonl") if e.get("event") == "command_end"]
    by_cmd: dict[str, list] = {}
    cmd_text = {e["command_id"]: e["cmd"] for e in read_jsonl(logs / "events.jsonl") if e.get("event") == "command"}
    for e in ev:
        by_cmd.setdefault(cmd_text.get(e["command_id"], "?"), []).append(e)
    for c in cmds:
        b = describe([r["wall_ms"] for r in raw if r["command"] == c and r["mode"] == "bash"])
        f = describe([r["wall_ms"] for r in raw if r["command"] == c and r["mode"] == "fake-shell"])
        ends = by_cmd.get(c, [])
        statuses = sorted({e["trace_status"] for e in ends})
        rows.append({
            "command": c, "reps": reps,
            "bash_p50_ms": b["p50"], "bash_p95_ms": b["p95"],
            "fakeshell_p50_ms": f["p50"], "fakeshell_p95_ms": f["p95"],
            "overhead_p50_ms": f["p50"] - b["p50"], "overhead_ratio_p50": f["p50"] / b["p50"] if b["p50"] else None,
            "trace_status": "|".join(statuses),
            "trace_bytes_p50": describe([e["trace_bytes"] for e in ends]).get("p50"),
            "lifecycle_records": len(ends),
            "fakeshell_nonzero_exits": sum(1 for r in raw if r["command"] == c and r["mode"] == "fake-shell" and r["exit_code"] != 0),
        })
        log(f"overhead {c!r}: bash p50={b['p50']:.2f}ms fake-shell p50={f['p50']:.2f}ms (+{f['p50']-b['p50']:.2f}ms) trace={statuses}")
    write_csv(outdir / "overhead_raw.csv", raw)
    cleanup(base)
    return rows


class SessionDriver(threading.Thread):
    def __init__(self, idx, port, env, cwd, commands, think, rng_seed, start_barrier):
        super().__init__(daemon=True)
        self.idx, self.port, self.env, self.cwd = idx, port, env, cwd
        self.commands, self.think = commands, think
        self.rng = random.Random(rng_seed)
        self.barrier = start_barrier
        self.sent: list[float] = []
        self.t_spawn = self.t_close = self.t_exit = None
        self.proc = None
        self.error = None

    def spawn(self):
        self.t_spawn = time.monotonic()
        self.proc = subprocess.Popen([str(BIN / "fake-shell")], cwd=self.cwd, env=self.env, stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def run(self):
        try:
            self.barrier.wait()
            time.sleep(self.rng.uniform(0, self.think))  # de-synchronise sessions
            for c in self.commands:
                self.proc.stdin.write((c + "\n").encode())
                self.proc.stdin.flush()
                self.sent.append(time.monotonic())
                time.sleep(self.think * self.rng.uniform(0.8, 1.2))
            self.t_close = time.monotonic()
            self.proc.stdin.close()
            self.proc.wait(60)
            self.t_exit = time.monotonic()
        except Exception as e:  # noqa: BLE001 - recorded as a failure
            self.error = repr(e)


def run_concurrency_level(cfg, n, rep, outdir):
    p = cfg["shell"]["concurrency"]
    rng = random.Random(cfg["seed"] + n * 100 + rep)
    base, logs, out = fresh_dirs(f"shell-c{n}")
    files = {"raw_events": logs / "events.jsonl"}
    files.update({k: v for k, v in output_files(out).items() if k in ("clean_events", "command_telemetry")})
    watcher = Watcher(files, base / "watch.jsonl", cfg["watcher_poll_s"]).start()
    agent = Agent("cleaner", logs, out, base).start()
    agent.wait_stdout("[+] Command Cleaner Running", 30)
    allow = cfg["shell"]["allowlist"]
    barrier = threading.Barrier(n + 1)
    drivers = []
    for i in range(n):
        port = 40000 + i
        sb = base / f"sb{i}"
        sb.mkdir()
        env, home = sandbox_env(sb, logs, port)
        cmds = [allow[rng.randrange(len(allow))] for _ in range(p["commands_per_session"])]
        drivers.append(SessionDriver(i, port, env, home, cmds, p["think_time_s"], rng.random(), barrier))
    for d in drivers:
        d.spawn()
    time.sleep(0.5)  # let every shell reach its read loop: idle memory per session
    idle = snapshot([d.proc.pid for d in drivers], include_children=True)
    shell_sampler = Sampler(lambda: [d.proc.pid for d in drivers if d.proc.poll() is None], cfg["sampler_interval_s"]).start()
    agent_sampler = Sampler(lambda: [agent.pid], cfg["sampler_interval_s"]).start()
    for d in drivers:
        d.start()
    t_cmd_start = time.monotonic()
    barrier.wait()
    for d in drivers:
        d.join(p["commands_per_session"] * p["think_time_s"] * 3 + 120)
    t_cmd_end = time.monotonic()
    # Wait for the cleaner to publish everything, bounded.
    deadline = time.monotonic() + 15
    expected = sum(len(d.sent) for d in drivers)
    while time.monotonic() < deadline:
        n_tel = sum(1 for _ in open(out / "command_telemetry.jsonl")) if (out / "command_telemetry.jsonl").exists() else 0
        if n_tel >= expected:
            break
        time.sleep(0.1)
    time.sleep(0.6)
    sh_samples = shell_sampler.stop()
    ag_samples = agent_sampler.stop()
    agent.stop()
    recs = watcher.stop()
    for d in drivers:
        if d.proc.poll() is None:
            d.proc.kill()

    # ---- join: per port, the k-th `command` event is the k-th command sent.
    raw_by_port: dict[int, list] = {}
    for r in recs:
        if r["f"] == "raw_events":
            raw_by_port.setdefault(r.get("src_port"), []).append(r)
    first_seen: dict[tuple, float] = {}
    for r in recs:
        if r["f"] in ("clean_events", "command_telemetry") and r.get("command_id"):
            first_seen.setdefault((r["f"], r["command_id"]), r["t"])
    raw_events = read_jsonl(logs / "events.jsonl")
    ends = {e["command_id"]: e for e in raw_events if e.get("event") == "command_end"}
    lat = {"session_create": [], "capture": [], "complete": [], "e2e_clean": [], "e2e_telemetry": [], "session_end": [], "process_exit": []}
    sent_total = captured = completed = e2e = e2e_tel = failures = 0
    statuses: dict[str, int] = {}
    for d in drivers:
        evs = sorted(raw_by_port.get(d.port, []), key=lambda r: r["t"])
        starts = [r for r in evs if r.get("event") == "session_start"]
        cmds = [r for r in evs if r.get("event") == "command"]
        cend = {r["command_id"]: r for r in evs if r.get("event") == "command_end"}
        sends = [r for r in evs if r.get("event") == "session_end"]
        if starts:
            lat["session_create"].append((starts[0]["t"] - d.t_spawn) * 1000)
        if sends and d.t_close:
            lat["session_end"].append((sends[0]["t"] - d.t_close) * 1000)
        if d.t_exit and d.t_close:
            lat["process_exit"].append((d.t_exit - d.t_close) * 1000)
        sent_total += len(d.sent)
        for k, t_send in enumerate(d.sent):
            if k >= len(cmds):
                continue
            captured += 1
            cid = cmds[k]["command_id"]
            lat["capture"].append((cmds[k]["t"] - t_send) * 1000)
            if cid in cend:
                completed += 1
                lat["complete"].append((cend[cid]["t"] - t_send) * 1000)
                e = ends.get(cid, {})
                statuses[e.get("trace_status", "?")] = statuses.get(e.get("trace_status", "?"), 0) + 1
                if e.get("trace_status") in ("failed", "strace_unavailable") or (e.get("exit_code") not in (0, None)):
                    failures += 1
            if ("clean_events", cid) in first_seen:
                e2e += 1
                lat["e2e_clean"].append((first_seen[("clean_events", cid)] - t_send) * 1000)
            if ("command_telemetry", cid) in first_seen:
                e2e_tel += 1
                lat["e2e_telemetry"].append((first_seen[("command_telemetry", cid)] - t_send) * 1000)
    shs, ags = summarize(sh_samples), summarize(ag_samples)
    span = t_cmd_end - t_cmd_start
    row = {
        "experiment": "shell_concurrency", "sessions": n, "rep": rep,
        "commands_sent": sent_total, "commands_captured": captured, "commands_completed": completed,
        "commands_delivered_clean": e2e, "commands_delivered_telemetry": e2e_tel,
        "capture_loss": sent_total - captured, "delivery_loss": sent_total - e2e_tel,
        "command_failures": failures, "trace_status_counts": json.dumps(statuses, sort_keys=True),
        "driver_errors": sum(1 for d in drivers if d.error),
        "throughput_cmd_per_s": completed / span if span else None,
        "sessions_started": sum(1 for d in drivers if raw_by_port.get(d.port)),
        "idle_rss_mb_total": idle["rss_kb"] / 1024, "idle_rss_kb_per_session": idle["rss_kb"] / n,
        "shell_tree_cpu_pct_mean": shs.get("cpu_pct_mean"), "shell_tree_cpu_pct_max": shs.get("cpu_pct_max"),
        "shell_tree_rss_mb_max": (shs.get("rss_kb_max") or 0) / 1024, "shell_tree_procs_max": shs.get("procs_max"),
        "agent_cpu_pct_mean": ags.get("cpu_pct_mean"), "agent_rss_mb_max": (ags.get("rss_kb_max") or 0) / 1024,
        "raw_events_bytes": (logs / "events.jsonl").stat().st_size, "raw_syscalls_bytes": (logs / "syscalls.jsonl").stat().st_size,
    }
    for k, v in lat.items():
        d = describe(v)
        for s in ("mean", "p50", "p95", "p99", "max"):
            row[f"{k}_{s}_ms"] = d.get(s)
    write_csv(outdir / f"concurrency_s{n}_rep{rep}_latencies.csv", [{"kind": k, "latency_ms": x} for k, v in lat.items() for x in v])
    write_csv(outdir / f"concurrency_s{n}_rep{rep}_samples.csv", [{"t": s["t"], "cpu_pct": s["cpu_pct"], "rss_kb": s["rss_kb"], "procs": s["procs"]} for s in sh_samples])
    cleanup(base)
    return row


def exp_concurrency(cfg, outdir):
    rows = []
    for w in range(cfg["warmup_runs"]):
        r = run_concurrency_level(cfg, 5, w, outdir)
        r["warmup"] = True
        rows.append(r)
    for n in cfg["shell"]["concurrency"]["session_levels"]:
        for rep in range(cfg["repetitions"]):
            r = run_concurrency_level(cfg, n, rep, outdir)
            r["warmup"] = False
            rows.append(r)
            log(f"concurrency sessions={n} rep{rep}: sent={r['commands_sent']} captured={r['commands_captured']} completed={r['commands_completed']} "
                f"delivered={r['commands_delivered_telemetry']} fail={r['command_failures']} capture p50={r['capture_p50_ms']:.2f}ms "
                f"complete p50={r['complete_p50_ms']:.1f} p95={r['complete_p95_ms']:.1f}ms e2e p95={r['e2e_telemetry_p95_ms']} "
                f"idle/session={r['idle_rss_kb_per_session']:.0f}KB procs_max={r['shell_tree_procs_max']}")
    return rows


EXPERIMENTS = {"overhead": exp_overhead, "concurrency": exp_concurrency}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", default=",".join(EXPERIMENTS))
    args = ap.parse_args()
    require_binaries()
    cfg = load_config()
    _check_allowlist(cfg)
    outdir = RAW / "shell"
    outdir.mkdir(parents=True, exist_ok=True)
    for name in args.exp.split(","):
        log(f"=== shell/{name}")
        rows = EXPERIMENTS[name](cfg, outdir)
        write_csv(outdir / f"{name}.csv", rows)
        write_json(outdir / f"{name}.json", {"config": cfg["shell"], "rows": rows})


if __name__ == "__main__":
    main()
