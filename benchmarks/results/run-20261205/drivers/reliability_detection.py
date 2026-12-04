"""run-20261205 driver: reliability and live detection-latency cases for the real
`blackspider cleaner`. NEW for this run (the existing harness has `failures` /
`detection` config sections but no runner for them); it only reuses the existing
harness plumbing (runners.common, workloads.synthetic, collectors, analysis.stats).

Nothing is executed except the release `blackspider cleaner` / `verify-integrity`
binaries reading synthetic files in a scratch dir. All IPs are RFC 5737 TEST-NET
(plus 10.x used by the existing auth_flood workload), hostnames RFC 2606.

Usage (from benchmarks/):  .venv/bin/python <this file> <out_dir> [reps]
"""

from __future__ import annotations

import json
import os
import random
import signal
import sys
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(BENCH))

from analysis.stats import describe  # noqa: E402
from collectors.procstat import Sampler, summarize  # noqa: E402
from runners.common import Agent, cleanup, fresh_dirs, log, read_jsonl, verify_integrity, write_json  # noqa: E402
from runners.pipeline import READY, sessions_schedule  # noqa: E402
from workloads import synthetic as S  # noqa: E402

OUT_FILES = ("clean_events", "command_telemetry", "auth_events", "detections", "clean_syscalls")


# ------------------------------------------------------------------ helpers

def valid_lines(tag: str, n_cmds: int, sessions: int, rng: random.Random):
    rate = 50.0
    sched = sessions_schedule(tag, sessions, rate, n_cmds / (sessions * rate), 16, rng)
    exp = {"cmd": set(), "end": set(), "auth": set()}
    for _, _, _, key in sched:
        if key:
            exp[key[0]].add(key[1])
    by_file: dict[str, list[bytes]] = {"events.jsonl": [], "syscalls.jsonl": [], "auth.jsonl": []}
    for _, f, line, _ in sched:
        by_file[f].append(line.encode())
    return by_file, exp


def write_bytes(logs: Path, name: str, lines: list[bytes], trailing_newline=True):
    data = b"\n".join(lines) + (b"\n" if trailing_newline else b"")
    with open(logs / name, "ab") as f:
        f.write(data)


def tally(out: Path, exp: dict) -> dict:
    recs = {k: read_jsonl(out / f"{k}.jsonl") for k in OUT_FILES}

    def counts(name, key):
        c: dict = {}
        unkeyed = 0
        for r in recs[name]:
            k = r.get(key)
            if k is None:
                unkeyed += 1
            else:
                c[k] = c.get(k, 0) + 1
        return c, unkeyed

    ce, ce_un = counts("clean_events", "command_id")
    ct, ct_un = counts("command_telemetry", "command_id")
    ae, ae_un = counts("auth_events", "event_id")
    return {
        "clean_events": {"expected": len(exp["cmd"]), "delivered": len(exp["cmd"] & set(ce)), "lost": len(exp["cmd"] - set(ce)),
                         "duplicated": sum(v - 1 for k, v in ce.items() if k in exp["cmd"] and v > 1),
                         "unexpected_keys": len(set(ce) - exp["cmd"]), "records_without_command_id": ce_un, "total_records": len(recs["clean_events"])},
        "command_telemetry": {"expected": len(exp["end"]), "delivered": len(exp["end"] & set(ct)), "lost": len(exp["end"] - set(ct)),
                              "duplicated": sum(v - 1 for k, v in ct.items() if k in exp["end"] and v > 1),
                              "unexpected_keys": len(set(ct) - exp["end"]), "total_records": len(recs["command_telemetry"])},
        "auth_events": {"expected": len(exp["auth"]), "delivered": len(exp["auth"] & set(ae)), "lost": len(exp["auth"] - set(ae)),
                        "duplicated": sum(v - 1 for k, v in ae.items() if k in exp["auth"] and v > 1),
                        "unexpected_keys": len(set(ae) - exp["auth"]), "records_without_event_id": ae_un, "total_records": len(recs["auth_events"])},
        "clean_syscalls_records": len(recs["clean_syscalls"]),
        "detections": len(recs["detections"]),
        "detection_rule_ids": sorted({r.get("rule_id") for r in recs["detections"] if r.get("rule_id")}),
    }


def complete(t: dict) -> bool:
    return all(t[k]["lost"] == 0 for k in ("clean_events", "command_telemetry", "auth_events"))


def run_cleaner(base: Path, logs: Path, out: Path, exp: dict, timeout: float, fixed_wait: float | None = None,
                mid_hook=None) -> dict:
    agent = Agent("cleaner", logs, out, base).start()
    t_ready = agent.wait_stdout(READY, 30)
    sampler = Sampler(lambda: [agent.pid], 0.1).start()
    t0 = time.monotonic()
    if mid_hook:
        mid_hook(agent)
    if fixed_wait is not None:
        time.sleep(fixed_wait)
    else:
        while time.monotonic() - t0 < timeout and agent.alive():
            if complete(tally(out, exp)):
                break
            time.sleep(0.25)
        time.sleep(1.2)  # two more 500 ms cleaner polls to catch late duplicates
    crashed = not agent.alive()
    samples = sampler.stop()
    rc = agent.stop()
    err = agent.stderr()
    return {"ready_ms": (t_ready - agent.t_start) * 1000 if t_ready else None, "crashed_before_stop": crashed,
            "exit_code_after_stop": rc, "elapsed_s": time.monotonic() - t0, "resources": summarize(samples),
            "stderr_lines": len(err.splitlines()), "stderr_head": [ln[:240] for ln in err.splitlines()[:8]],
            "stderr_tail": [ln[:240] for ln in err.splitlines()[-4:]]}


def case(name: str, rep: int, build, timeout=60.0, fixed_wait=None, mid_hook=None) -> dict:
    base, logs, out = fresh_dirs(f"rel-{name}-r{rep}")
    exp, notes = build(logs)
    run = run_cleaner(base, logs, out, exp, timeout, fixed_wait, mid_hook)
    t = tally(out, exp)
    integ = verify_integrity(out, logs)
    res = {"case": name, "rep": rep, "notes": notes, "run": run, "tally": t, "integrity_ok": integ["ok"],
           "integrity_exit": integ["exit_code"], "raw_input_bytes": sum((logs / f).stat().st_size for f in ("events.jsonl", "syscalls.jsonl", "auth.jsonl"))}
    cleanup(base)
    ce, ct, ae = t["clean_events"], t["command_telemetry"], t["auth_events"]
    log(f"{name} r{rep}: clean {ce['delivered']}/{ce['expected']} dup={ce['duplicated']} unexp={ce['unexpected_keys']} | tel {ct['delivered']}/{ct['expected']} dup={ct['duplicated']} | "
        f"auth {ae['delivered']}/{ae['expected']} dup={ae['duplicated']} | crashed={run['crashed_before_stop']} integrity={integ['ok']} stderr_lines={run['stderr_lines']}")
    return res


# ------------------------------------------------------------------ reliability cases

GARBAGE = [b"not json at all", b'{"schema_version":1,"event":"command","cmd":"trunc', b"[1,2,3]", b"null",
           b"\xff\xfe\xfa invalid utf8 \x00", b"", b'{"schema_version":1}', b'{"schema_version":1,"event":123}']


def b_empty(logs):
    return {"cmd": set(), "end": set(), "auth": set()}, "three empty raw files; cleaner run for a fixed 3 s"


def b_malformed(seed):
    def build(logs):
        by_file, exp = valid_lines("mal", 1000, 20, random.Random(seed))
        injected = 0
        for f, lines in by_file.items():
            mixed = []
            for i, ln in enumerate(lines):
                mixed.append(ln)
                if i % 10 == 9:
                    mixed.append(GARBAGE[injected % len(GARBAGE)])
                    injected += 1
            write_bytes(logs, f, mixed)
        return exp, f"~1000 valid commands; {injected} garbage lines ({len(GARBAGE)} kinds incl. invalid UTF-8, truncated JSON, empty line) after every 10th line in all 3 files"
    return build


MISSING_KINDS = ["command_no_command_id", "command_no_cmd", "command_no_session", "command_no_ts", "command_schema_v2",
                 "event_unknown_type", "command_end_no_command_id", "auth_no_event_id", "auth_no_auth_result", "trace_no_command_id"]


def b_missing(seed):
    def build(logs):
        by_file, exp = valid_lines("mis", 500, 10, random.Random(seed))
        now = time.time()
        bad = {"events.jsonl": [], "syscalls.jsonl": [], "auth.jsonl": []}
        for kind in MISSING_KINDS:
            for i in range(20):
                sid, cid = f"badsess-{kind}-{i}", f"bad-{kind}-{i}"
                base = {"schema_version": 1, "ts": S.rfc3339(now), "session": sid, "src_ip": "192.0.2.200", "src_port": 1,
                        "event": "command", "command_id": cid, "cmd": f"echo marker-{kind}", "cwd": "/home/deploy"}
                if kind.startswith("command_") and kind != "command_end_no_command_id":
                    field = {"command_no_command_id": "command_id", "command_no_cmd": "cmd", "command_no_session": "session",
                             "command_no_ts": "ts"}.get(kind)
                    if field:
                        base.pop(field)
                    if kind == "command_schema_v2":
                        base["schema_version"] = 2
                    bad["events.jsonl"].append(S.dumps(base).encode())
                elif kind == "event_unknown_type":
                    base["event"] = "frobnicate"
                    bad["events.jsonl"].append(S.dumps(base).encode())
                elif kind == "command_end_no_command_id":
                    rec = json.loads(S.command_end(sid, "192.0.2.200", 1, cid, now, now + 0.01, 0, status="empty"))
                    rec.pop("command_id")
                    bad["events.jsonl"].append(S.dumps(rec).encode())
                elif kind.startswith("auth_"):
                    rec = json.loads(S.auth(f"bad-{kind}-{i}", "192.0.2.201", 2, "deploy", "failed", now))
                    rec.pop("event_id" if kind == "auth_no_event_id" else "auth_result")
                    bad["auth.jsonl"].append(S.dumps(rec).encode())
                elif kind == "trace_no_command_id":
                    env = json.loads(S.trace_envelope(sid, cid, ["1 0.0 getuid() = 0"], now)[0])
                    env.pop("command_id")
                    bad["syscalls.jsonl"].append(S.dumps(env).encode())
        for f in by_file:
            write_bytes(logs, f, bad[f] + by_file[f])  # invalid records first, valid after
        return exp, f"500 valid commands preceded by 20 records each of {len(MISSING_KINDS)} missing/invalid-field kinds: {MISSING_KINDS}"
    return build


def b_duplicates(seed):
    def build(logs):
        by_file, exp = valid_lines("dup", 500, 10, random.Random(seed))
        for f, lines in by_file.items():
            write_bytes(logs, f, [ln for ln in lines for _ in (0, 1)])
        return exp, "500 commands; every raw line in all 3 files written twice consecutively (byte-identical)"
    return build


def b_oversized(seed, nbytes=3_000_000):
    def build(logs):
        by_file, exp = valid_lines("big", 500, 10, random.Random(seed))
        big = S.command("bigsess", "192.0.2.250", 3, "big-cmd-0", "echo " + "A" * nbytes, time.time()).encode()
        write_bytes(logs, "events.jsonl", [big] + by_file["events.jsonl"])
        write_bytes(logs, "syscalls.jsonl", by_file["syscalls.jsonl"])
        write_bytes(logs, "auth.jsonl", by_file["auth.jsonl"])
        return exp, f"one {len(big)}-byte command line (> MAX_PARTIAL_LINE_BYTES 2 MiB) first in events.jsonl, then 500 valid commands"
    return build


def partial_line_case(seed, rep):
    """A half-written line sits at EOF while the cleaner runs, then is completed."""
    holder = {}

    def build(logs):
        by_file, exp = valid_lines("par", 200, 5, random.Random(seed))
        for f in ("syscalls.jsonl", "auth.jsonl"):
            write_bytes(logs, f, by_file[f])
        ev = by_file["events.jsonl"]
        target = next(i for i, ln in enumerate(ev) if b'"event":"command"' in ln)
        target = max(i for i, ln in enumerate(ev) if b'"event":"command"' in ln)  # last command line
        write_bytes(logs, "events.jsonl", ev[:target])
        with open(logs / "events.jsonl", "ab") as fh:
            fh.write(ev[target][: len(ev[target]) // 2])
        holder.update(logs=logs, rest_first=ev[target][len(ev[target]) // 2:], rest=ev[target + 1:])
        return exp, "200 commands; the last `command` line is half-written (no newline) for 2 s while the cleaner runs, then completed"

    def hook(agent):
        time.sleep(2.0)
        with open(holder["logs"] / "events.jsonl", "ab") as fh:
            fh.write(holder["rest_first"] + b"\n" + b"\n".join(holder["rest"]) + b"\n")
    return case("partial_line", rep, build, mid_hook=hook)


def restart_case(seed, rep, n_cmds=20000, kills=3):
    """SIGKILL the cleaner `kills` times mid-drain, restart it each time, then let it finish."""
    base, logs, out = fresh_dirs(f"rel-restart-r{rep}")
    by_file, exp = valid_lines("rst", n_cmds, 100, random.Random(seed))
    for f, lines in by_file.items():
        write_bytes(logs, f, lines)
    progress = []
    for k in range(kills):
        a = Agent("cleaner", logs, out, base).start()
        a.wait_stdout(READY, 30)
        time.sleep(0.6 + 0.2 * k)
        a.kill(signal.SIGKILL)
        a.stop()
        t = tally(out, exp)
        progress.append({"kill": k + 1, "telemetry_delivered": t["command_telemetry"]["delivered"],
                         "telemetry_duplicated": t["command_telemetry"]["duplicated"], "clean_duplicated": t["clean_events"]["duplicated"]})
    run = run_cleaner(base, logs, out, exp, 120)
    t = tally(out, exp)
    integ = verify_integrity(out, logs)
    cleanup(base)
    log(f"restart r{rep}: after {kills} SIGKILLs progress={[p['telemetry_delivered'] for p in progress]} final tel {t['command_telemetry']['delivered']}/{t['command_telemetry']['expected']} "
        f"dup clean={t['clean_events']['duplicated']} tel={t['command_telemetry']['duplicated']} auth={t['auth_events']['duplicated']} integrity={integ['ok']}")
    return {"case": "restart_sigkill", "rep": rep, "notes": f"{n_cmds} preloaded commands; cleaner SIGKILLed {kills}x mid-drain (0.6/0.8/1.0 s after ready), restarted, then drained",
            "kill_progress": progress, "run": run, "tally": t, "integrity_ok": integ["ok"], "integrity_exit": integ["exit_code"]}


# ------------------------------------------------------------------ live detection latency

def detection_trials(rep: int, per_kind: int = 5) -> dict:
    """Labeled synthetic trials written live; ground truth = the injected scenario label."""
    base, logs, out = fresh_dirs(f"det-r{rep}")
    agent = Agent("cleaner", logs, out, base).start()
    agent.wait_stdout(READY, 30)
    sampler = Sampler(lambda: [agent.pid], 0.1).start()
    w = S.RawWriter(logs)
    trials = []
    seen_offset = 0
    seen: list[dict] = []

    def poll_detections():
        nonlocal seen_offset
        p = out / "detections.jsonl"
        if not p.exists():
            return
        with open(p, "rb") as f:
            f.seek(seen_offset)
            data = f.read()
        cut = data.rfind(b"\n")
        if cut < 0:
            return
        seen_offset += cut + 1
        now = time.monotonic()
        for ln in data[: cut + 1].splitlines():
            if ln.strip():
                r = json.loads(ln)
                seen.append({"t": now, "rule_id": r.get("rule_id"), "src_ip": r.get("src_ip"), "session_id": r.get("session_id"),
                             "confidence": r.get("confidence"), "campaign_key": r.get("campaign_key")})

    def wait_for(match, t_trigger, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            poll_detections()
            hits = [d for d in seen if match(d)]
            if hits:
                return (hits[0]["t"] - t_trigger) * 1000, hits
            time.sleep(0.002)
        return None, []

    idx = 0
    for k in range(per_kind):
        for kind in ("BS-AUTH-001", "BS-AUTH-002", "BS-AUTH-003", "BS-DISC-001", "benign_session", "benign_single_fail"):
            idx += 1
            now = time.time()
            ip = S.test_net_ip(300 + rep * 100 + idx)
            sid = f"det-r{rep}-{idx}"
            if kind == "BS-AUTH-001":
                for j in range(5):
                    w.write("auth.jsonl", S.auth(f"{sid}-a{j}", ip, 44000, "deploy", "failed", now + j * 4, invalid=False))
                w.write("auth.jsonl", S.auth(f"{sid}-a5", ip, 44000, "deploy", "success", now + 21, session_id=sid))
            elif kind == "BS-AUTH-002":
                for j, u in enumerate(("deploy", "root", "www-data", "postgres")):
                    w.write("auth.jsonl", S.auth(f"{sid}-a{j}", ip, 44000, u, "failed", now + j * 4, invalid=False))
            elif kind == "BS-AUTH-003":
                for j, u in enumerate(("alice", "bob123", "support01", "hr_admin", "testacc")):
                    w.write("auth.jsonl", S.auth(f"{sid}-a{j}", ip, 44000, u, "failed", now + j * 2, invalid=True))
            elif kind == "BS-DISC-001":
                w.write("events.jsonl", S.session_start(sid, ip, 44000, now))
                for j, c in enumerate(("uname -a", "id", "ps aux", "ss -tlnp")):
                    w.write("events.jsonl", S.command(sid, ip, 44000, f"{sid}-c{j}", c, now + j * 3))
            elif kind == "benign_session":
                w.write("events.jsonl", S.session_start(sid, ip, 44000, now))
                for j, c in enumerate(("ls -la", "pwd", "git status", "df -h")):
                    w.write("events.jsonl", S.command(sid, ip, 44000, f"{sid}-c{j}", c, now + j * 3))
            else:
                w.write("auth.jsonl", S.auth(f"{sid}-a0", ip, 44000, "deploy", "failed", now, invalid=False))
            t_trigger = time.monotonic()
            if kind.startswith("BS-"):
                lat, hits = wait_for(lambda d, ip=ip, sid=sid: d["src_ip"] == ip or d["session_id"] == sid, t_trigger)
                trials.append({"kind": kind, "expected_rule": kind, "src_ip": ip, "latency_ms": lat,
                               "rules_fired": sorted({h["rule_id"] for h in hits}), "detected_expected": any(h["rule_id"] == kind for h in hits),
                               "confidence": max((h["confidence"] for h in hits if h["rule_id"] == kind), default=None)})
            else:
                time.sleep(1.5)  # three cleaner polls
                poll_detections()
                hits = [d for d in seen if d["src_ip"] == ip or d["session_id"] == sid]
                trials.append({"kind": kind, "expected_rule": None, "src_ip": ip, "latency_ms": None,
                               "rules_fired": sorted({h["rule_id"] for h in hits}), "detected_expected": None, "confidence": None})
            time.sleep(0.6)
    time.sleep(1.2)
    poll_detections()
    samples = sampler.stop()
    agent.stop()
    w.close()
    cleanup(base)
    pos = [t for t in trials if t["expected_rule"]]
    neg = [t for t in trials if not t["expected_rule"]]
    tp = sum(1 for t in pos if t["detected_expected"])
    fn = len(pos) - tp
    fp_trials = sum(1 for t in neg if t["rules_fired"])
    extra_rules_on_pos = sum(1 for t in pos if set(t["rules_fired"]) - {t["expected_rule"]})
    lat = [t["latency_ms"] for t in pos if t["latency_ms"] is not None and t["detected_expected"]]
    d = describe(lat)
    log(f"detection r{rep}: TP={tp} FN={fn} FP-trials={fp_trials}/{len(neg)} extra-rule-trials={extra_rules_on_pos} latency p50={d.get('p50')} p95={d.get('p95')} max={d.get('max')}")
    return {"rep": rep, "trials": trials, "tp": tp, "fn": fn, "negative_trials": len(neg), "negative_trials_with_detection": fp_trials,
            "positive_trials_with_unexpected_extra_rule": extra_rules_on_pos, "latency_ms": d, "resources": summarize(samples),
            "all_detections_seen": len(seen)}


def trace_drain(rep: int, trace_lines: int, n_cmds: int = 5000, sessions: int = 50, timeout: float = 300.0) -> dict:
    """Corrects the existing trace_size experiment, which stops timing when command_telemetry
    is complete (before syscall traces are drained). Here: time until every expected
    command_id appears in clean_syscalls.jsonl."""
    base, logs, out = fresh_dirs(f"trd{trace_lines}-r{rep}")
    rng = random.Random(7000 + rep)
    sched = sessions_schedule(f"trd{trace_lines}r{rep}", sessions, 50.0, n_cmds / (sessions * 50.0), trace_lines, rng)
    exp_ids = {x[3][1] for x in sched if x[3] and x[3][0] == "end"}
    by_file: dict[str, list[bytes]] = {"events.jsonl": [], "syscalls.jsonl": [], "auth.jsonl": []}
    for _, f, line, _ in sched:
        by_file[f].append(line.encode())
    for f, lines in by_file.items():
        write_bytes(logs, f, lines)
    raw = {f: (logs / f).stat().st_size for f in by_file}
    agent = Agent("cleaner", logs, out, base).start()
    t_ready = agent.wait_stdout(READY, 30)
    sampler = Sampler(lambda: [agent.pid], 0.25).start()
    p = out / "clean_syscalls.jsonl"
    got: set = set()
    off = 0
    t_done = None
    while time.monotonic() - t_ready < timeout and agent.alive():
        if p.exists():
            with open(p, "rb") as fh:
                fh.seek(off)
                data = fh.read()
            cut = data.rfind(b"\n")
            if cut >= 0:
                off += cut + 1
                for ln in data[: cut + 1].splitlines():
                    try:
                        got.add(json.loads(ln).get("command_id"))
                    except ValueError:
                        pass
        if exp_ids <= got:
            t_done = time.monotonic()
            break
        time.sleep(0.05)
    samples = sampler.stop()
    agent.stop()
    cleanup(base)
    drain = (t_done - t_ready) if t_done else None
    res = {"rep": rep, "trace_lines": trace_lines, "commands": len(exp_ids), "raw_bytes": raw, "traces_delivered": len(exp_ids & got),
           "traces_lost_at_timeout": len(exp_ids - got), "trace_drain_s_from_ready": drain,
           "syscalls_mb_per_s": raw["syscalls.jsonl"] / 1e6 / drain if drain else None,
           "cmd_per_s_incl_traces": len(exp_ids) / drain if drain else None, "resources": summarize(samples)}
    log(f"trace_drain lines={trace_lines} r{rep}: syscalls={raw['syscalls.jsonl']/1e6:.1f}MB drain={drain}s -> {res['syscalls_mb_per_s']} MB/s, "
        f"{res['cmd_per_s_incl_traces']} cmd/s delivered={res['traces_delivered']}/{len(exp_ids)}")
    return res


def main():
    if len(sys.argv) > 3 and sys.argv[3] == "trace_drain":
        out_dir, reps = Path(sys.argv[1]), int(sys.argv[2])
        rows = []
        for tl in (16, 160, 1600):
            for rep in range(reps):
                rows.append(trace_drain(rep, tl))
                write_json(out_dir / "trace_drain.json", rows)
        return
    out_dir = Path(sys.argv[1])
    reps = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    out_dir.mkdir(parents=True, exist_ok=True)
    seed = 20261205
    results = {"reliability": [], "detection": []}
    # warm-up (discarded): one small drain so binaries/page cache are hot
    case("warmup", 0, b_duplicates(seed - 1))
    for rep in range(reps):
        s = seed + rep
        results["reliability"].append(case("empty_input", rep, b_empty, fixed_wait=3.0))
        results["reliability"].append(case("malformed_lines", rep, b_malformed(s)))
        results["reliability"].append(case("missing_fields", rep, b_missing(s)))
        results["reliability"].append(case("duplicate_lines", rep, b_duplicates(s)))
        results["reliability"].append(case("oversized_line", rep, b_oversized(s)))
        results["reliability"].append(partial_line_case(s, rep))
        results["reliability"].append(restart_case(s, rep))
        write_json(out_dir / "reliability.json", results["reliability"])
    for rep in range(reps):
        results["detection"].append(detection_trials(rep))
        write_json(out_dir / "detection_live.json", results["detection"])


if __name__ == "__main__":
    main()
