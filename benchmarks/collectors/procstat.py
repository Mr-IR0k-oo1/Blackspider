"""Samples CPU, memory, process count and disk I/O of a process tree from /proc.

Stdlib only (no psutil). CPU% is per-core percent (200 = two full cores).

Tree CPU = root utime+stime+cutime+cstime (cutime/cstime include children the
root has already reaped, e.g. per-command strace/bash) + utime+stime of live
descendants. Disk I/O comes from /proc/<pid>/io (read_bytes/write_bytes = block
layer; rchar/wchar = all read()/write() bytes incl. page cache). Children's I/O
is only counted while they are alive, so short-lived per-command processes are
undercounted for I/O; this is recorded as a limitation in the report.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")


def _stat(pid: int) -> list[str] | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # comm may contain spaces/parens: split after the last ')'.
    rparen = raw.rfind(")")
    return [raw[: raw.find("(")].strip(), raw[raw.find("(") + 1 : rparen]] + raw[rparen + 2 :].split()


def _children_map() -> dict[int, list[int]]:
    kids: dict[int, list[int]] = {}
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        st = _stat(int(entry.name))
        if st is None:
            continue
        ppid = int(st[3])
        kids.setdefault(ppid, []).append(int(entry.name))
    return kids


def descendants(root: int, kids: dict[int, list[int]] | None = None) -> list[int]:
    kids = kids if kids is not None else _children_map()
    out, stack = [], [root]
    while stack:
        p = stack.pop()
        out.append(p)
        stack.extend(kids.get(p, []))
    return out


def _io(pid: int) -> dict[str, int]:
    vals = {}
    try:
        for line in Path(f"/proc/{pid}/io").read_text().splitlines():
            k, v = line.split(":")
            vals[k] = int(v)
    except OSError:
        pass
    return vals


def _status_kb(pid: int, key: str) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(key + ":"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def snapshot(roots: list[int], include_children: bool = True) -> dict:
    """One point-in-time reading summed over `roots` (and their descendants)."""
    kids = _children_map() if include_children else {}
    pids: list[int] = []
    for r in roots:
        pids.extend(descendants(r, kids) if include_children else [r])
    ticks = 0
    rss_kb = 0
    hwm_kb = 0
    threads = 0
    io = {"read_bytes": 0, "write_bytes": 0, "rchar": 0, "wchar": 0}
    alive = 0
    root_set = set(roots)
    for pid in pids:
        st = _stat(pid)
        if st is None:
            continue
        alive += 1
        # fields (0-based after our split): [pid, comm, state, ppid, ...]; utime=13, stime=14, cutime=15, cstime=16
        ticks += int(st[13]) + int(st[14])
        if pid in root_set:
            ticks += int(st[15]) + int(st[16])
        threads += int(st[19])
        rss_kb += int(st[23]) * PAGE // 1024
        hwm_kb += _status_kb(pid, "VmHWM")
        for k, v in _io(pid).items():
            if k in io:
                io[k] += v
    return {"cpu_ticks": ticks, "rss_kb": rss_kb, "hwm_kb_sum": hwm_kb, "procs": alive, "threads": threads, **io}


class Sampler:
    """Background thread sampling a set of root pids every `interval` seconds."""

    def __init__(self, roots_fn, interval: float = 0.25, include_children: bool = True):
        self.roots_fn = roots_fn  # callable -> list[int], re-evaluated each sample
        self.interval = interval
        self.include_children = include_children
        self.samples: list[dict] = []
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._max_ticks_seen: dict[int, int] = {}

    def start(self):
        self.t0 = time.monotonic()
        self._t.start()
        return self

    def _loop(self):
        prev = None
        while not self._stop.is_set():
            now = time.monotonic()
            roots = [p for p in self.roots_fn() if p]
            snap = snapshot(roots, self.include_children) if roots else None
            if snap is not None:
                cpu_pct = None
                if prev is not None and now > prev[0]:
                    d = snap["cpu_ticks"] - prev[1]["cpu_ticks"]
                    # Ticks can go backwards when a non-root descendant exits
                    # before being counted in cutime; clamp so it never reports < 0.
                    cpu_pct = max(0.0, d / CLK_TCK / (now - prev[0]) * 100.0)
                self.samples.append({"t": round(now - self.t0, 4), "cpu_pct": cpu_pct, **snap})
                prev = (now, snap)
            self._stop.wait(self.interval)

    def stop(self) -> list[dict]:
        self._stop.set()
        self._t.join(timeout=5)
        return self.samples


def summarize(samples: list[dict]) -> dict:
    cpu = [s["cpu_pct"] for s in samples if s.get("cpu_pct") is not None]
    rss = [s["rss_kb"] for s in samples]
    if not samples:
        return {"samples": 0}
    first, last = samples[0], samples[-1]
    dur = max(last["t"] - first["t"], 1e-9)
    return {
        "samples": len(samples),
        "cpu_pct_mean": sum(cpu) / len(cpu) if cpu else None,
        "cpu_pct_max": max(cpu) if cpu else None,
        "cpu_seconds_total": (last["cpu_ticks"] - first["cpu_ticks"]) / CLK_TCK,
        "rss_kb_mean": sum(rss) / len(rss),
        "rss_kb_max": max(rss),
        "rss_kb_first": rss[0],
        "rss_kb_last": rss[-1],
        "procs_max": max(s["procs"] for s in samples),
        "threads_max": max(s["threads"] for s in samples),
        "disk_write_bytes": last["write_bytes"] - first["write_bytes"],
        "disk_read_bytes": last["read_bytes"] - first["read_bytes"],
        "wchar_bytes": last["wchar"] - first["wchar"],
        "rchar_bytes": last["rchar"] - first["rchar"],
        "wchar_bytes_per_s": (last["wchar"] - first["wchar"]) / dur,
    }
