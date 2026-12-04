"""Tails JSONL files and timestamps every complete line with CLOCK_MONOTONIC.

Runs in its own process so the workload writer's GIL never delays it. CLOCK_MONOTONIC
is system-wide on Linux, so its timestamps compare directly with the writer's.

Rotation-safe: the file descriptor stays open across a rename; once the old fd is
drained and the path points at a new inode, the watcher switches to the new file.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import time
from pathlib import Path

KEEP = (
    "command_id", "event_id", "session_id", "session", "rule_id", "event", "src_port",
    "auth_result", "campaign_key", "src_ip", "trace_status", "detection_id", "kind",
    "stream", "predicted_tactic_id", "auth_event_id", "protocol", "dst_ip",
)


class _Tail:
    def __init__(self, label: str, path: Path):
        self.label, self.path = label, path
        self.fd = None
        self.ino = None
        self.buf = b""

    def _open(self):
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return False
        self.fd, self.ino, self.buf = fd, os.fstat(fd).st_ino, b""
        return True

    def poll(self) -> list[bytes]:
        if self.fd is None and not self._open():
            return []
        lines = []
        while True:
            chunk = os.read(self.fd, 1 << 20)
            if not chunk:
                break
            self.buf += chunk
        if b"\n" in self.buf:
            *complete, self.buf = self.buf.split(b"\n")
            lines.extend(complete)
        # Rotated? Switch only after the old fd is fully drained.
        try:
            cur = os.stat(self.path).st_ino
        except FileNotFoundError:
            cur = None
        if cur is not None and cur != self.ino:
            os.close(self.fd)
            self.fd = None
            lines.extend(self.poll())
        return lines


def _run(files: dict[str, str], out_path: str, stop, ready, poll_s: float):
    tails = [_Tail(k, Path(v)) for k, v in files.items()]
    with open(out_path, "w") as out:
        ready.set()
        draining_since = None
        while True:
            got = 0
            for t in tails:
                lines = t.poll()
                if not lines:
                    continue
                now = time.monotonic()
                for raw in lines:
                    if not raw.strip():
                        continue
                    got += 1
                    rec = {"t": now, "f": t.label}
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            for k in KEEP:
                                if k in obj:
                                    rec[k] = obj[k]
                        else:
                            rec["nonobj"] = True
                    except ValueError:
                        rec["unparsed"] = raw[:200].decode("utf-8", "replace")
                    out.write(json.dumps(rec, separators=(",", ":")) + "\n")
                out.flush()
            if stop.is_set():
                # One more full pass after stop so nothing written just before is missed.
                if draining_since is None:
                    draining_since = time.monotonic()
                elif got == 0:
                    break
            if got == 0:
                time.sleep(poll_s)
        out.flush()


class Watcher:
    def __init__(self, files: dict[str, Path], out_path: Path, poll_s: float = 0.001):
        self.out_path = out_path
        ctx = mp.get_context("fork")
        self.stop_ev, self.ready = ctx.Event(), ctx.Event()
        self.proc = ctx.Process(
            target=_run,
            args=({k: str(v) for k, v in files.items()}, str(out_path), self.stop_ev, self.ready, poll_s),
            daemon=True,
        )

    def start(self):
        self.proc.start()
        self.ready.wait(10)
        return self

    def stop(self) -> list[dict]:
        self.stop_ev.set()
        self.proc.join(30)
        recs = []
        with open(self.out_path) as f:
            for line in f:
                recs.append(json.loads(line))
        return recs
