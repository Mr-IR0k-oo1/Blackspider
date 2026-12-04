"""Synthetic raw honeypot records in BlackSpider's on-disk schema (schema_version 1).

These are the exact formats `fake-shell` writes to events.jsonl / syscalls.jsonl
and `auth-logger` writes to auth.jsonl (see src/events.rs, src/auth.rs). They are
written to files and parsed by the real `blackspider cleaner`; NOTHING here is
executed. All addresses are RFC 5737 TEST-NET, all hostnames RFC 2606.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import random

UTC = _dt.timezone.utc

# Benign, high-frequency command mix used for throughput workloads (text only).
PERF_COMMANDS = [
    "ls -la", "pwd", "whoami", "id", "uname -a", "cat /etc/os-release", "ps aux",
    "uptime", "df -h", "free -m", "cd /var/www/northstar-web/current", "git status",
    "tail -n 20 /var/log/nginx/error.log", "systemctl status nginx", "echo ok",
    "cat NOTES.txt", "ls -la /var/log/northstar", "date", "hostname", "w",
]

# A realistic strace -f -ttt shape (pid, epoch.usec, call) for a short command.
_TRACE_TEMPLATE = [
    '{pid} {ts} execve("/bin/bash", ["/bin/bash", "-c", {cmd}], 0x7ffd5c1e3a40 /* 18 vars */) = 0',
    '{pid} {ts} brk(NULL) = 0x55d4c7a2e000',
    '{pid} {ts} openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3',
    '{pid} {ts} openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libtinfo.so.6", O_RDONLY|O_CLOEXEC) = 3',
    '{pid} {ts} read(3, "\\177ELF\\2\\1\\1\\0\\0\\0\\0\\0\\0\\0\\0\\0\\3\\0>\\0\\1\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0"..., 832) = 832',
    '{pid} {ts} mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f3c1a8f1000',
    '{pid} {ts} openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3',
    '{pid} {ts} close(3) = 0',
    '{pid} {ts} rt_sigaction(SIGINT, {{sa_handler=SIG_DFL, sa_mask=[], sa_flags=SA_RESTORER, sa_restorer=0x7f3c1a6c5520}}, NULL, 8) = 0',
    '{pid} {ts} getuid() = 1000',
    '{pid} {ts} getgid() = 1000',
    '{pid} {ts} openat(AT_FDCWD, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 3',
    '{pid} {ts} newfstatat(1, "", {{st_mode=S_IFIFO|0600, st_size=0, ...}}, AT_EMPTY_PATH) = 0',
    '{pid} {ts} write(1, "ok\\n", 3) = 3',
    '{pid} {ts} exit_group(0) = ?',
    '{pid} {ts} +++ exited with 0 +++',
]


def rfc3339(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def session_start(sid, ip, port, ts, user="deploy", mode="interactive"):
    return dumps({"schema_version": 1, "ts": rfc3339(ts), "session": sid, "src_ip": ip, "src_port": port,
                  "event": "session_start", "user": user, "mode": mode})


def command(sid, ip, port, cid, cmd, ts, cwd="/home/deploy"):
    return dumps({"schema_version": 1, "ts": rfc3339(ts), "session": sid, "src_ip": ip, "src_port": port,
                  "event": "command", "command_id": cid, "cmd": cmd, "cwd": cwd})


def command_end(sid, ip, port, cid, start_ts, end_ts, trace_bytes, status="captured", exit_code=0):
    return dumps({"schema_version": 1, "ts": rfc3339(end_ts), "session": sid, "src_ip": ip, "src_port": port,
                  "event": "command_end", "command_id": cid, "start_ts": rfc3339(start_ts),
                  "end_ts": rfc3339(end_ts), "duration_ms": int((end_ts - start_ts) * 1000),
                  "exit_code": exit_code, "trace_status": status, "trace_bytes": trace_bytes,
                  "trace_truncated": False,
                  "trace_ref": f"syscalls.jsonl#{cid}" if status == "captured" else None})


def session_end(sid, ip, port, n, ts):
    return dumps({"schema_version": 1, "ts": rfc3339(ts), "session": sid, "src_ip": ip, "src_port": port,
                  "event": "session_end", "commands": n})


def trace_lines(cmd: str, ts: float, pid: int, n_lines: int | None = None) -> list[str]:
    lines = []
    tmpl = _TRACE_TEMPLATE if n_lines is None else (_TRACE_TEMPLATE * (n_lines // len(_TRACE_TEMPLATE) + 1))[:n_lines]
    for i, t in enumerate(tmpl):
        lines.append(t.format(pid=pid, ts=f"{ts + i * 1e-5:.6f}", cmd=json.dumps(cmd)))
    return lines


def trace_envelope(sid, cid, lines: list[str], ts: float, status="captured"):
    nbytes = sum(len(line) + 1 for line in lines)
    return dumps({"schema_version": 1, "ts": rfc3339(ts), "session_id": sid, "command_id": cid,
                  "chunk_index": 0, "is_final": True, "trace_status": status, "trace_bytes": nbytes,
                  "trace_truncated": False, "lines": lines}), nbytes


def auth(event_id, ip, port, user, result, ts, invalid=None, session_id=None, pid=None, method="password"):
    rec = {"schema_version": 1, "ts": rfc3339(ts), "event_id": event_id, "src_ip": ip, "src_port": port,
           "username": user, "auth_result": result}
    if result in ("success", "failed"):
        rec["auth_method"] = method
    if session_id:
        rec["session_id"] = session_id
    rec["sshd_pid"] = pid or random.randint(100, 60000)
    if invalid is not None:
        rec["invalid_user"] = invalid
    if result == "success":
        rec["preauth"] = False
    return dumps(rec)


def test_net_ip(i: int) -> str:
    """Distinct RFC 5737 address for index i (up to 762 distinct)."""
    blocks = ["192.0.2", "198.51.100", "203.0.113"]
    return f"{blocks[(i // 254) % 3]}.{i % 254 + 1}"


class RawWriter:
    """Appends whole lines with O_APPEND (one write() per line batch), like fake-shell."""

    def __init__(self, log_dir):
        self.fds = {}
        for name in ("events.jsonl", "syscalls.jsonl", "auth.jsonl"):
            self.fds[name] = os.open(os.path.join(log_dir, name), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def write(self, name: str, lines: list[str] | str):
        if isinstance(lines, str):
            lines = [lines]
        data = ("\n".join(lines) + "\n").encode()
        view = memoryview(data)
        while view:
            n = os.write(self.fds[name], view)
            view = view[n:]
        return len(data)

    def close(self):
        for fd in self.fds.values():
            os.close(fd)
