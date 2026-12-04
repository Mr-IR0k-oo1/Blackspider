"""Shared runner plumbing: paths, config, BlackSpider process control, result files."""

from __future__ import annotations

import csv
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
BS_ROOT = BENCH.parent
BIN = BS_ROOT / "target" / "release"
RAW = BENCH / "results" / "raw"
PROCESSED = BENCH / "results" / "processed"
REPORTS = BENCH / "results" / "reports"
SCRATCH_ROOT = Path(os.environ.get("BS_BENCH_SCRATCH", BENCH / ".scratch"))

sys.path.insert(0, str(BENCH))


def load_config() -> dict:
    cfg = json.loads((BENCH / "config" / "default.json").read_text())
    override = os.environ.get("BS_BENCH_CONFIG")
    if override:
        cfg = _merge(cfg, json.loads(Path(override).read_text()))
    if os.environ.get("BS_BENCH_QUICK") == "1":
        cfg = _merge(cfg, cfg.get("quick_overrides", {}))
    return cfg


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def require_binaries():
    missing = [b for b in ("blackspider", "fake-shell") if not (BIN / b).exists()]
    if missing:
        sys.exit(f"missing release binaries {missing}: run `cargo build --release --locked --bins` in {BS_ROOT}")


def fresh_dirs(tag: str) -> tuple[Path, Path, Path]:
    base = SCRATCH_ROOT / f"{tag}-{os.getpid()}-{time.monotonic_ns()}"
    logs, out = base / "logs", base / "out"
    logs.mkdir(parents=True)
    out.mkdir(parents=True)
    for name in ("events.jsonl", "syscalls.jsonl", "auth.jsonl"):
        (logs / name).touch()
    return base, logs, out


def cleanup(base: Path):
    if os.environ.get("BS_BENCH_KEEP_SCRATCH") != "1":
        shutil.rmtree(base, ignore_errors=True)


def agent_env(logs: Path, out: Path, overrides: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKSPIDER_")}
    env.update({
        "BLACKSPIDER_LOG_DIR": str(logs),
        "BLACKSPIDER_OUTPUT_DIR": str(out),
        "BLACKSPIDER_EMBEDDING_MODEL": str(BS_ROOT / "assets" / "models" / "minilm"),
        "BLACKSPIDER_CLASSIFIER": str(BS_ROOT / "assets" / "trained_models" / "classifier.json"),
        "BLACKSPIDER_TRANSITION_MATRIX": str(BS_ROOT / "assets" / "data" / "transition_matrix.json"),
        "BLACKSPIDER_MITRE_BUNDLE": str(BS_ROOT / "assets" / "data" / "enterprise-attack.json"),
    })
    for k, v in (overrides or {}).items():
        env[k] = str(v)
    return env


class Agent:
    """A real `blackspider <mode>` process with stdout/stderr captured to files."""

    def __init__(self, mode: str, logs: Path, out: Path, base: Path, env_overrides: dict | None = None):
        self.mode, self.base = mode, base
        self.env = agent_env(logs, out, env_overrides)
        self.stdout_path = base / f"{mode}.stdout.log"
        self.stderr_path = base / f"{mode}.stderr.log"
        self.proc: subprocess.Popen | None = None
        self.starts = 0

    def start(self):
        self.starts += 1
        self._out = open(self.stdout_path, "a")
        self._err = open(self.stderr_path, "a")
        self.t_start = time.monotonic()
        self.proc = subprocess.Popen([str(BIN / "blackspider"), self.mode], env=self.env,
                                     stdout=self._out, stderr=self._err, cwd=self.base)
        return self

    @property
    def pid(self):
        return self.proc.pid if self.proc and self.proc.poll() is None else None

    def wait_stdout(self, needle: str, timeout: float) -> float | None:
        """Monotonic time when `needle` first appears in stdout, or None on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if needle in self.stdout_path.read_text(errors="replace"):
                return time.monotonic()
            if self.proc.poll() is not None:
                return None
            time.sleep(0.005)
        return None

    def kill(self, sig=signal.SIGKILL):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(10)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)
        for f in (getattr(self, "_out", None), getattr(self, "_err", None)):
            if f:
                f.close()
        return self.proc.returncode if self.proc else None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stderr(self) -> str:
        return self.stderr_path.read_text(errors="replace") if self.stderr_path.exists() else ""


def read_jsonl(path: Path) -> list[dict]:
    out = []
    if not path.exists():
        return out
    for line in path.read_text(errors="replace").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"__unparsed__": line[:200]})
    return out


def output_files(out: Path) -> dict[str, Path]:
    return {
        "clean_events": out / "clean_events.jsonl",
        "command_telemetry": out / "command_telemetry.jsonl",
        "auth_events": out / "auth_events.jsonl",
        "detections": out / "detections.jsonl",
        "network_attempts": out / "network_attempts.jsonl",
        "clean_syscalls": out / "clean_syscalls.jsonl",
        "intent": out / "intent_output_log.jsonl",
    }


def write_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str))


def write_csv(path: Path, rows: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("")
        return
    keys: list[str] = []
    for r in rows:
        for k in r:
            if k not in keys:
                keys.append(k)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def verify_integrity(out: Path, logs: Path) -> dict:
    env = agent_env(logs, out)
    p = subprocess.run([str(BIN / "blackspider"), "verify-integrity"], env=env, capture_output=True, text=True, timeout=300)
    try:
        body = json.loads(p.stdout)
    except ValueError:
        body = {"stdout": p.stdout[-2000:]}
    return {"exit_code": p.returncode, "ok": p.returncode == 0, "stderr_tail": p.stderr[-2000:], "body": body}


def log(msg: str):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)
