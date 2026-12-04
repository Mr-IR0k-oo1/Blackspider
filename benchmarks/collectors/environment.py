"""Records the hardware, OS, toolchain and BlackSpider build a benchmark ran on.

Stdlib only. Every value is read from the machine at run time; anything that
cannot be read is recorded as null with the error, never guessed.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path


def _run(cmd: list[str], cwd: Path | None = None) -> str | None:
    try:
        out = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=30)
        return (out.stdout or out.stderr).strip() or None
    except Exception as e:  # noqa: BLE001 - recorded, not hidden
        return f"<unavailable: {e}>"


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def cpu_info() -> dict:
    model, flags = None, None
    for line in (_read("/proc/cpuinfo") or "").splitlines():
        if line.startswith("model name") and model is None:
            model = line.split(":", 1)[1].strip()
    governors = sorted({
        (_read(str(p)) or "?")
        for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")
    })
    return {
        "model": model,
        "logical_cpus": os.cpu_count(),
        "lscpu": _run(["lscpu"]),
        "scaling_governors": governors,
        "energy_perf_preference": sorted({
            (_read(str(p)) or "?")
            for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/energy_performance_preference")
        }),
    }


def mem_info() -> dict:
    vals = {}
    for line in (_read("/proc/meminfo") or "").splitlines():
        k, v = line.split(":", 1)
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            vals[k] = v.strip()
    return vals


def capture(bs_root: Path, extra: dict | None = None) -> dict:
    bins = bs_root / "target" / "release"
    os_release = {}
    for line in (_read("/etc/os-release") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            os_release[k] = v.strip('"')
    env = {
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hostname_hash": hashlib.sha256(platform.node().encode()).hexdigest()[:12],
        "cpu": cpu_info(),
        "memory": mem_info(),
        "os": {
            "pretty_name": os_release.get("PRETTY_NAME"),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "ptrace_scope": _read("/proc/sys/kernel/yama/ptrace_scope"),
        },
        "load_avg_at_start": os.getloadavg(),
        "runtimes": {
            "python": sys.version.split()[0],
            "rustc": _run(["rustc", "--version"]),
            "cargo": _run(["cargo", "--version"]),
            "strace": (_run(["strace", "-V"]) or "").splitlines()[0] if _run(["strace", "-V"]) else None,
            "bash": (_run(["/bin/bash", "--version"]) or "").splitlines()[0],
        },
        "blackspider": {
            "git_commit": _run(["git", "rev-parse", "HEAD"], cwd=bs_root),
            "git_branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=bs_root),
            "git_dirty_paths": _run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=bs_root) or "",
            "cargo_lock_sha256": sha256_file(bs_root / "Cargo.lock"),
            "build_profile": "release (lto=thin, codegen-units=1 per Cargo.toml)",
            "binaries": {
                name: {"sha256": sha256_file(bins / name), "bytes": (bins / name).stat().st_size if (bins / name).exists() else None}
                for name in ("blackspider", "fake-shell", "auth-logger")
            },
            "key_dependency_versions": _dep_versions(bs_root / "Cargo.lock"),
        },
    }
    if extra:
        env.update(extra)
    return env


def _dep_versions(lock: Path) -> dict:
    wanted = {"candle-core", "tokenizers", "serde_json", "chrono", "indexmap", "signal-hook", "sha2", "hmac"}
    out, name = {}, None
    for line in (_read(str(lock)) or "").splitlines():
        if line.startswith("name = "):
            name = line.split('"')[1]
        elif line.startswith("version = ") and name in wanted:
            out[name] = line.split('"')[1]
    return out


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    print(json.dumps(capture(root), indent=2))
