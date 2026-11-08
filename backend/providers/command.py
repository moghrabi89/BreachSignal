"""Bounded local command execution for optional OSS provider binaries."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any


def binary_available(name: str) -> bool:
    return bool(name and shutil.which(name))


def run_command(
    args: list[str],
    *,
    timeout: float,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    max_output_bytes: int = 2_000_000,
) -> dict[str, Any]:
    if not args or not binary_available(args[0]):
        return {
            "status": "UNAVAILABLE",
            "returncode": None,
            "stdout": "",
            "stderr": f"Binary not found: {args[0] if args else '<empty>'}",
            "duration_ms": 0.0,
        }

    started = time.perf_counter()
    process_env = os.environ.copy()
    if env:
        process_env.update(env)
    try:
        completed = subprocess.run(  # noqa: S603 - argv only, shell is never used
            args,
            cwd=str(cwd) if cwd else None,
            env=process_env,
            capture_output=True,
            text=False,
            timeout=max(1.0, float(timeout)),
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = (exc.stdout or b"")[:max_output_bytes].decode("utf-8", errors="replace")
        stderr = (exc.stderr or b"")[:max_output_bytes].decode("utf-8", errors="replace")
        return {
            "status": "TIMEOUT",
            "returncode": None,
            "stdout": stdout,
            "stderr": stderr,
            "duration_ms": (time.perf_counter() - started) * 1000,
        }

    stdout = completed.stdout[:max_output_bytes].decode("utf-8", errors="replace")
    stderr = completed.stderr[:max_output_bytes].decode("utf-8", errors="replace")
    return {
        "status": "OK" if completed.returncode == 0 else "ERROR",
        "returncode": int(completed.returncode),
        "stdout": stdout,
        "stderr": stderr,
        "duration_ms": (time.perf_counter() - started) * 1000,
    }


def safe_existing_paths(values: tuple[str, ...]) -> tuple[Path, ...]:
    paths: list[Path] = []
    for raw in values:
        candidate = Path(raw).expanduser().resolve()
        if candidate.exists() and candidate.is_dir():
            paths.append(candidate)
    return tuple(paths)
