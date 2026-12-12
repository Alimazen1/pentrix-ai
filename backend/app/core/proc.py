"""
PENTRIX AI - bounded subprocess runner for the deep-mode engines (subfinder, httpx, ffuf, nuclei).

Every engine runs with a minimal environment, in its own session (so the whole process group
can be terminated), with a hard wall-clock cap and the operator kill switch polled every 2s.
"""
from __future__ import annotations

import asyncio
import os
import signal
import time
from typing import Callable, Dict, List, Optional, Tuple

from .config import NUCLEI_HOME

LogFn = Callable[[str, str], None]


def engine_env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TZ")}
    env["HOME"] = str(NUCLEI_HOME)
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    return env


async def run_bounded(args: List[str], hard_cap: float, should_stop: Optional[Callable[[], bool]] = None,
                      log: Optional[LogFn] = None, label: str = "engine",
                      stdout_path: Optional[str] = None) -> Tuple[Optional[int], bool, bool, List[str]]:
    """Run args; returns (returncode, timed_out, stopped, stderr_tail). Output files are the caller's job."""
    log = log or (lambda m, l="info": None)
    should_stop = should_stop or (lambda: False)
    NUCLEI_HOME.mkdir(parents=True, exist_ok=True)
    stdout_f = open(stdout_path, "wb") if stdout_path else None
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=(stdout_f if stdout_f else asyncio.subprocess.DEVNULL),
        stderr=asyncio.subprocess.PIPE, env=engine_env(),
        cwd=str(NUCLEI_HOME), start_new_session=True,
    )
    started = time.monotonic()
    tail: List[str] = []
    timed_out = stopped = False

    async def _drain():
        assert proc.stderr
        async for line in proc.stderr:
            tail.append(line.decode("utf-8", "replace").rstrip()[:300])
            del tail[:-10]

    reader = asyncio.create_task(_drain())
    try:
        while proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            if proc.returncode is not None:
                break
            if should_stop():
                stopped = True
                log(f"{label}: stop requested - terminating.", "warn")
                break
            if time.monotonic() - started > hard_cap:
                timed_out = True
                log(f"{label}: time cap {int(hard_cap)}s reached - terminating; partial results kept.", "warn")
                break
    finally:
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                await asyncio.wait_for(proc.wait(), timeout=10)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    await proc.wait()
                except Exception:
                    pass
        reader.cancel()
        if stdout_f:
            try:
                stdout_f.close()
            except Exception:
                pass
    return proc.returncode, timed_out, stopped, tail
