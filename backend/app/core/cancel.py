"""
PENTRIX AI - cooperative kill switch.
"""
from __future__ import annotations

import threading
from typing import Set

_lock = threading.Lock()
_flags: Set[str] = set()


class ScanStopped(Exception):
    """Raised when a scan has been asked to stop."""


def request_stop(scan_id: str) -> None:
    with _lock:
        _flags.add(scan_id)


def clear(scan_id: str) -> None:
    with _lock:
        _flags.discard(scan_id)


def is_stopped(scan_id: str) -> bool:
    with _lock:
        if scan_id in _flags:
            return True
    try:
        from . import database as db
        return db.is_stop_requested(scan_id)
    except Exception:
        return False


def check(scan_id: str) -> None:
    if is_stopped(scan_id):
        raise ScanStopped(f"Scan {scan_id} was stopped by the operator")
