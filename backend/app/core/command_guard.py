"""
PENTRIX AI - Safe Command Checker

Inspects every outgoing request/payload before it is sent and blocks destructive
methods and patterns. Configurable rate limit, excluded paths and impact level.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlparse

from .config import (
    GUARD_BLOCKED_METHODS,
    GUARD_BLOCKED_PATTERNS,
    GUARD_EXCLUDED_PATH_PREFIXES,
    GUARD_MAX_IMPACT,
    RATE_LIMIT_DELAY,
)

_COMPILED = [re.compile(p, re.I) for p in GUARD_BLOCKED_PATTERNS]


@dataclass
class GuardVerdict:
    allowed: bool
    reason: str = ""
    pattern: str = ""
    method: str = "GET"
    url: str = ""
    impact: str = "read"


@dataclass
class CommandGuard:
    """Stateful guard used by SafeFetcher and unit tests."""

    max_impact: str = GUARD_MAX_IMPACT
    rate_limit_delay: float = RATE_LIMIT_DELAY
    excluded_prefixes: List[str] = field(default_factory=lambda: list(GUARD_EXCLUDED_PATH_PREFIXES))
    blocked_methods: set = field(default_factory=lambda: set(GUARD_BLOCKED_METHODS))
    # Methods this guard permits. Default (light/deep) is read-only; aggressive mode
    # constructs the guard with POST added so exploitation bodies can be sent. Destructive
    # methods (DELETE/PUT/PATCH/TRACE/CONNECT) and destructive patterns stay blocked regardless.
    allowed_methods: set = field(default_factory=lambda: {"GET", "HEAD", "OPTIONS"})
    blocks: List[Dict[str, Any]] = field(default_factory=list)
    scan_id: Optional[str] = None

    def inspect(
        self,
        *,
        method: str = "GET",
        url: str = "",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        query: Optional[str] = None,
    ) -> GuardVerdict:
        method = (method or "GET").upper()
        url = url or ""
        parsed = urlparse(url)
        path = parsed.path or "/"

        # Excluded paths (e.g. ownership verification file) — still GET-only
        for prefix in self.excluded_prefixes:
            if path.startswith(prefix):
                if method != "GET":
                    return self._block(method, url, f"Excluded path still refuses non-GET method {method}")
                return GuardVerdict(True, method=method, url=url, impact="read")

        if method in self.blocked_methods or method not in self.allowed_methods:
            return self._block(method, url, f"Method {method} is blocked by the safe command checker", pattern=method)

        # Impact ceiling: "read" permits only GET/HEAD/OPTIONS; "probe" permits the guard's
        # allowed_methods (adds POST for aggressive exploitation). Destructive methods never pass.
        if self.max_impact == "read" and method not in {"GET", "HEAD", "OPTIONS"}:
            return self._block(method, url, f"Impact level '{self.max_impact}' forbids method {method}")

        haystacks = [
            unquote(url),
            unquote(parsed.query or ""),
            unquote(query or ""),
            body or "",
        ]
        if headers:
            haystacks.extend(f"{k}:{v}" for k, v in headers.items())

        for text in haystacks:
            if not text:
                continue
            for rx in _COMPILED:
                m = rx.search(text)
                if m:
                    return self._block(
                        method, url,
                        f"Destructive pattern blocked: {rx.pattern}",
                        pattern=rx.pattern,
                    )

        return GuardVerdict(True, method=method, url=url, impact="read")

    def _block(self, method: str, url: str, reason: str, pattern: str = "") -> GuardVerdict:
        entry = {
            "method": method,
            "url": url,
            "reason": reason,
            "pattern": pattern,
            "at": datetime.now(timezone.utc).isoformat(),
            "scan_id": self.scan_id,
        }
        self.blocks.append(entry)
        try:
            from . import database as db
            if self.scan_id:
                db.add_guard_block(self.scan_id, reason, method, url, pattern)
                db.add_log(self.scan_id, f"Command guard BLOCKED: {method} {url} — {reason}", "warn")
        except Exception:
            pass
        return GuardVerdict(False, reason=reason, pattern=pattern, method=method, url=url, impact="blocked")


# Module-level default for unit tests
default_guard = CommandGuard()


def inspect_request(**kwargs) -> GuardVerdict:
    """Public helper used by unit-style tests and callers."""
    return default_guard.inspect(**kwargs)
