"""
PENTRIX AI - VerifierAgent (VERIFICATION gate)

For every finding the gate re-executes the original probe against the live target:
  * GET only, rate-limited, request-budgeted, scope-guarded (same SafeFetcher rules as the scan),
  * the replay response is evaluated with the SAME assertion that produced the finding,
  * verdict CONFIRMED (re-executed and matches the evidence) or UNVERIFIED (could not reproduce).
Unverified findings are demoted one severity level and flagged - never silently dropped.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from ..core.net import Fetched, SafeFetcher
from .probes import evaluate, sha256_text

LogFn = Callable[[str, str], None]
LADDER = ["info", "low", "medium", "high", "critical"]


def demote(severity: str) -> str:
    sev = (severity or "info").lower()
    if sev not in LADDER:
        return sev
    return LADDER[max(0, LADDER.index(sev) - 1)]


class VerifierAgent:
    name = "VerifierAgent"

    def __init__(self, fetcher: SafeFetcher, log: Optional[LogFn] = None):
        self.fetcher = fetcher
        self.log = log or (lambda msg, level="info": None)
        self._cache: Dict[Tuple[str, Tuple], Optional[Fetched]] = {}

    async def _replay_request(self, url: str, headers: Dict[str, str]) -> Tuple[Optional[Fetched], bool, Optional[str]]:
        key = (url, tuple(sorted((headers or {}).items())))
        if key in self._cache:
            return self._cache[key], True, None
        resp = await self.fetcher.get(url, headers=headers or None)
        err = self.fetcher.last_error
        if resp is None and err == "network":
            resp = await self.fetcher.get(url, headers=headers or None)  # single retry on transient failure
            err = self.fetcher.last_error
        if resp is not None:
            self._cache[key] = resp
        return resp, False, err

    async def replay(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        probe = finding["probe"]
        original = finding.get("original") or {}
        now = datetime.now(timezone.utc).isoformat()
        resp, shared, err = await self._replay_request(probe["url"], probe.get("headers") or {})
        if resp is None:
            reasons = {
                "scope": "replay blocked by the scope guard",
                "budget": "verification request budget exhausted",
                "network": "target did not answer the replay request",
            }
            return {
                "executed": False, "matched": False, "status": None, "size": None, "body_sha256": None,
                "evidence_sha256": None, "excerpt": "", "replayed_at": now, "shared_request": False,
                "hash_match": False, "reason": reasons.get(err or "", "replay could not be executed"),
            }
        matched, artifact, excerpt = evaluate(probe["assertion"], resp)
        ev_hash = sha256_text(artifact)
        orig_hash = original.get("evidence_sha256")
        return {
            "executed": True, "matched": matched, "status": resp.status, "size": resp.size,
            "body_sha256": resp.body_sha256, "evidence_sha256": ev_hash, "excerpt": excerpt[:300],
            "final_url": resp.url, "replayed_at": now, "shared_request": shared,
            "hash_match": bool(orig_hash) and orig_hash == ev_hash,
            "reason": "assertion re-evaluated against the live response",
        }

    @staticmethod
    def gate(replay: Dict[str, Any]) -> Dict[str, Any]:
        if replay.get("executed") and replay.get("matched"):
            return {
                "verdict": "CONFIRMED", "verified": True,
                "reason": "Probe re-executed against the live target; the evidence was reproduced.",
            }
        why = replay.get("reason") if not replay.get("executed") else "Probe re-executed but the evidence did not reproduce."
        return {"verdict": "UNVERIFIED", "verified": False, "reason": why}
