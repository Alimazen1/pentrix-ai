"""
PENTRIX AI - compare two scans of the same target ("what did the fix change?").

A finding is identified by its check (check_id, else its title) and the path it was found on, so the
same issue on the same page matches across scans even when query values or evidence differ.
Read-only: derived from stored findings, never re-scans.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def finding_key(f: Dict[str, Any]) -> Tuple[str, str]:
    check = (f.get("check_id") or f.get("title") or "").strip().lower()
    path = urlparse(f.get("url") or "").path or "/"
    return check, path


def _brief(f: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "title": f.get("title"),
        "severity": (f.get("severity") or "info").lower(),
        "check_id": f.get("check_id"),
        "url": f.get("url"),
        "cvss": f.get("cvss_score") or f.get("cvss"),
        "verified": f.get("verified") in (True, 1) or str(f.get("verdict") or "").upper() == "CONFIRMED",
    }


def _sorted(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(items, key=lambda x: (SEV_ORDER.get(x["severity"], 9), x.get("title") or ""))


def compare(before: List[Dict[str, Any]], after: List[Dict[str, Any]]) -> Dict[str, Any]:
    b = {finding_key(f): f for f in before or [] if isinstance(f, dict)}
    a = {finding_key(f): f for f in after or [] if isinstance(f, dict)}
    fixed = _sorted([_brief(b[k]) for k in b.keys() - a.keys()])
    new = _sorted([_brief(a[k]) for k in a.keys() - b.keys()])
    still = _sorted([_brief(a[k]) for k in a.keys() & b.keys()])

    def by_sev(items):
        out = {s: 0 for s in SEV_ORDER}
        for i in items:
            out[i["severity"]] = out.get(i["severity"], 0) + 1
        return out

    return {
        "counts": {"fixed": len(fixed), "new": len(new), "still_open": len(still),
                   "before": len(b), "after": len(a)},
        "new_by_severity": by_sev(new),
        "fixed": fixed,
        "new": new,
        "still_open": still,
    }
