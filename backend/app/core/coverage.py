"""
PENTRIX AI - Coverage Ledger

Scope/asset inventory with state per target asset:
  Pending → Testing → Tested-Safe | Tested-Vulnerable
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from . import database as db

STATES = ("Pending", "Testing", "Tested-Safe", "Tested-Vulnerable")


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def seed_target(scan_id: str, target_url: str) -> None:
    h = host_of(target_url)
    db.upsert_coverage(h, target_url.rstrip("/") or target_url, "host", "Pending", scan_id, notes="Primary target")


def mark_testing(scan_id: str, target_url: str, assets: Optional[List[str]] = None) -> None:
    h = host_of(target_url)
    db.upsert_coverage(h, target_url.rstrip("/"), "host", "Testing", scan_id)
    for a in assets or []:
        kind = "path" if "/" in a.replace(target_url, "") else "endpoint"
        db.upsert_coverage(h, a, kind, "Testing", scan_id)


def record_discovered(scan_id: str, target_url: str, hosts: List[Dict[str, Any]], paths: List[Dict[str, Any]]) -> int:
    """Deep-mode asset discovery: add discovered subdomains (kind=host) and content paths (kind=path)."""
    h = host_of(target_url)
    n = 0
    for x in hosts or []:
        if x.get("primary"):
            continue
        db.upsert_coverage(h, (x.get("url") or "").rstrip("/"), "host", "Testing", scan_id,
                           notes=f"Discovered subdomain · HTTP {x.get('status')} · {x.get('title') or ''}"[:200])
        n += 1
    for p in paths or []:
        db.upsert_coverage(h, (p.get("url") or "").rstrip("/"), "path", "Testing", scan_id,
                           notes=f"Discovered path · HTTP {p.get('status')}")
        n += 1
    return n


def finalize(scan_id: str, target_url: str, findings: List[Dict[str, Any]], probed_urls: Optional[List[str]] = None,
             discovered: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    h = host_of(target_url)
    vulnerable_urls = {(f.get("url") or "").rstrip("/") for f in findings if (f.get("cvss_score") or 0) > 0}
    vulnerable_urls.discard("")
    # Primary host
    host_state = "Tested-Vulnerable" if any(
        host_of(u) == h for u in vulnerable_urls
    ) or any((f.get("cvss_score") or 0) > 0 for f in findings) else "Tested-Safe"
    finding_ids = [f["id"] for f in findings if f.get("id") is not None]
    db.upsert_coverage(
        h, target_url.rstrip("/"), "host", host_state, scan_id,
        finding_ids=finding_ids, notes=f"{len(findings)} findings",
    )
    # Discovered assets (deep mode) keep their host/path kind
    disc_urls = set()
    for kind, items in (("host", [x for x in (discovered or {}).get("hosts") or [] if not x.get("primary")]),
                        ("path", (discovered or {}).get("paths") or [])):
        for x in items:
            u = (x.get("url") or "").rstrip("/")
            if not u:
                continue
            disc_urls.add(u)
            if kind == "host":
                hit = [f for f in findings if (f.get("cvss_score") or 0) > 0 and (f.get("url") or "").startswith(u)]
            else:
                hit = [f for f in findings if (f.get("cvss_score") or 0) > 0 and (f.get("url") or "").rstrip("/") == u]
            db.upsert_coverage(h, u, kind, "Tested-Vulnerable" if hit else "Tested-Safe", scan_id,
                               finding_ids=[f["id"] for f in hit if f.get("id") is not None],
                               notes=(f"Discovered {'subdomain' if kind == 'host' else 'path'} · HTTP {x.get('status')}"))
    # Individual probed assets
    for u in (set(probed_urls or []) | vulnerable_urls) - disc_urls:
        if not u:
            continue
        st = "Tested-Vulnerable" if u.rstrip("/") in vulnerable_urls else "Tested-Safe"
        ids = [f["id"] for f in findings if (f.get("url") or "").rstrip("/") == u.rstrip("/") and f.get("id") is not None]
        db.upsert_coverage(h, u.rstrip("/"), "endpoint", st, scan_id, finding_ids=ids)
    return snapshot(h)


def snapshot(host: Optional[str] = None) -> Dict[str, Any]:
    rows = db.list_coverage(host)
    counts = {s: 0 for s in STATES}
    for r in rows:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    return {"host": host, "counts": counts, "assets": rows, "total": len(rows)}
