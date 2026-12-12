"""
PENTRIX AI - persistent per-target memory.

For every (host, check_type) PENTRIX remembers how often the check paid off and keeps a
`yield_score` in [0, 1]:

  * strengthens when the check produces (verified) findings,
  * decays on every scan the check is run without paying off (x MEMORY_DECAY_PER_SCAN),
  * and decays with wall-clock time (half-life MEMORY_HALF_LIFE_DAYS) - stale knowledge fades.

The orchestrator READS memory before the scan (to prioritise checks / annotate findings) and
WRITES it back afterwards.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from . import database as db
from .config import (
    MEMORY_DECAY_PER_SCAN,
    MEMORY_FERTILE_THRESHOLD,
    MEMORY_HALF_LIFE_DAYS,
    MEMORY_REINFORCE,
)

# Coarse check types (the unit memory reasons about) and their default execution order.
CHECK_TYPES = [
    "security_headers",
    "info_disclosure",
    "cookies",
    "transport",
    "cors",
    "exposed_paths",
    "xss_reflection",
    "sql_errors",
    "nuclei",
    "discovery",
    "tech_cve",
    "aggressive",
    "nmap",
    "sqlmap",
]
CHECK_LABELS = {
    "security_headers": "Security headers",
    "info_disclosure": "Information disclosure",
    "cookies": "Cookie flags",
    "transport": "Transport security",
    "cors": "CORS policy",
    "exposed_paths": "Exposed paths & files",
    "xss_reflection": "Reflected XSS probes",
    "sql_errors": "SQL error probes",
    "nuclei": "Nuclei templates (deep mode)",
    "discovery": "Asset discovery (deep mode)",
    "tech_cve": "Technology fingerprint → CVE (deep mode)",
    "aggressive": "Active exploitation (aggressive mode)",
    "nmap": "Perimeter port/service scan (nmap)",
    "sqlmap": "Advanced SQL injection (sqlmap, aggressive)",
}
SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.9, "medium": 0.6, "low": 0.3, "info": 0.1}


def host_of(target: str) -> str:
    t = (target or "").strip()
    if "://" not in t:
        t = "http://" + t
    h = (urlparse(t).hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def _parse(ts: Optional[str]) -> datetime:
    try:
        return datetime.fromisoformat(ts) if ts else datetime.now(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def time_decayed(score: float, last_seen: Optional[str], now: Optional[datetime] = None) -> float:
    """Apply wall-clock half-life decay to a stored score."""
    now = now or datetime.now(timezone.utc)
    days = max(0.0, (now - _parse(last_seen)).total_seconds() / 86400.0)
    return score * (0.5 ** (days / MEMORY_HALF_LIFE_DAYS))


def _status(row: Optional[Dict[str, Any]], effective: float) -> str:
    if row is None or row["scans_run"] == 0:
        return "untested"
    if row["hits_total"] > 0 and effective >= MEMORY_FERTILE_THRESHOLD:
        return "fertile"
    return "barren"


def read(target: str) -> Dict[str, Any]:
    """Snapshot of what PENTRIX remembers about a target host."""
    host = host_of(target)
    now = datetime.now(timezone.utc)
    with db.get_conn() as conn:
        prof = conn.execute("SELECT * FROM target_profile WHERE host = ?", (host,)).fetchone()
        rows = {
            r["check_type"]: dict(r)
            for r in conn.execute("SELECT * FROM target_memory WHERE host = ?", (host,)).fetchall()
        }
        fact_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM target_facts WHERE host = ? ORDER BY last_seen DESC, times_seen DESC", (host,)
            ).fetchall()
        ]
    checks: List[Dict[str, Any]] = []
    for ct in CHECK_TYPES:
        row = rows.get(ct)
        if row:
            eff = round(time_decayed(row["yield_score"], row["last_seen"], now), 4)
            checks.append(
                {
                    "check_type": ct,
                    "label": CHECK_LABELS[ct],
                    "scans_run": row["scans_run"],
                    "scans_with_hits": row["scans_with_hits"],
                    "hits_total": row["hits_total"],
                    "confirmed_total": row["confirmed_total"],
                    "barren_streak": row["barren_streak"],
                    "yield_score": round(row["yield_score"], 4),
                    "effective_score": eff,
                    "last_seen": row["last_seen"],
                    "last_hit": row["last_hit"],
                    "status": _status(row, eff),
                }
            )
        else:
            checks.append(
                {
                    "check_type": ct, "label": CHECK_LABELS[ct], "scans_run": 0, "scans_with_hits": 0,
                    "hits_total": 0, "confirmed_total": 0, "barren_streak": 0, "yield_score": 0.0,
                    "effective_score": 0.0, "last_seen": None, "last_hit": None, "status": "untested",
                }
            )
    facts = [
        {"key": f["fact_key"], "value": f["fact_value"], "times_seen": f["times_seen"], "last_seen": f["last_seen"]}
        for f in fact_rows
    ]
    return {
        "host": host,
        "known": bool(prof),
        "scans_run": prof["scans_run"] if prof else 0,
        "first_seen": prof["first_seen"] if prof else None,
        "last_seen": prof["last_seen"] if prof else None,
        "last_scan_id": prof["last_scan_id"] if prof else None,
        "learned_facts_count": len(facts),
        "facts": facts[:40],
        "checks": checks,
        "fertile": [c["check_type"] for c in checks if c["status"] == "fertile"],
        "barren": [c["check_type"] for c in checks if c["status"] == "barren"],
        "decay": {
            "per_scan": MEMORY_DECAY_PER_SCAN,
            "half_life_days": MEMORY_HALF_LIFE_DAYS,
            "reinforce": MEMORY_REINFORCE,
        },
    }


def priority_order(snapshot: Dict[str, Any]) -> List[str]:
    """Check types ordered by effective yield (fertile first); ties keep default order."""
    score = {c["check_type"]: c["effective_score"] for c in snapshot["checks"]}
    return sorted(CHECK_TYPES, key=lambda ct: (-score.get(ct, 0.0), CHECK_TYPES.index(ct)))


def hint_values(snapshot: Dict[str, Any], prefix: str) -> List[str]:
    """Remembered productive endpoints, e.g. prefix 'hit_url:xss_reflection'."""
    return [f["value"] for f in snapshot["facts"] if f["key"].startswith(prefix + "|") and f["value"]]


def fact_times_seen(snapshot: Dict[str, Any], key: str) -> int:
    for f in snapshot["facts"]:
        if f["key"] == key:
            return int(f["times_seen"])
    return 0


def finding_fact_key(check_id: str, url: str) -> str:
    return f"finding|{check_id}|{url}"[:300]


def write(
    target: str,
    scan_id: str,
    results: Dict[str, Dict[str, Any]],
    facts: Dict[str, str],
) -> Dict[str, Any]:
    """
    results: {check_type: {"ran": bool, "hits": int, "confirmed": int, "strength": float}}
    facts:   {fact_key: fact_value}
    Returns a compact description of what changed (for the operations log / report).
    """
    host = host_of(target)
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()
    changes: List[Dict[str, Any]] = []
    with db.get_conn() as conn:
        prof = conn.execute("SELECT * FROM target_profile WHERE host = ?", (host,)).fetchone()
        if prof:
            conn.execute(
                "UPDATE target_profile SET scans_run = scans_run + 1, last_seen = ?, last_scan_id = ? WHERE host = ?",
                (now, scan_id, host),
            )
        else:
            conn.execute(
                "INSERT INTO target_profile (host, scans_run, first_seen, last_seen, last_scan_id) VALUES (?, 1, ?, ?, ?)",
                (host, now, now, scan_id),
            )
        for ct, res in results.items():
            if not res.get("ran", True):
                continue
            row = conn.execute(
                "SELECT * FROM target_memory WHERE host = ? AND check_type = ?", (host, ct)
            ).fetchone()
            hits = int(res.get("hits", 0))
            confirmed = int(res.get("confirmed", 0))
            if row:
                before = float(row["yield_score"])
                aged = time_decayed(before, row["last_seen"], now_dt)  # wall-clock decay
                score = aged * MEMORY_DECAY_PER_SCAN                  # per-scan decay
            else:
                before, aged, score = 0.0, 0.0, 0.0
            if hits > 0:
                score = min(1.0, score + MEMORY_REINFORCE * float(res.get("strength", 0.5)))
            score = round(score, 4)
            if row:
                conn.execute(
                    """UPDATE target_memory SET scans_run = scans_run + 1,
                         scans_with_hits = scans_with_hits + ?, hits_total = hits_total + ?,
                         confirmed_total = confirmed_total + ?,
                         barren_streak = ?, yield_score = ?, last_seen = ?,
                         last_hit = COALESCE(?, last_hit)
                       WHERE host = ? AND check_type = ?""",
                    (
                        1 if hits else 0, hits, confirmed,
                        0 if hits else row["barren_streak"] + 1,
                        score, now, now if hits else None, host, ct,
                    ),
                )
            else:
                conn.execute(
                    """INSERT INTO target_memory (host, check_type, scans_run, scans_with_hits, hits_total,
                         confirmed_total, barren_streak, yield_score, first_seen, last_seen, last_hit)
                       VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (host, ct, 1 if hits else 0, hits, confirmed, 0 if hits else 1, score, now, now, now if hits else None),
                )
            changes.append(
                {
                    "check_type": ct, "hits": hits, "confirmed": confirmed,
                    "score_before": round(before, 4), "score_after": score,
                    "direction": "strengthened" if hits else ("decayed" if before > 0 else "barren"),
                }
            )
        new_facts = 0
        for key, value in facts.items():
            ex = conn.execute(
                "SELECT times_seen FROM target_facts WHERE host = ? AND fact_key = ?", (host, key)
            ).fetchone()
            if ex:
                conn.execute(
                    "UPDATE target_facts SET fact_value = ?, times_seen = times_seen + 1, last_seen = ? "
                    "WHERE host = ? AND fact_key = ?",
                    (value, now, host, key),
                )
            else:
                new_facts += 1
                conn.execute(
                    "INSERT INTO target_facts (host, fact_key, fact_value, times_seen, first_seen, last_seen) "
                    "VALUES (?, ?, ?, 1, ?, ?)",
                    (host, key, value, now, now),
                )
    return {"host": host, "checks": changes, "facts_written": len(facts), "new_facts": new_facts}
