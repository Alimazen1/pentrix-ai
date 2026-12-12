"""
PENTRIX AI - SQLite storage with safe, idempotent migrations.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .config import DB_PATH


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


MIGRATIONS = [
    ("scans", "client_id", "TEXT"),
    ("scans", "stages_json", "TEXT DEFAULT '{}'"),
    ("scans", "depth_layers_json", "TEXT DEFAULT '[1,2]'"),
    ("scans", "attack_classes_json", "TEXT DEFAULT '[]'"),
    ("scans", "stop_requested", "INTEGER DEFAULT 0"),
    ("scans", "is_demo", "INTEGER DEFAULT 0"),
    ("findings", "cvss_score", "REAL"),
    ("findings", "cvss_vector", "TEXT"),
    ("findings", "verified", "INTEGER"),
    ("findings", "evidence_hash", "TEXT"),
    ("findings", "case_file_json", "TEXT"),
    ("findings", "remediation_state", "TEXT DEFAULT 'Open'"),
    ("findings", "remediation_history_json", "TEXT DEFAULT '[]'"),
    ("findings", "exploit_path_json", "TEXT"),
    ("findings", "standards_json", "TEXT"),
    ("findings", "ready_fix_json", "TEXT"),
]


def _ensure_columns(conn: sqlite3.Connection) -> None:
    for table, column, ddl in MIGRATIONS:
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL,
                authorized INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                progress INTEGER DEFAULT 0,
                current_stage TEXT DEFAULT 'queued',
                summary_json TEXT DEFAULT '{}',
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT,
                cwe TEXT,
                description TEXT,
                evidence TEXT,
                remediation TEXT,
                url TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS target_memory (
                host TEXT NOT NULL,
                check_type TEXT NOT NULL,
                scans_run INTEGER NOT NULL DEFAULT 0,
                scans_with_hits INTEGER NOT NULL DEFAULT 0,
                hits_total INTEGER NOT NULL DEFAULT 0,
                confirmed_total INTEGER NOT NULL DEFAULT 0,
                barren_streak INTEGER NOT NULL DEFAULT 0,
                yield_score REAL NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_hit TEXT,
                PRIMARY KEY (host, check_type)
            );
            CREATE TABLE IF NOT EXISTS target_facts (
                host TEXT NOT NULL,
                fact_key TEXT NOT NULL,
                fact_value TEXT,
                times_seen INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                PRIMARY KEY (host, fact_key)
            );
            CREATE TABLE IF NOT EXISTS target_profile (
                host TEXT PRIMARY KEY,
                scans_run INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_scan_id TEXT
            );
            CREATE TABLE IF NOT EXISTS coverage_assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                asset_url TEXT NOT NULL,
                asset_kind TEXT NOT NULL DEFAULT 'endpoint',
                state TEXT NOT NULL DEFAULT 'Pending',
                scan_id TEXT,
                finding_ids_json TEXT DEFAULT '[]',
                notes TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                UNIQUE(host, asset_url)
            );
            CREATE TABLE IF NOT EXISTS ownership_tokens (
                host TEXT PRIMARY KEY,
                token TEXT NOT NULL,
                created_at TEXT NOT NULL,
                verified_at TEXT,
                method TEXT
            );
            CREATE TABLE IF NOT EXISTS guard_blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT,
                reason TEXT NOT NULL,
                method TEXT,
                url TEXT,
                pattern TEXT,
                created_at TEXT NOT NULL
            );
            """
        )
        _ensure_columns(conn)


@contextmanager
def get_conn():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------- scans
def create_scan(
    scan_id: str,
    target_url: str,
    authorized: bool,
    *,
    layers: Optional[List[int]] = None,
    is_demo: bool = False,
    client_id: Optional[str] = None,
) -> None:
    now = _now()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO scans
            (id, target_url, status, authorized, created_at, updated_at, progress, current_stage,
             stages_json, depth_layers_json, attack_classes_json, stop_requested, is_demo, client_id)
            VALUES (?, ?, 'queued', ?, ?, ?, 0, 'queued', '{}', ?, '[]', 0, ?, ?)
            """,
            (
                scan_id, target_url, 1 if authorized else 0, now, now,
                json.dumps(layers or [1, 2]), 1 if is_demo else 0, client_id,
            ),
        )


def update_scan(
    scan_id: str,
    *,
    status: Optional[str] = None,
    progress: Optional[int] = None,
    current_stage: Optional[str] = None,
    summary: Optional[Dict[str, Any]] = None,
    error: Optional[str] = None,
    stages: Optional[Dict[str, Any]] = None,
    attack_classes: Optional[List[str]] = None,
    stop_requested: Optional[bool] = None,
) -> None:
    fields = ["updated_at = ?"]
    values: List[Any] = [_now()]
    if status is not None:
        fields.append("status = ?"); values.append(status)
    if progress is not None:
        fields.append("progress = ?"); values.append(progress)
    if current_stage is not None:
        fields.append("current_stage = ?"); values.append(current_stage)
    if summary is not None:
        fields.append("summary_json = ?"); values.append(json.dumps(summary, ensure_ascii=False))
    if error is not None:
        fields.append("error = ?"); values.append(error)
    if stages is not None:
        fields.append("stages_json = ?"); values.append(json.dumps(stages, ensure_ascii=False))
    if attack_classes is not None:
        fields.append("attack_classes_json = ?"); values.append(json.dumps(attack_classes, ensure_ascii=False))
    if stop_requested is not None:
        fields.append("stop_requested = ?"); values.append(1 if stop_requested else 0)
    values.append(scan_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE id = ?", values)


def request_stop(scan_id: str) -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return False
        if row["status"] not in ("queued", "running"):
            return False
        conn.execute(
            "UPDATE scans SET stop_requested = 1, updated_at = ? WHERE id = ?",
            (_now(), scan_id),
        )
        return True


def is_stop_requested(scan_id: str) -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT stop_requested FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return bool(row and row["stop_requested"])


def _scan_row(row: sqlite3.Row) -> Dict[str, Any]:
    data = dict(row)
    data["summary"] = json.loads(data.pop("summary_json") or "{}")
    data["stages"] = json.loads(data.pop("stages_json", None) or "{}")
    data["depth_layers"] = json.loads(data.pop("depth_layers_json", None) or "[1,2]")
    data["attack_classes"] = json.loads(data.pop("attack_classes_json", None) or "[]")
    data["authorized"] = bool(data["authorized"])
    data["is_demo"] = bool(data.get("is_demo") or 0)
    data["stop_requested"] = bool(data.get("stop_requested") or 0)
    return data


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return _scan_row(row) if row else None


def list_scans_all(limit: int = 100) -> List[Dict[str, Any]]:
    """Every scan on this instance (owner dashboard only)."""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans WHERE client_id IS NULL OR client_id != 'live-demo' "
                            "ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()
        return [_scan_row(r) for r in rows]


def list_scans(limit: int = 50, client_id: Optional[str] = None) -> List[Dict[str, Any]]:
    # Scans are private to the browser (client id) that started them.
    if not client_id:
        return []
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM scans WHERE client_id = ? ORDER BY created_at DESC LIMIT ?", (client_id, limit)
        ).fetchall()
        return [_scan_row(r) for r in rows]


# ------------------------------------------------------------- findings
def add_finding(scan_id: str, finding: Dict[str, Any]) -> int:
    case_file = finding.get("case_file")
    verified = finding.get("verified")
    history = finding.get("remediation_history") or [
        {"state": "Open", "at": _now(), "note": "Finding opened"}
    ]
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO findings
            (scan_id, title, severity, category, cwe, description, evidence, remediation, url, created_at,
             cvss_score, cvss_vector, verified, evidence_hash, case_file_json,
             remediation_state, remediation_history_json, exploit_path_json, standards_json, ready_fix_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                finding.get("title", "Finding"),
                finding.get("severity", "info"),
                finding.get("category"),
                finding.get("cwe"),
                finding.get("description"),
                finding.get("evidence"),
                finding.get("remediation"),
                finding.get("url"),
                _now(),
                finding.get("cvss_score"),
                finding.get("cvss_vector"),
                None if verified is None else (1 if verified else 0),
                finding.get("evidence_hash"),
                json.dumps(case_file, ensure_ascii=False) if case_file is not None else None,
                finding.get("remediation_state") or "Open",
                json.dumps(history, ensure_ascii=False),
                json.dumps(finding.get("exploit_path"), ensure_ascii=False) if finding.get("exploit_path") is not None else None,
                json.dumps(finding.get("standards"), ensure_ascii=False) if finding.get("standards") is not None else None,
                json.dumps(finding.get("ready_fix"), ensure_ascii=False) if finding.get("ready_fix") is not None else None,
            ),
        )
        return int(cur.lastrowid)


UPDATABLE = {
    "severity", "cvss_score", "cvss_vector", "verified", "evidence_hash", "case_file", "evidence",
    "remediation_state", "remediation_history", "exploit_path", "standards", "ready_fix",
}


def update_finding(finding_id: int, **fields: Any) -> None:
    sets, vals = [], []
    for k, v in fields.items():
        if k not in UPDATABLE:
            continue
        if k == "case_file":
            sets.append("case_file_json = ?"); vals.append(json.dumps(v, ensure_ascii=False))
        elif k == "remediation_history":
            sets.append("remediation_history_json = ?"); vals.append(json.dumps(v, ensure_ascii=False))
        elif k == "exploit_path":
            sets.append("exploit_path_json = ?"); vals.append(json.dumps(v, ensure_ascii=False))
        elif k == "standards":
            sets.append("standards_json = ?"); vals.append(json.dumps(v, ensure_ascii=False))
        elif k == "ready_fix":
            sets.append("ready_fix_json = ?"); vals.append(json.dumps(v, ensure_ascii=False))
        elif k == "verified":
            sets.append("verified = ?"); vals.append(None if v is None else (1 if v else 0))
        else:
            sets.append(f"{k} = ?"); vals.append(v)
    if not sets:
        return
    vals.append(finding_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id = ?", vals)


def _finding_row(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    cf = d.pop("case_file_json", None)
    d["case_file"] = json.loads(cf) if cf else None
    _cf = d.get("case_file") or {}
    d["check_type"] = _cf.get("check_type")
    d["check_id"] = _cf.get("check_id")
    _ai = _cf.get("ai") if isinstance(_cf.get("ai"), dict) else {}
    d["ai_verification"] = _ai.get("ai_verification")
    d["poc"] = _ai.get("poc")
    d["ai_status"] = _ai.get("ai_status")
    d["ai_reason"] = _ai.get("ai_reason")
    _rem = _cf.get("ai_remediation") if isinstance(_cf.get("ai_remediation"), dict) else {}
    d["ai_remediation"] = _rem.get("ai_remediation")
    d["ai_remediation_status"] = _rem.get("ai_remediation_status")
    d["ai_remediation_reason"] = _rem.get("ai_remediation_reason")
    d["remediation_history"] = json.loads(d.pop("remediation_history_json", None) or "[]")
    d["exploit_path"] = json.loads(d.pop("exploit_path_json", None) or "null")
    d["standards"] = json.loads(d.pop("standards_json", None) or "null")
    d["ready_fix"] = json.loads(d.pop("ready_fix_json", None) or "null")
    d["remediation_state"] = d.get("remediation_state") or "Open"
    v = d.get("verified")
    d["verified"] = None if v is None else bool(v)
    d["verdict"] = "CONFIRMED" if v == 1 else ("UNVERIFIED" if v == 0 else "PENDING")
    return d


def get_findings(scan_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        return [_finding_row(r) for r in rows]


def get_finding(finding_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return _finding_row(row) if row else None


def append_remediation_event(finding_id: int, state: str, note: str = "") -> Dict[str, Any]:
    f = get_finding(finding_id)
    if not f:
        raise KeyError("finding not found")
    history = list(f.get("remediation_history") or [])
    event = {"state": state, "at": _now(), "note": note}
    history.append(event)
    update_finding(finding_id, remediation_state=state, remediation_history=history)
    return event


# ----------------------------------------------------------------- logs
def add_log(scan_id: str, message: str, level: str = "info") -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO logs (scan_id, level, message, created_at) VALUES (?, ?, ?, ?)",
            (scan_id, level, message, _now()),
        )


def get_logs(scan_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM logs WHERE scan_id = ? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        return [dict(r) for r in rows]


# ----------------------------------------------------------- coverage
def upsert_coverage(
    host: str,
    asset_url: str,
    asset_kind: str,
    state: str,
    scan_id: Optional[str] = None,
    finding_ids: Optional[List[int]] = None,
    notes: str = "",
) -> None:
    now = _now()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, first_seen FROM coverage_assets WHERE host = ? AND asset_url = ?",
            (host, asset_url),
        ).fetchone()
        if row:
            conn.execute(
                """
                UPDATE coverage_assets
                SET asset_kind=?, state=?, scan_id=?, finding_ids_json=?, notes=?, last_seen=?
                WHERE id=?
                """,
                (
                    asset_kind, state, scan_id,
                    json.dumps(finding_ids or []), notes, now, row["id"],
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO coverage_assets
                (host, asset_url, asset_kind, state, scan_id, finding_ids_json, notes, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    host, asset_url, asset_kind, state, scan_id,
                    json.dumps(finding_ids or []), notes, now, now,
                ),
            )


def list_coverage(host: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        if host:
            rows = conn.execute(
                "SELECT * FROM coverage_assets WHERE host = ? ORDER BY last_seen DESC", (host,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM coverage_assets ORDER BY last_seen DESC LIMIT 500"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["finding_ids"] = json.loads(d.pop("finding_ids_json") or "[]")
            out.append(d)
        return out


# ---------------------------------------------------------- ownership
def upsert_ownership_token(host: str, token: str, created_at: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO ownership_tokens (host, token, created_at, verified_at, method)
            VALUES (?, ?, ?, NULL, NULL)
            ON CONFLICT(host) DO UPDATE SET token=excluded.token, created_at=excluded.created_at,
              verified_at=NULL, method=NULL
            """,
            (host, token, created_at),
        )


def get_ownership_token(host: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM ownership_tokens WHERE host = ?", (host,)).fetchone()
        return dict(row) if row else None


def mark_ownership_verified(host: str, method: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE ownership_tokens SET verified_at = ?, method = ? WHERE host = ?",
            (_now(), method, host),
        )


# ------------------------------------------------------- guard blocks
def add_guard_block(scan_id: Optional[str], reason: str, method: str, url: str, pattern: str = "") -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guard_blocks (scan_id, reason, method, url, pattern, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (scan_id, reason, method, url, pattern, _now()),
        )


def list_guard_blocks(scan_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        if scan_id:
            rows = conn.execute(
                "SELECT * FROM guard_blocks WHERE scan_id = ? ORDER BY id DESC LIMIT ?",
                (scan_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM guard_blocks ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


# ------------------------------------------------------------- overview (read-only aggregate)
def get_overview(client_id: Optional[str] = None, all_scans: bool = False) -> Dict[str, Any]:
    """Read-only aggregate for the Mission Control overview. Real rows only, nothing synthesised.

    Findings are counted from the latest *completed* scan of each target, so re-scanning a
    target does not inflate the totals.
    """
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    iso = lambda d: d.isoformat()
    week_ago, stale_before = iso(now - timedelta(days=7)), iso(now - timedelta(minutes=30))
    month_start = iso(now.replace(day=1, hour=0, minute=0, second=0, microsecond=0))

    out: Dict[str, Any] = {
        "generated_at": iso(now), "scope": "all" if all_scans else "client",
        "active": 0, "queued": 0, "stale": 0,
        "targets": 0, "scans_total": 0, "scans_month": 0, "scans_completed": 0,
        "findings": {"open": 0, "open_week": 0, "total": 0, "critical_high": 0, "critical_high_open": 0,
                     "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
        "recent": [],
    }
    if not all_scans and not client_id:
        return out
    # public live-demo scans (client_id 'live-demo') never appear in the owner's history
    where, args = ("WHERE client_id IS NULL OR client_id != 'live-demo'", ()) if all_scans else ("WHERE client_id = ?", (client_id,))
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT id, target_url, status, created_at, updated_at, summary_json FROM scans {where} ORDER BY created_at DESC",
            args,
        ).fetchall()
        out["scans_total"] = len(rows)
        latest: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            st, upd, crt = r["status"], r["updated_at"] or r["created_at"] or "", r["created_at"] or ""
            if crt >= month_start:
                out["scans_month"] += 1
            if st == "completed":
                out["scans_completed"] += 1
                latest.setdefault(r["target_url"], dict(r))
            if st in ("queued", "running"):
                if upd >= stale_before:
                    out["active"] += 1
                    if st == "queued":
                        out["queued"] += 1
                else:
                    out["stale"] += 1
        out["targets"] = len({r["target_url"] for r in rows})
        ids = [v["id"] for v in latest.values()]
        week_ids = {v["id"] for v in latest.values() if (v["created_at"] or "") >= week_ago}
        if ids:
            ph = ",".join("?" * len(ids))
            for f in conn.execute(
                f"SELECT scan_id, lower(severity) AS sev, lower(coalesce(remediation_state,'open')) AS rs, COUNT(*) AS n "
                f"FROM findings WHERE scan_id IN ({ph}) AND verified = 1 GROUP BY 1,2,3", ids
            ).fetchall():
                sev, n, is_open = f["sev"], f["n"], f["rs"] in ("open", "")
                out["findings"]["total"] += n
                if sev == "crit":
                    sev = "critical"
                if sev in ("critical", "high"):
                    out["findings"]["critical_high"] += n
                if is_open:
                    out["findings"]["open"] += n
                    if f["scan_id"] in week_ids:
                        out["findings"]["open_week"] += n
                    if sev in out["findings"]["severity"]:
                        out["findings"]["severity"][sev] += n
                    if sev in ("critical", "high"):
                        out["findings"]["critical_high_open"] += n
        recent = rows[:8]
        counts: Dict[str, int] = {}
        if recent:
            ph = ",".join("?" * len(recent))
            for c in conn.execute(
                f"SELECT scan_id, COUNT(*) AS n FROM findings WHERE scan_id IN ({ph}) GROUP BY scan_id", [r["id"] for r in recent]
            ).fetchall():
                counts[c["scan_id"]] = c["n"]
        for r in recent:
            try:
                summ = json.loads(r["summary_json"] or "{}")
            except Exception:
                summ = {}
            st, upd = r["status"], r["updated_at"] or r["created_at"] or ""
            if st in ("queued", "running") and upd < stale_before:
                st = "interrupted"
            out["recent"].append({
                "id": r["id"], "target_url": r["target_url"], "status": st, "created_at": r["created_at"],
                "findings": counts.get(r["id"], summ.get("findings_count") or 0),
                "mode": summ.get("mode"), "autonomous": bool(summ.get("autonomous")), "risk_level": summ.get("risk_level"),
                "risk_level_en": summ.get("risk_level_en"), "top_cvss": summ.get("top_cvss"),
            })
    return out


def delete_scan(scan_id: str) -> bool:
    """Permanently delete one scan with its findings, logs and guard records. Per-target memory and the
    coverage ledger are aggregates across scans and are kept."""
    with get_conn() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM logs WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM guard_blocks WHERE scan_id = ?", (scan_id,))
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0
