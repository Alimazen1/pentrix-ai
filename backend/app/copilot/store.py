"""Copilot persistence: conversations, messages, admin settings, retention and rate limiting.

Conversations belong to a workspace key (see workspace.py) and are only ever read or deleted through
that key. Message content is stored as written (the user's own question / the answer shown to them);
report data sent to the model is rebuilt per turn and is not stored.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional

from ..core.database import get_conn

SCHEMA = """
CREATE TABLE IF NOT EXISTS copilot_conversations (
    id TEXT PRIMARY KEY,
    workspace TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    page TEXT,
    scan_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_copilot_conv_ws ON copilot_conversations(workspace, updated_at);
CREATE TABLE IF NOT EXISTS copilot_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL,
    role TEXT NOT NULL,              -- user | assistant
    content TEXT NOT NULL,
    mode TEXT,                       -- ai | local | refusal (assistant only)
    model TEXT,
    sources_json TEXT DEFAULT '[]',
    usage_json TEXT DEFAULT '{}',
    status TEXT DEFAULT 'complete',  -- complete | stopped | error
    created_at TEXT NOT NULL,
    FOREIGN KEY(conversation_id) REFERENCES copilot_conversations(id)
);
CREATE INDEX IF NOT EXISTS ix_copilot_msg_conv ON copilot_messages(conversation_id, id);
CREATE TABLE IF NOT EXISTS copilot_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_init_lock = threading.Lock()
_initialized = False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def init() -> None:
    global _initialized
    with _init_lock:
        if _initialized:
            return
        with get_conn() as conn:
            conn.executescript(SCHEMA)
        _initialized = True
    purge_expired()


# ------------------------------------------------------------------ admin settings (owner only)
DEFAULTS: Dict[str, Any] = {
    "enabled": os.getenv("PENTRIX_COPILOT_ENABLED", "1") == "1",
    "model": os.getenv("PENTRIX_COPILOT_MODEL", "").strip(),       # empty -> the shared LLM model
    "max_tokens": int(os.getenv("PENTRIX_COPILOT_MAX_TOKENS", "1100")),
    "retention_days": int(os.getenv("PENTRIX_COPILOT_RETENTION_DAYS", "30")),
}
ALLOWED_ADMIN_KEYS = {"enabled": bool, "model": str, "max_tokens": int, "retention_days": int}


def get_settings() -> Dict[str, Any]:
    init()
    out = dict(DEFAULTS)
    with get_conn() as conn:
        for r in conn.execute("SELECT key, value FROM copilot_settings").fetchall():
            if r["key"] in ALLOWED_ADMIN_KEYS:
                try:
                    out[r["key"]] = json.loads(r["value"])
                except ValueError:
                    pass
    out["max_tokens"] = max(200, min(4000, int(out.get("max_tokens") or 1100)))
    out["retention_days"] = max(0, min(365, int(out.get("retention_days") or 0)))
    return out


def update_settings(changes: Dict[str, Any]) -> Dict[str, Any]:
    init()
    with get_conn() as conn:
        for k, v in changes.items():
            if k not in ALLOWED_ADMIN_KEYS:
                continue
            conn.execute("INSERT INTO copilot_settings(key, value) VALUES(?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (k, json.dumps(v)))
    return get_settings()


# ------------------------------------------------------------------ conversations
def create_conversation(workspace: str, title: str = "", page: str = "", scan_id: Optional[str] = None) -> Dict[str, Any]:
    init()
    cid = uuid.uuid4().hex
    now = _now()
    with get_conn() as conn:
        conn.execute("INSERT INTO copilot_conversations(id, workspace, title, page, scan_id, created_at, updated_at) "
                     "VALUES(?,?,?,?,?,?,?)", (cid, workspace, title[:120], page[:40], scan_id, now, now))
    return get_conversation(workspace, cid) or {}


def get_conversation(workspace: str, conversation_id: str) -> Optional[Dict[str, Any]]:
    init()
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM copilot_conversations WHERE id = ? AND workspace = ?",
                         (conversation_id, workspace)).fetchone()
        return dict(r) if r else None


def list_conversations(workspace: str, limit: int = 50) -> List[Dict[str, Any]]:
    init()
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM copilot_messages m WHERE m.conversation_id = c.id) AS messages "
            "FROM copilot_conversations c WHERE workspace = ? ORDER BY updated_at DESC LIMIT ?",
            (workspace, limit)).fetchall()
        return [dict(r) for r in rows]


def touch(conversation_id: str, title: Optional[str] = None) -> None:
    with get_conn() as conn:
        if title:
            conn.execute("UPDATE copilot_conversations SET updated_at = ?, title = CASE WHEN title = '' THEN ? ELSE title END "
                         "WHERE id = ?", (_now(), title[:120], conversation_id))
        else:
            conn.execute("UPDATE copilot_conversations SET updated_at = ? WHERE id = ?", (_now(), conversation_id))


def delete_conversation(workspace: str, conversation_id: str) -> bool:
    init()
    with get_conn() as conn:
        r = conn.execute("SELECT id FROM copilot_conversations WHERE id = ? AND workspace = ?",
                         (conversation_id, workspace)).fetchone()
        if not r:
            return False
        conn.execute("DELETE FROM copilot_messages WHERE conversation_id = ?", (conversation_id,))
        conn.execute("DELETE FROM copilot_conversations WHERE id = ?", (conversation_id,))
        return True


def delete_all(workspace: str) -> int:
    init()
    with get_conn() as conn:
        ids = [r["id"] for r in conn.execute("SELECT id FROM copilot_conversations WHERE workspace = ?", (workspace,)).fetchall()]
        for cid in ids:
            conn.execute("DELETE FROM copilot_messages WHERE conversation_id = ?", (cid,))
        conn.execute("DELETE FROM copilot_conversations WHERE workspace = ?", (workspace,))
        return len(ids)


# ------------------------------------------------------------------ messages
def add_message(conversation_id: str, role: str, content: str, *, mode: Optional[str] = None, model: str = "",
                sources: Optional[List[Dict[str, Any]]] = None, usage: Optional[Dict[str, Any]] = None,
                status: str = "complete") -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO copilot_messages(conversation_id, role, content, mode, model, sources_json, usage_json, status, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (conversation_id, role, content, mode, model, json.dumps(sources or []), json.dumps(usage or {}), status, _now()))
        return int(cur.lastrowid)


def get_messages(workspace: str, conversation_id: str) -> List[Dict[str, Any]]:
    if not get_conversation(workspace, conversation_id):
        return []
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM copilot_messages WHERE conversation_id = ? ORDER BY id ASC",
                            (conversation_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["sources"] = json.loads(d.pop("sources_json") or "[]")
        d["usage"] = json.loads(d.pop("usage_json") or "{}")
        out.append(d)
    return out


def delete_last_assistant(workspace: str, conversation_id: str) -> Optional[str]:
    """For 'regenerate': drop the last assistant reply and return the user question it answered."""
    msgs = get_messages(workspace, conversation_id)
    if not msgs or msgs[-1]["role"] != "assistant":
        return None
    with get_conn() as conn:
        conn.execute("DELETE FROM copilot_messages WHERE id = ?", (msgs[-1]["id"],))
    users = [m for m in msgs[:-1] if m["role"] == "user"]
    if not users:
        return None
    with get_conn() as conn:   # the question is re-asked, so remove it too (service re-adds it)
        conn.execute("DELETE FROM copilot_messages WHERE id = ?", (users[-1]["id"],))
    return users[-1]["content"]


# ------------------------------------------------------------------ retention
def purge_expired() -> int:
    days = DEFAULTS["retention_days"]
    try:
        with get_conn() as conn:
            r = conn.execute("SELECT value FROM copilot_settings WHERE key = 'retention_days'").fetchone()
            if r:
                days = int(json.loads(r["value"]))
    except Exception:  # noqa: BLE001 - table may not exist yet
        pass
    if not days or days <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with get_conn() as conn:
        ids = [r["id"] for r in conn.execute("SELECT id FROM copilot_conversations WHERE updated_at < ?", (cutoff,)).fetchall()]
        for cid in ids:
            conn.execute("DELETE FROM copilot_messages WHERE conversation_id = ?", (cid,))
            conn.execute("DELETE FROM copilot_conversations WHERE id = ?", (cid,))
    return len(ids)


# ------------------------------------------------------------------ rate limits and cost caps
# Per workspace + per IP short windows, per-IP and global DAILY caps on AI answers (the global count is
# persisted in copilot_settings so a restart does not reset it), and a cap on concurrent AI streams.
# Over any AI cap Copilot answers from the local report summary instead of failing.
def _ienv(name: str, default: int) -> int:
    try:
        return max(0, int(os.getenv(name, str(default))))
    except ValueError:
        return default


RATE_PER_WINDOW = _ienv("PENTRIX_COPILOT_RATE", 20)
RATE_WINDOW = max(1, _ienv("PENTRIX_COPILOT_RATE_WINDOW", 300))
IP_RATE_PER_WINDOW = _ienv("PENTRIX_COPILOT_IP_RATE", 30)
DAILY_CAP = _ienv("PENTRIX_COPILOT_DAILY_CAP", 300)           # AI answers per UTC day, whole instance
IP_DAILY_CAP = _ienv("PENTRIX_COPILOT_IP_DAILY_CAP", 40)      # AI answers per UTC day, per client IP
MAX_CONCURRENT_AI = max(1, _ienv("PENTRIX_COPILOT_MAX_CONCURRENT", 4))
_hits: Dict[str, Deque[float]] = {}
_hits_lock = threading.Lock()
_ip_day: Dict[str, int] = {}
_ip_day_key = ""
_inflight = 0


def _window_ok(key: str, now: float, limit: int) -> Optional[int]:
    q = _hits.setdefault(key, deque())
    while q and now - q[0] > RATE_WINDOW:
        q.popleft()
    if limit and len(q) >= limit:
        return int(RATE_WINDOW - (now - q[0])) + 1
    return None


def rate_check(workspace: str, ip: str = "") -> Optional[int]:
    """Record a hit for the workspace and the client IP; return seconds to wait if either is over its limit."""
    now = time.monotonic()
    with _hits_lock:
        w = _window_ok("w:" + workspace, now, RATE_PER_WINDOW)
        p = _window_ok("i:" + ip, now, IP_RATE_PER_WINDOW) if ip else None
        if w or p:
            return max(w or 0, p or 0)
        _hits["w:" + workspace].append(now)
        if ip:
            _hits["i:" + ip].append(now)
        if len(_hits) > 20000:
            _hits.clear()
        return None


def rate_reset() -> None:
    global _inflight, _ip_day_key
    with _hits_lock:
        _hits.clear()
        _ip_day.clear()
        _ip_day_key = ""
        _inflight = 0


def _day() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d")


def ai_used_today() -> int:
    init()
    with get_conn() as conn:
        r = conn.execute("SELECT value FROM copilot_settings WHERE key = ?", ("ai_used_" + _day(),)).fetchone()
    try:
        return int(r["value"]) if r else 0
    except (TypeError, ValueError):
        return 0


def ai_budget_take(ip: str, is_owner: bool = False) -> Optional[str]:
    """Reserve one AI answer. Returns None if allowed, else 'daily_cap' | 'ip_daily_cap'.
    The instance owner is never blocked (but is counted)."""
    global _ip_day_key
    init()
    day = _day()
    with _hits_lock:
        if _ip_day_key != day:
            _ip_day.clear()
            _ip_day_key = day
        if not is_owner and ip and IP_DAILY_CAP and _ip_day.get(ip, 0) >= IP_DAILY_CAP:
            return "ip_daily_cap"
        with get_conn() as conn:
            r = conn.execute("SELECT value FROM copilot_settings WHERE key = ?", ("ai_used_" + day,)).fetchone()
            used = int(r["value"]) if r else 0
            if not is_owner and DAILY_CAP and used >= DAILY_CAP:
                return "daily_cap"
            conn.execute("INSERT INTO copilot_settings(key, value) VALUES(?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("ai_used_" + day, str(used + 1)))
            conn.execute("DELETE FROM copilot_settings WHERE key LIKE 'ai_used_%' AND key < ?", ("ai_used_" + day,))
        if ip:
            _ip_day[ip] = _ip_day.get(ip, 0) + 1
    return None


def ai_budget_refund(ip: str) -> None:
    """Give the reservation back when the provider failed before producing any text (no cost incurred)."""
    day = _day()
    with _hits_lock:
        with get_conn() as conn:
            r = conn.execute("SELECT value FROM copilot_settings WHERE key = ?", ("ai_used_" + day,)).fetchone()
            if r and int(r["value"]) > 0:
                conn.execute("UPDATE copilot_settings SET value = ? WHERE key = ?", (str(int(r["value"]) - 1), "ai_used_" + day))
        if ip and _ip_day.get(ip, 0) > 0:
            _ip_day[ip] -= 1


def ai_slot_acquire() -> bool:
    global _inflight
    with _hits_lock:
        if _inflight >= MAX_CONCURRENT_AI:
            return False
        _inflight += 1
        return True


def ai_slot_release() -> None:
    global _inflight
    with _hits_lock:
        _inflight = max(0, _inflight - 1)


def usage_summary() -> Dict[str, Any]:
    return {"ai_answers_today": ai_used_today(), "daily_cap": DAILY_CAP, "ip_daily_cap": IP_DAILY_CAP,
            "max_concurrent": MAX_CONCURRENT_AI, "in_flight": _inflight,
            "rate": {"per_workspace": RATE_PER_WINDOW, "per_ip": IP_RATE_PER_WINDOW, "window_seconds": RATE_WINDOW}}


_last_purge = 0.0


def maybe_purge() -> None:
    """Retention cleanup at most once an hour (also runs at start-up). Touches only the copilot tables."""
    global _last_purge
    now = time.monotonic()
    if now - _last_purge < 3600:
        return
    _last_purge = now
    try:
        purge_expired()
    except Exception:   # noqa: BLE001
        pass
