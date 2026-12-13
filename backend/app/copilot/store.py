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


# ------------------------------------------------------------------ rate limiting (in memory, per workspace)
RATE_PER_WINDOW = int(os.getenv("PENTRIX_COPILOT_RATE", "20"))
RATE_WINDOW = int(os.getenv("PENTRIX_COPILOT_RATE_WINDOW", "300"))
_hits: Dict[str, Deque[float]] = {}
_hits_lock = threading.Lock()


def rate_check(workspace: str) -> Optional[int]:
    """Record a hit; return seconds to wait if over the limit, else None."""
    now = time.monotonic()
    with _hits_lock:
        q = _hits.setdefault(workspace, deque())
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_PER_WINDOW:
            return int(RATE_WINDOW - (now - q[0])) + 1
        q.append(now)
        if len(_hits) > 10000:
            _hits.clear()
        return None


def rate_reset() -> None:
    with _hits_lock:
        _hits.clear()
