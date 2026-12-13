"""Copilot workspace identity.

PENTRIX has no user accounts. A browser's scans belong to its random client id (144-bit, created in the
browser, sent as X-Pentrix-Client). For Copilot that header alone is not trusted: the server also requires
a signed, HttpOnly, SameSite=Strict cookie that it issued for that same client id. So
  * another site cannot drive Copilot for a visitor (cross-site requests carry no SameSite=Strict cookie,
    and the API's CORS policy sends no credentials);
  * a forged or copied header without the matching server signature is refused;
  * the instance owner (owner token / owner session) gets the "owner" workspace, which sees all scans.
The workspace key stored with conversations is a one-way hash of the client id, never the id itself.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from fastapi import Request

from ..core import owner as owner_auth
from ..core.config import DATA_DIR

COOKIE = "px_copilot"
_CID_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")
_secret_cache: Optional[bytes] = None


def _secret() -> bytes:
    """Server signing key: PENTRIX_COPILOT_SECRET, else a random key persisted once in the data dir."""
    global _secret_cache
    if _secret_cache:
        return _secret_cache
    env = (os.getenv("PENTRIX_COPILOT_SECRET") or "").strip()
    if len(env) >= 32:
        _secret_cache = env.encode()
        return _secret_cache
    p = Path(DATA_DIR) / "copilot.secret"
    try:
        if p.exists() and len(p.read_bytes()) >= 32:
            _secret_cache = p.read_bytes().strip()
            return _secret_cache
        key = secrets.token_hex(32).encode()
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        _secret_cache = key
    except OSError:
        _secret_cache = secrets.token_hex(32).encode()   # per-process fallback (cookies reset on restart)
    return _secret_cache


def sign(client_id: str) -> str:
    return hmac.new(_secret(), ("copilot:" + client_id).encode(), hashlib.sha256).hexdigest()


def cookie_value(client_id: str) -> str:
    return sign(client_id)


def header_client_id(request: Request) -> Optional[str]:
    cid = (request.headers.get("x-pentrix-client") or "").strip()
    return cid if _CID_RE.fullmatch(cid) else None


@dataclass
class Workspace:
    key: str                         # stored with conversations ("owner" or "c:<hash>")
    client_id: Optional[str]         # used only to look up this browser's own scans
    is_owner: bool

    @property
    def label(self) -> str:
        return "owner" if self.is_owner else "browser"


def resolve(request: Request) -> Optional[Workspace]:
    """The caller's workspace, or None when the request is not authorized for Copilot."""
    if owner_auth.is_owner(request):
        return Workspace(key="owner", client_id=None, is_owner=True)
    cid = header_client_id(request)
    if not cid:
        return None
    got = request.cookies.get(COOKIE) or ""
    if not got or not hmac.compare_digest(got, cookie_value(cid)):
        return None
    return Workspace(key="c:" + hashlib.sha256(cid.encode()).hexdigest()[:40], client_id=cid, is_owner=False)
