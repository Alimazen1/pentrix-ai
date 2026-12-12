"""
PENTRIX AI - Owner instance privilege

The owner of this deployment (configured with PENTRIX_OWNER_TOKEN in /opt/pentrix/.env)
may start scans without DNS ownership verification. Everyone else must prove control of
the target domain with a DNS TXT record first (see ownership.py).

The owner authenticates either by:
  * POST /api/owner/login {"token": "..."} -> sets an HttpOnly, Secure, SameSite=Strict cookie, or
  * sending the header  X-Pentrix-Owner-Token: <token>  on API calls (CLI / scripts).
"""
from __future__ import annotations

import hashlib
import hmac
import os

from fastapi import Request

COOKIE_NAME = "pentrix_owner"
HEADER_NAME = "x-pentrix-owner-token"
COOKIE_MAX_AGE = 60 * 60 * 24 * 30  # 30 days


def _token() -> str:
    return os.getenv("PENTRIX_OWNER_TOKEN", "").strip()


def enabled() -> bool:
    # Refuse weak / missing tokens: owner mode only works with a long random secret.
    return len(_token()) >= 32


def check_token(candidate: str) -> bool:
    if not enabled() or not candidate:
        return False
    return hmac.compare_digest(candidate.strip().encode(), _token().encode())


def session_value() -> str:
    # Derived from the token, so rotating the token in .env invalidates every owner session.
    return hmac.new(_token().encode(), b"pentrix-owner-session-v1", hashlib.sha256).hexdigest()


def is_owner(request: Request) -> bool:
    if not enabled():
        return False
    hdr = request.headers.get(HEADER_NAME)
    if hdr and check_token(hdr):
        return True
    cookie = request.cookies.get(COOKIE_NAME)
    return bool(cookie) and hmac.compare_digest(cookie.encode(), session_value().encode())
