"""
PENTRIX AI - authenticated scanning session.

Carries an optional authenticated session (cookies and/or headers, e.g. Authorization: Bearer ...)
so that every engine - recon, built-in checks, katana crawl, asset discovery, nuclei, the aggressive
harvester/checks and sqlmap - can test the target AS A LOGGED-IN USER and reach pages/endpoints that
require auth.

SECURITY: supplied credentials are SECRETS. They live in memory for the duration of the scan only,
are NEVER logged, NEVER written to the DB / findings / case files, and NEVER echoed in reports.
Authorization / Cookie values are redacted in any stored request evidence (redact_headers) and in any
engine command line we log (redact_arg). The session is only ever sent to IN-SCOPE hosts - the
fetchers merge it after the scope guard has confirmed the host, so it never reaches third parties.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .config import SCAN_TIMEOUT, USER_AGENT

LogFn = Any

# Header names whose VALUES must never be logged / stored.
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
                     "x-access-token", "proxy-authorization", "x-csrf-token", "x-xsrf-token"}


@dataclass
class AuthSession:
    kind: str = "none"                 # none | session | form | bearer
    cookie: str = ""                   # "name=value; name2=value2"
    headers: Dict[str, str] = field(default_factory=dict)   # extra request headers (may hold Authorization)
    authenticated: bool = False
    login_url: str = ""
    note: str = ""

    def as_dict(self) -> Dict[str, str]:
        """Headers to merge into an IN-SCOPE request (python httpx clients)."""
        h = {k: v for k, v in (self.headers or {}).items() if k and v}
        if self.cookie:
            h["Cookie"] = self.cookie
        return h

    def header_list(self) -> List[str]:
        """'K: V' strings for CLI engines (nuclei/katana/ffuf/httpx -H)."""
        return [f"{k}: {v}" for k, v in self.as_dict().items()]

    def active(self) -> bool:
        return bool(self.authenticated and self.as_dict())


def redact_headers(headers: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Redact sensitive header VALUES for storage/evidence."""
    out: Dict[str, Any] = {}
    for k, v in (headers or {}).items():
        out[k] = "<redacted>" if str(k).lower() in SENSITIVE_HEADERS else v
    return out


def redact_arg(arg: str) -> str:
    """Redact a 'Header: value' (or cookie) inside a logged CLI argument."""
    s = str(arg)
    m = re.match(r"(?i)^\s*(authorization|cookie|x-api-key|x-auth-token|x-access-token|"
                 r"proxy-authorization|x-csrf-token|x-xsrf-token)\s*:\s*", s)
    if m:
        return f"{m.group(1)}: <redacted>"
    # also handle sqlmap-style --cookie=... if ever logged
    s = re.sub(r"(?i)(--cookie[=\s])\S+", r"\1<redacted>", s)
    return s


def redact_args(args: List[str]) -> List[str]:
    """Redact sensitive CLI args, including values that follow a flag (e.g. --cookie <value>)."""
    out: List[str] = []
    value_flags = {"--cookie", "-b", "--header", "-H"}
    prev = ""
    for a in args:
        sa = str(a)
        if prev in value_flags and prev in ("--cookie", "-b"):
            out.append("<redacted>")
        else:
            out.append(redact_arg(sa))
        prev = sa
    return out


def _cookie_str_from_jar(client) -> str:
    try:
        return "; ".join(f"{c.name}={c.value}" for c in client.cookies.jar if c.value is not None)
    except Exception:
        return ""


def build_session(payload: Optional[Dict[str, Any]]) -> AuthSession:
    """Build a raw/bearer session from the request payload (no network). Form login is separate."""
    if not payload:
        return AuthSession()
    kind = (payload.get("kind") or "").lower().strip()
    headers = {str(k): str(v) for k, v in (payload.get("headers") or {}).items() if k and v is not None}
    cookie = (payload.get("cookies") or "").strip()
    bearer = (payload.get("bearer_token") or "").strip()
    if bearer and not any(k.lower() == "authorization" for k in headers):
        headers["Authorization"] = f"Bearer {bearer}"
    authed = bool(cookie or headers)
    if not kind:
        kind = "form" if payload.get("login_url") else ("bearer" if bearer else ("session" if authed else "none"))
    return AuthSession(kind=kind, cookie=cookie, headers=headers, authenticated=authed,
                       login_url=(payload.get("login_url") or ""))


async def perform_form_login(client, guard, payload: Dict[str, Any], base: AuthSession,
                             log: LogFn = None) -> AuthSession:
    """POST a form login, capture the resulting cookies, detect obvious failure.

    client: the shared httpx.AsyncClient. guard: ScopeGuard (login_url must be in scope)."""
    log = log or (lambda m, l="info": None)
    login_url = (payload.get("login_url") or "").strip()
    if not login_url:
        return base
    # scope-guard the login URL - never POST credentials off-scope
    try:
        await guard.check(login_url)
    except Exception as e:
        log(f"Authenticated scan: login URL is out of scope - form login skipped ({e}).", "warn")
        return AuthSession(kind="form", authenticated=False, login_url=login_url,
                           note="login URL out of scope")
    ufield = payload.get("username_field") or "username"
    pfield = payload.get("password_field") or "password"
    form = {ufield: payload.get("username") or "", pfield: payload.get("password") or ""}
    for k, v in (payload.get("extra_fields") or {}).items():
        form[str(k)] = str(v)
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(base.headers or {})
    host = (urlparse(login_url).hostname or "").lower()
    try:
        client.cookies.clear()
        resp = await client.request("POST", login_url, data=form, headers=hdrs,
                                    timeout=SCAN_TIMEOUT, follow_redirects=True)
    except Exception as e:
        log(f"Authenticated scan: form login request failed ({type(e).__name__}).", "warn")
        return AuthSession(kind="form", authenticated=False, login_url=login_url, note="login request failed")
    cookie_str = _cookie_str_from_jar(client)
    client.cookies.clear()
    # failure heuristics (never log credentials / bodies)
    body = ""
    try:
        body = (resp.text or "")[:200_000].lower()
    except Exception:
        body = ""
    still_login = ('type="password"' in body or "type='password'" in body or
                   (pfield.lower() in body and "password" in body))
    failed = resp.status_code in (401, 403) or (not cookie_str and (resp.status_code >= 400 or still_login))
    headers = dict(base.headers or {})
    if failed:
        log(f"Authenticated scan: form login to {host} appears to have FAILED "
            f"(HTTP {resp.status_code}, {'no session cookie' if not cookie_str else 'still on login page'}). "
            f"Continuing UNAUTHENTICATED.", "warn")
        return AuthSession(kind="form", cookie="", headers=headers, authenticated=bool(headers),
                           login_url=login_url, note=f"login failed (HTTP {resp.status_code})")
    log(f"Authenticated scan: form login to {host} succeeded; session cookie captured "
        f"({cookie_str.count('=')} cookie(s)).", "success")
    return AuthSession(kind="form", cookie=cookie_str, headers=headers, authenticated=True,
                       login_url=login_url, note="login ok")
