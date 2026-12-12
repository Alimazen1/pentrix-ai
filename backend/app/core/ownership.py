"""
PENTRIX AI - Ownership verification

Before scanning a non-demo target, every user except the instance owner (see owner.py)
must prove control of the target domain with a DNS TXT record:
    <host>  TXT  "pentrix-verify=<token>"
The record is re-checked live (via dnspython, public resolvers) every time a scan starts,
so a scan is only allowed while the domain's DNS still carries the token.
Set PENTRIX_OWNERSHIP_METHODS=dns,file to additionally accept the legacy
/.well-known/pentrix-verify.txt file method (default: dns only).
Demo targets listed in DEMO_SAFE_TARGETS (intentionally vulnerable public labs) skip this step.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import socket
import struct
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx

from .config import DEMO_SAFE_TARGETS, SCAN_TIMEOUT, TLS_VERIFY, USER_AGENT
from . import database as db


def host_of(url_or_host: str) -> str:
    raw = (url_or_host or "").strip().lower()
    if "://" in raw:
        return (urlparse(raw).hostname or "").lower()
    return raw.split("/")[0].split(":")[0]


def _origin(url: str):
    try:
        p = urlparse((url or "").strip())
        if p.scheme not in ("http", "https") or not p.hostname or "@" in (p.netloc or ""):
            return None
        return (p.scheme.lower(), p.hostname.lower().rstrip("."), p.port or (443 if p.scheme.lower() == "https" else 80))
    except ValueError:
        return None


def is_demo_target(url: str) -> bool:
    # Exact scheme+host+port match (a plain string-prefix match accepted look-alikes such as
    # "http://example.com@victim.tld" or "https://example.com.victim.tld").
    o = _origin(url)
    return bool(o) and any(o == _origin(d) for d in DEMO_SAFE_TARGETS)


def issue_token(host: str) -> Dict[str, Any]:
    h = host_of(host)
    if not h:
        raise ValueError("Invalid host")
    existing = db.get_ownership_token(h)
    if existing and existing.get("token"):
        token, now = existing["token"], existing.get("created_at")
    else:
        token = "pxv-" + secrets.token_urlsafe(18)
        now = datetime.now(timezone.utc).isoformat()
        db.upsert_ownership_token(h, token, now)
    return {
        "host": h,
        "token": token,
        "created_at": now,
        "instructions": {
            "dns": f"Create a DNS TXT record on {h} with value:\npentrix-verify={token}",
            **({"file": f"Or create https://{h}/.well-known/pentrix-verify.txt containing exactly:\n{token}"} if "file" in _methods() else {}),
            "note": "The TXT record must stay in place: it is re-checked every time a scan starts.",
        },
    }


def _methods() -> set:
    raw = os.getenv("PENTRIX_OWNERSHIP_METHODS", "dns")
    return {m.strip().lower() for m in raw.split(",") if m.strip()} or {"dns"}


def get_token(host: str) -> Optional[Dict[str, Any]]:
    return db.get_ownership_token(host_of(host))


async def _check_file(host: str, token: str) -> Dict[str, Any]:
    urls = [f"https://{host}/.well-known/pentrix-verify.txt", f"http://{host}/.well-known/pentrix-verify.txt"]
    async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, verify=TLS_VERIFY, follow_redirects=True) as client:
        for url in urls:
            try:
                r = await client.get(url, timeout=SCAN_TIMEOUT)
                if r.status_code == 200 and token in (r.text or ""):
                    return {"ok": True, "method": "file", "url": url, "detail": "Token file matched."}
            except Exception as e:
                last = str(e)
                continue
    return {"ok": False, "method": "file", "detail": "Token file not found or did not contain the token."}


def _build_dns_query(name: str) -> bytes:
    # Minimal DNS TXT query (RFC 1035)
    tid = secrets.randbelow(65536)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".") if p) + b"\x00"
    question = qname + struct.pack("!HH", 16, 1)  # TXT IN
    return header + question


def _parse_dns_txt(data: bytes) -> list:
    if len(data) < 12:
        return []
    ancount = struct.unpack("!H", data[6:8])[0]
    # skip header + question
    i = 12
    while i < len(data) and data[i] != 0:
        i += 1 + data[i]
    i += 5  # null + type + class
    out = []
    for _ in range(ancount):
        if i >= len(data):
            break
        if data[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while i < len(data) and data[i] != 0:
                i += 1 + data[i]
            i += 1
        if i + 10 > len(data):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[i:i + 10])
        i += 10
        rdata = data[i:i + rdlen]
        i += rdlen
        if rtype == 16:
            # TXT: one or more length-prefixed strings
            j = 0
            parts = []
            while j < len(rdata):
                ln = rdata[j]
                j += 1
                parts.append(rdata[j:j + ln].decode("utf-8", "replace"))
                j += ln
            out.append("".join(parts))
    return out


async def _check_dns(host: str, token: str) -> Dict[str, Any]:
    expected = f"pentrix-verify={token}"
    loop = asyncio.get_running_loop()

    def _lookup() -> list:
        query = _build_dns_query(host)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)
        try:
            for resolver in ("8.8.8.8", "1.1.1.1"):
                try:
                    sock.sendto(query, (resolver, 53))
                    data, _ = sock.recvfrom(2048)
                    return _parse_dns_txt(data)
                except Exception:
                    continue
            return []
        finally:
            sock.close()

    def _lookup_dnspython() -> list:
        import dns.resolver  # dnspython
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        res.lifetime = 6.0
        try:
            ans = res.resolve(host, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]

    try:
        try:
            records = await loop.run_in_executor(None, _lookup_dnspython)
        except ImportError:
            records = await loop.run_in_executor(None, _lookup)
    except Exception as e:
        return {"ok": False, "method": "dns", "detail": f"DNS lookup failed: {e}"}
    for rec in records:
        if rec.strip() == expected:
            return {"ok": True, "method": "dns", "detail": f"TXT record matched: {rec[:120]}", "records": records}
    return {"ok": False, "method": "dns", "detail": "No matching pentrix-verify TXT record.", "records": records}


async def verify(host: str, token: Optional[str] = None) -> Dict[str, Any]:
    h = host_of(host)
    row = db.get_ownership_token(h)
    tok = token or (row or {}).get("token")
    if not tok:
        return {"ok": False, "host": h, "detail": "No ownership token issued for this host. Call /api/ownership/issue first."}
    methods = _methods()
    file_r = {"ok": False, "method": "file", "detail": "File method disabled on this instance (DNS TXT required)."}
    if "file" in methods:
        file_r = await _check_file(h, tok)
        if file_r["ok"]:
            db.mark_ownership_verified(h, "file")
            return {"ok": True, "host": h, "token": tok, **file_r}
    dns_r = await _check_dns(h, tok)
    if dns_r["ok"]:
        db.mark_ownership_verified(h, "dns")
        return {"ok": True, "host": h, "token": tok, **dns_r}
    return {
        "ok": False,
        "host": h,
        "token": tok,
        "file": file_r,
        "dns": dns_r,
        "detail": "Ownership not proven. Publish the DNS TXT record pentrix-verify=<token> on the host, then retry.",
    }


async def require_for_scan(target_url: str, owner: bool = False) -> Dict[str, Any]:
    """Return {ok, demo, owner, ...}. Raises nothing; caller decides."""
    if owner:
        return {"ok": True, "demo": False, "owner": True, "host": host_of(target_url),
                "method": "owner", "detail": "Owner instance — DNS ownership verification bypassed."}
    if is_demo_target(target_url):
        return {"ok": True, "demo": True, "detail": "Demo target — ownership proof skipped.", "label": "Demo target"}
    h = host_of(target_url)
    row = db.get_ownership_token(h)
    if row and row.get("token"):
        # Always re-check live: the TXT record must be present when the scan starts.
        result = await verify(h, row["token"])
        if result.get("ok"):
            return {"ok": True, "demo": False, **result}
        return {"ok": False, "demo": False, "host": h, **result}
    return {
        "ok": False,
        "demo": False,
        "host": h,
        "detail": "Ownership proof required. Issue a token in the Ownership page (or /api/ownership/issue), "
                  "publish it as a DNS TXT record pentrix-verify=<token> on the host, then start the scan.",
    }
