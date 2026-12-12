"""
PENTRIX AI - probe assertions.

A probe is a GET request plus an *assertion* describing what the response must look like for
the finding to hold. The very same `evaluate()` is used by the scanner (original detection) and
by the verification gate (replay), so a replay is a true re-execution of the original test.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Tuple

from ..core.net import Fetched

EVIL_ORIGIN = "https://evil-pentrix-test.example"
XSS_PAYLOAD = "<pentrixxss>"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def header_missing(headers: Dict[str, str], header: str) -> bool:
    """True when a protective header is absent (CSP frame-ancestors also satisfies X-Frame-Options)."""
    h = {k.lower(): v for k, v in headers.items()}
    if header == "x-frame-options":
        csp = h.get("content-security-policy", "")
        if "frame-ancestors" in csp.lower():
            return False
    return header not in h


def _cookie_flag_missing(f: Fetched, name: str, flag: str) -> bool:
    for sc in f.set_cookies:
        cname = sc.split("=", 1)[0].strip() if "=" in sc else ""
        if cname == name:
            return flag.lower() not in sc.lower()
    return False  # cookie not present on replay -> cannot confirm


def evaluate(assertion: Dict[str, Any], f: Fetched) -> Tuple[bool, str, str]:
    """Return (matched, evidence_artifact, human_excerpt)."""
    t = assertion["type"]

    if t == "header_absent":
        hdr = assertion["header"]
        ok = header_missing(f.headers, hdr)
        return ok, f"header-absent:{hdr};status={f.status}", f"'{hdr}' absent in HTTP {f.status} response"

    if t == "header_present":
        hdr = assertion["header"]
        val = f.headers.get(hdr)
        ok = val is not None
        return ok, f"header-present:{hdr}={val}", f"{hdr}: {val}"

    if t == "cookie_flag":
        ok = _cookie_flag_missing(f, assertion["cookie"], assertion["flag"])
        return ok, f"cookie:{assertion['cookie']};missing:{assertion['flag']}", (
            f"Set-Cookie '{assertion['cookie']}' lacks {assertion['flag']}"
        )

    if t == "status_body":
        ok = f.status == assertion.get("status", 200)
        text = f.text[:6000]
        if ok and assertion.get("regex"):
            ok = re.search(assertion["regex"], text, re.I | re.M) is not None
        if ok and assertion.get("text_only"):
            ok = f.headers.get("content-type", "").startswith("text")
        if ok and assertion.get("min_len"):
            ok = len(text) >= assertion["min_len"]
        sample = re.sub(r"\s+", " ", text[:240])
        return ok, f"status_body:{assertion.get('regex')}:{f.status}", f"HTTP {f.status}; sample: {sample!r}"

    if t == "cors_reflect":
        origin = assertion["origin"]
        acao = f.headers.get("access-control-allow-origin", "")
        acac = f.headers.get("access-control-allow-credentials", "")
        ok = acao == origin or acao == "*"
        return ok, f"cors:{acao};creds={acac.lower()}", f"ACAO={acao!r}, ACAC={acac!r}"

    if t == "body_contains":
        needle = assertion["needle"]
        idx = f.text.find(needle)
        ok = idx >= 0
        excerpt = f.text[max(0, idx - 40): idx + len(needle) + 40] if ok else ""
        return ok, f"reflect:{needle};status={f.status}", f"...{excerpt}..." if ok else "marker not reflected"

    if t == "body_regex":
        pat = assertion["pattern"]
        m = re.search(pat, f.text[:200_000], re.I)
        ok = m is not None
        excerpt = f.text[max(0, m.start() - 40): m.end() + 60] if m else ""
        return ok, f"bodyregex:{pat};status={f.status}", re.sub(r"\s+", " ", excerpt)

    if t == "http_no_https":
        ok = f.url.lower().startswith("http://")
        return ok, f"http-no-https;final-scheme={f.url.split(':')[0]}", f"Final URL after redirects: {f.url}"

    if t == "tech_version":
        # Version-based CVE evidence: the same product + version must still be advertised
        # (banner headers, or the product name next to the version string in the body).
        ver = re.escape(assertion["version"])
        name = assertion.get("name_regex") or re.escape(assertion.get("product_key") or "")
        for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
            val = f.headers.get(h) or ""
            if re.search(ver, val) and (h == "x-aspnet-version" or re.search(name, val, re.I)):
                return True, f"tech_version:{assertion.get('product_key')}:{assertion['version']}", f"{h}: {val}"
        m = re.search(rf"(?:{name})[^<>\n]{{0,60}}?{ver}(?![\d])|{ver}[^<>\n]{{0,20}}?(?:{name})", f.text[:400_000], re.I)
        if m:
            ex = re.sub(r"\s+", " ", f.text[max(0, m.start() - 30): m.end() + 30])
            return True, f"tech_version:{assertion.get('product_key')}:{assertion['version']}", ex
        return False, f"tech_version-missing:{assertion.get('product_key')}", "version evidence no longer advertised"

    return False, f"unknown:{t}", "unsupported assertion"
