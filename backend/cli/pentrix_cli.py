#!/usr/bin/env python3
"""
PENTRIX AI — command-line client

Drives the existing HTTP API (same surface as the web console). Does not change
scan behaviour. Secrets (owner token, auth credentials) stay in memory / env and
are never written to disk or echoed.

Examples:
  pentrix health
  pentrix meta
  pentrix scan https://demo.testfire.net --mode light --authorized --wait
  pentrix status <scan_id>
  pentrix list
  pentrix report <scan_id> --format pdf --out report.pdf
  pentrix stop <scan_id>

Environment:
  PENTRIX_API              Base URL (default https://pentrix.dev)
  PENTRIX_OWNER_TOKEN      Owner token (also --owner-token); never printed
  PENTRIX_CLIENT_ID        Optional stable client id for scan scoping
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

try:
    import httpx
except ImportError:  # pragma: no cover
    sys.stderr.write("pentrix: httpx is required (install with: pip install httpx)\n")
    raise SystemExit(2)

__version__ = "1.0.0"

DEFAULT_API = "https://pentrix.dev"
TERMINAL = frozenset({"completed", "failed", "stopped", "error"})


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _redact(s: str) -> str:
    if not s:
        return s
    if len(s) <= 8:
        return "***"
    return s[:3] + "…" + s[-2:]


def eprint(*a: Any, **k: Any) -> None:
    print(*a, file=sys.stderr, **k)


def die(msg: str, code: int = 1) -> None:
    eprint(f"pentrix: {msg}")
    raise SystemExit(code)


class ApiError(Exception):
    def __init__(self, status: int, detail: Any):
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status}: {detail}")


class Client:
    def __init__(self, base: str, owner_token: Optional[str] = None, client_id: Optional[str] = None,
                 timeout: float = 60.0):
        self.base = base.rstrip("/") + "/"
        self.owner_token = (owner_token or "").strip() or None
        self.client_id = (client_id or "").strip() or self._default_client_id()
        self.timeout = timeout
        self._http = httpx.Client(timeout=timeout, follow_redirects=True)

    @staticmethod
    def _default_client_id() -> str:
        # Stable-ish per machine+user so `list` stays useful without a browser cookie.
        # Not a secret — just scopes GET /api/scans the same way the console does.
        env = (os.getenv("PENTRIX_CLIENT_ID") or "").strip()
        if env and len(env) >= 16:
            return env[:64]
        host = os.uname().nodename if hasattr(os, "uname") else "host"
        user = os.getenv("USER") or os.getenv("USERNAME") or "user"
        raw = f"cli-{user}-{host}-{secrets.token_hex(4)}"
        # Keep charset compatible with the API's X-Pentrix-Client validator
        safe = "".join(c if c.isalnum() or c in "_-" else "-" for c in raw)
        return (safe + secrets.token_hex(8))[:64]

    def _headers(self, json_body: bool = False) -> Dict[str, str]:
        h: Dict[str, str] = {
            "User-Agent": f"PENTRIX-CLI/{__version__}",
            "Accept": "application/json",
            "X-Pentrix-Client": self.client_id,
        }
        if json_body:
            h["Content-Type"] = "application/json"
        if self.owner_token:
            h["X-Pentrix-Owner-Token"] = self.owner_token
        return h

    def request(self, method: str, path: str, *, json_body: Any = None,
                raw: bool = False, params: Optional[Dict[str, Any]] = None) -> Any:
        url = urljoin(self.base, path.lstrip("/"))
        try:
            r = self._http.request(
                method, url,
                headers=self._headers(json_body=json_body is not None),
                json=json_body,
                params=params,
            )
        except httpx.HTTPError as ex:
            die(f"request failed: {ex}", 2)
        if raw:
            if r.status_code >= 400:
                # try to surface JSON detail without dumping binary
                try:
                    detail = r.json().get("detail") or r.text[:200]
                except Exception:
                    detail = r.text[:200] or r.reason_phrase
                raise ApiError(r.status_code, detail)
            return r
        try:
            data = r.json() if r.content else {}
        except Exception:
            data = {"raw": r.text[:500]}
        if r.status_code >= 400:
            detail = data.get("detail") if isinstance(data, dict) else data
            if isinstance(detail, list):
                detail = "; ".join(
                    (x.get("msg") if isinstance(x, dict) else str(x)) for x in detail
                )
            raise ApiError(r.status_code, detail)
        return data

    def close(self) -> None:
        self._http.close()


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def _fmt_scan_row(s: Dict[str, Any]) -> str:
    sid = s.get("id") or "?"
    status = s.get("status") or "?"
    prog = s.get("progress")
    prog_s = f"{prog}%" if prog is not None else "—"
    mode = ((s.get("summary") or {}) if isinstance(s.get("summary"), dict) else {}).get("mode") or "—"
    target = s.get("target_url") or "?"
    return f"{sid:14}  {status:10}  {prog_s:>4}  {mode:10}  {target}"


# ---------------------------------------------------------------------------
# subcommands
# ---------------------------------------------------------------------------
def cmd_health(c: Client, args: argparse.Namespace) -> int:
    data = c.request("GET", "/api/health")
    if args.json:
        _print_json(data)
    else:
        print(f"status:  {data.get('status')}")
        print(f"service: {data.get('service')}")
        print(f"version: {data.get('version')}")
        if data.get("message"):
            print(f"message: {data.get('message')}")
    return 0 if data.get("status") == "ok" else 1


def cmd_meta(c: Client, args: argparse.Namespace) -> int:
    data = c.request("GET", "/api/meta")
    if args.json:
        _print_json(data)
        return 0
    modes = data.get("scan_modes") or []
    print("scan modes:", ", ".join(modes) if modes else "—")
    layers = data.get("layers") or {}
    if isinstance(layers, dict):
        print("layers:")
        for k, v in layers.items():
            print(f"  {k}: {v}")
    nuclei = data.get("nuclei") or {}
    if nuclei:
        avail = nuclei.get("available")
        print(f"nuclei:  {'ready' if avail else 'unavailable'}", end="")
        if nuclei.get("templates_version"):
            print(f" · templates {nuclei['templates_version']}", end="")
        if nuclei.get("detail") and not avail:
            print(f" ({nuclei['detail']})", end="")
        print()
    demos = data.get("demo_targets") or []
    if demos:
        print("demo targets:")
        for d in demos[:12]:
            print(f"  {d}")
        if len(demos) > 12:
            print(f"  … +{len(demos) - 12} more")
    return 0


def cmd_owner_status(c: Client, args: argparse.Namespace) -> int:
    data = c.request("GET", "/api/owner/status")
    if args.json:
        _print_json(data)
    else:
        print(f"owner:                 {bool(data.get('owner'))}")
        print(f"owner_mode_configured: {bool(data.get('owner_mode_configured'))}")
    return 0


def _build_auth(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """Build ScanAuth payload. Credentials never logged."""
    kind = (args.auth_kind or "none").lower()
    if kind in ("", "none"):
        # allow convenience flags without --auth-kind
        if args.auth_cookie:
            kind = "cookies"
        elif args.auth_bearer:
            kind = "bearer"
        elif args.auth_header:
            kind = "headers"
        elif args.auth_login_url:
            kind = "form"
        else:
            return None

    if kind in ("cookies", "cookie", "session", "raw"):
        cookie = (args.auth_cookie or "").strip()
        if not cookie:
            die("--auth-cookie is required for cookie auth")
        return {"kind": "session", "cookies": cookie}

    if kind == "bearer":
        tok = (args.auth_bearer or "").strip()
        if not tok:
            die("--auth-bearer is required for bearer auth")
        return {"kind": "bearer", "bearer_token": tok}

    if kind in ("headers", "header"):
        headers: Dict[str, str] = {}
        for item in (args.auth_header or []):
            if ":" not in item:
                die(f"invalid --auth-header (expected Name: value): {item[:40]}")
            name, val = item.split(":", 1)
            name, val = name.strip(), val.strip()
            if not name:
                die("invalid --auth-header: empty name")
            headers[name] = val
        if not headers:
            die("--auth-header is required for header auth (repeatable)")
        return {"kind": "session", "headers": headers}

    if kind == "form":
        login = (args.auth_login_url or "").strip()
        ufield = (args.auth_user_field or "username").strip()
        pfield = (args.auth_pass_field or "password").strip()
        user = args.auth_username
        password = args.auth_password
        if not login or user is None or password is None:
            die("form auth needs --auth-login-url, --auth-username and --auth-password")
        body: Dict[str, Any] = {
            "kind": "form",
            "login_url": login,
            "username_field": ufield,
            "password_field": pfield,
            "username": user,
            "password": password,
        }
        extra: Dict[str, str] = {}
        for item in (args.auth_extra or []):
            if "=" not in item:
                die(f"invalid --auth-extra (expected name=value): {item[:40]}")
            k, v = item.split("=", 1)
            extra[k.strip()] = v.strip()
        if extra:
            body["extra_fields"] = extra
        return body

    die(f"unknown --auth-kind: {kind}")
    return None  # unreachable


def cmd_scan(c: Client, args: argparse.Namespace) -> int:
    if not args.authorized:
        die("refused: pass --authorized to confirm you may test this target "
            "(required by the API for every scan)", 3)

    mode = (args.mode or "light").lower()
    if mode not in ("light", "deep", "aggressive"):
        die(f"invalid --mode: {mode}")

    layers = args.layers or [1, 2]
    try:
        layers = [int(x) for x in layers]
    except ValueError:
        die("--layers must be integers (1 and/or 2)")

    body: Dict[str, Any] = {
        "target_url": args.target,
        "authorized": True,
        "mode": mode,
        "layers": layers,
    }
    if args.notes:
        body["notes"] = args.notes
    if args.include_nuclei:
        body["include_nuclei"] = True
    if args.no_nuclei:
        # API uses include_nuclei as alias for deep; omit / leave false for light
        body["include_nuclei"] = False

    auth = _build_auth(args)
    if auth:
        body["auth"] = auth

    try:
        created = c.request("POST", "/api/scan", json_body=body)
    except ApiError as ex:
        die(f"scan refused: {ex.detail}", 1 if ex.status < 500 else 2)

    scan_id = created.get("id")
    if args.json and not args.wait:
        _print_json(created)
        return 0

    print(f"scan started: {scan_id}", flush=True)
    print(f"target:       {created.get('target_url')}", flush=True)
    if created.get("is_demo"):
        print("demo:         yes (ownership skipped)")
    print(f"mode:         {mode}")
    if auth:
        print(f"auth:         kind={auth.get('kind')} (credentials not shown)")

    if not args.wait:
        print(f"\ntrack with:  pentrix status {scan_id}")
        print(f"report with: pentrix report {scan_id} --format pdf --out report.pdf")
        return 0

    return _wait_and_summarize(c, scan_id, args)


def _wait_and_summarize(c: Client, scan_id: str, args: argparse.Namespace) -> int:
    interval = max(1.0, float(args.poll or 2.0))
    last_prog = -1
    while True:
        try:
            s = c.request("GET", f"/api/scan/{scan_id}")
        except ApiError as ex:
            die(f"status failed: {ex.detail}", 2)
        status = s.get("status") or "?"
        prog = int(s.get("progress") or 0)
        stage = s.get("current_stage") or ""
        if prog != last_prog or status in TERMINAL:
            print(f"  [{status}] {prog}%  stage={stage}", flush=True)
            last_prog = prog
        if status in TERMINAL:
            break
        time.sleep(interval)

    if args.json:
        _print_json({
            "id": scan_id,
            "status": s.get("status"),
            "target_url": s.get("target_url"),
            "summary": s.get("summary"),
            "findings_count": len(s.get("findings") or []),
        })
    else:
        summary = s.get("summary") or {}
        print()
        print(f"status:    {s.get('status')}")
        print(f"findings:  {summary.get('findings_count', len(s.get('findings') or []))}")
        print(f"risk:      {summary.get('risk_level')} ({summary.get('risk_score')})")
        print(f"top CVSS:  {summary.get('top_cvss')}")
        print(f"mode:      {summary.get('mode')}")
        ver = summary.get("verification") or {}
        if ver:
            print(f"verified:  {ver.get('confirmed')} confirmed · {ver.get('unverified')} unverified")
        if s.get("error"):
            print(f"error:     {s.get('error')}")
        print(f"\nreport:    pentrix report {scan_id} --format pdf --out report.pdf")

    if s.get("status") != "completed":
        return 1
    return _gate(s, getattr(args, "fail_on", None), getattr(args, "confirmed_only", False))


SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _gate(s: Dict[str, Any], fail_on: Optional[str], confirmed_only: bool) -> int:
    """CI gate: exit 4 when any finding is at or above --fail-on severity."""
    if not fail_on:
        return 0
    limit = SEV_RANK[fail_on]
    hits = []
    for f in s.get("findings") or []:
        if SEV_RANK.get((f.get("severity") or "info").lower(), 0) < limit:
            continue
        if confirmed_only and not (f.get("verified") in (True, 1) or str(f.get("verdict") or "").upper() == "CONFIRMED"):
            continue
        hits.append(f)
    if hits:
        eprint(f"\nFAIL: {len(hits)} finding(s) at or above '{fail_on}'" + (" (confirmed only)" if confirmed_only else "") + ":")
        for f in hits[:20]:
            eprint(f"  - [{(f.get('severity') or '').upper()}] {f.get('title')}  {f.get('url') or ''}")
        return 4
    print(f"\ngate passed: no findings at or above '{fail_on}'")
    return 0


def cmd_diff(c: Client, args: argparse.Namespace) -> int:
    path = f"/api/scan/{args.scan_id}/diff" + (f"?against={args.against}" if args.against else "")
    try:
        d = c.request("GET", path)
    except ApiError as ex:
        die(f"diff failed: {ex.detail}", 1 if ex.status in (400, 404) else 2)
    if args.json:
        _print_json(d)
        return 0
    n = d.get("counts") or {}
    print(f"target:    {d.get('target_url')}")
    print(f"baseline:  {d.get('baseline_id')}  ->  scan: {d.get('scan_id')}")
    print(f"fixed: {n.get('fixed', 0)}   new: {n.get('new', 0)}   still open: {n.get('still_open', 0)}")
    for label, key in (("Fixed", "fixed"), ("New", "new"), ("Still open", "still_open")):
        items = d.get(key) or []
        if items:
            print(f"\n{label}:")
            for f in items:
                print(f"  [{(f.get('severity') or '').upper():8}] {f.get('title')}")
    return 0


def cmd_status(c: Client, args: argparse.Namespace) -> int:
    try:
        s = c.request("GET", f"/api/scan/{args.scan_id}")
    except ApiError as ex:
        die(f"status failed: {ex.detail}", 1 if ex.status == 404 else 2)
    if args.json:
        # Strip bulky findings unless --full
        if not args.full:
            out = dict(s)
            findings = out.get("findings") or []
            out["findings"] = [{"id": f.get("id"), "title": f.get("title"),
                                "severity": f.get("severity"), "verdict": f.get("verdict"),
                                "check_type": f.get("check_type")} for f in findings]
            out["logs"] = (out.get("logs") or [])[-20:]
            _print_json(out)
        else:
            _print_json(s)
        return 0

    summary = s.get("summary") or {}
    print(f"id:        {s.get('id')}")
    print(f"target:    {s.get('target_url')}")
    print(f"status:    {s.get('status')}  ({s.get('progress') or 0}%)")
    print(f"stage:     {s.get('current_stage') or '—'}")
    print(f"mode:      {summary.get('mode') or '—'}")
    print(f"demo:      {bool(s.get('is_demo'))}")
    if summary:
        print(f"findings:  {summary.get('findings_count', len(s.get('findings') or []))}")
        print(f"risk:      {summary.get('risk_level')} ({summary.get('risk_score')})")
        print(f"top CVSS:  {summary.get('top_cvss')}")
    if s.get("error"):
        print(f"error:     {s.get('error')}")
    stages = s.get("stages") or []
    if stages:
        print("pipeline:")
        for st in stages:
            print(f"  {st.get('state', '?'):8}  {st.get('label') or st.get('key')}  {st.get('detail') or ''}")
    return 0 if s.get("status") == "completed" else (1 if s.get("status") in ("failed", "error") else 0)


def cmd_list(c: Client, args: argparse.Namespace) -> int:
    try:
        scans = c.request("GET", "/api/scans")
    except ApiError as ex:
        die(f"list failed: {ex.detail}", 2)
    if not isinstance(scans, list):
        die("unexpected response from /api/scans", 2)
    if args.json:
        _print_json(scans)
        return 0
    if not scans:
        print("no scans for this client id yet")
        print(f"(client: {c.client_id[:12]}…)")
        return 0
    print(f"{'ID':14}  {'STATUS':10}  {'PROG':>4}  {'MODE':10}  TARGET")
    for s in scans[: args.limit or 50]:
        print(_fmt_scan_row(s))
    return 0


def cmd_stop(c: Client, args: argparse.Namespace) -> int:
    try:
        data = c.request("POST", f"/api/scan/{args.scan_id}/stop")
    except ApiError as ex:
        die(f"stop failed: {ex.detail}", 1 if ex.status in (404, 409) else 2)
    if args.json:
        _print_json(data)
    else:
        print(data.get("message") or "stop requested")
        print(f"id: {data.get('id') or args.scan_id}")
    return 0


def cmd_report(c: Client, args: argparse.Namespace) -> int:
    fmt = (args.format or "json").lower()
    if fmt == "markdown":
        fmt = "md"
    if fmt not in ("json", "md", "html", "download-html", "pdf"):
        die(f"unsupported --format: {fmt}")

    path = f"/api/report/{args.scan_id}"
    try:
        if fmt == "json":
            data = c.request("GET", path, params={"format": "json"})
            if args.out:
                Path(args.out).write_text(
                    json.dumps(data, ensure_ascii=False, indent=2, default=str),
                    encoding="utf-8",
                )
                print(f"wrote {args.out}")
            else:
                _print_json(data)
            return 0

        # binary / text formats
        r = c.request("GET", path, params={"format": fmt}, raw=True)
    except ApiError as ex:
        die(f"report failed: {ex.detail}", 1 if ex.status in (404, 409) else 2)

    # choose default filename
    ext = {"md": "md", "html": "html", "download-html": "html", "pdf": "pdf"}[fmt]
    out = args.out or f"pentrix-report-{args.scan_id}.{ext}"
    Path(out).write_bytes(r.content)
    ctype = r.headers.get("content-type", "")
    print(f"wrote {out}  ({len(r.content)} bytes · {ctype.split(';')[0]})")
    return 0


# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    # Shared flags so `pentrix health --api …` and `pentrix --api … health` both work.
    # Top-level parser carries the real defaults; subparsers use SUPPRESS so a value given BEFORE the
    # subcommand is not overwritten by the subparser's default.
    def make_shared(sup: bool) -> argparse.ArgumentParser:
        d = (lambda v: argparse.SUPPRESS) if sup else (lambda v: v)
        sh = argparse.ArgumentParser(add_help=False)
        sh.add_argument("--api", default=d(os.getenv("PENTRIX_API", DEFAULT_API)),
                        help=f"API base URL (env PENTRIX_API, default {DEFAULT_API})")
        sh.add_argument("--owner-token", default=d(None),
                        help="Owner token (env PENTRIX_OWNER_TOKEN). Never printed.")
        sh.add_argument("--client-id", default=d(None),
                        help="X-Pentrix-Client id for scan scoping (env PENTRIX_CLIENT_ID)")
        sh.add_argument("--timeout", type=float, default=d(60.0), help="HTTP timeout seconds")
        sh.add_argument("--json", action="store_true", default=d(False), help="Machine-readable JSON output")
        return sh

    top_shared = make_shared(False)
    shared = make_shared(True)

    p = argparse.ArgumentParser(
        prog="pentrix",
        description="PENTRIX AI command-line client — run authorized scans and fetch reports.",
        epilog="Secrets: pass --owner-token or set PENTRIX_OWNER_TOKEN. Auth credentials are "
               "sent only in the scan request body and never printed.",
        parents=[top_shared],
    )
    p.add_argument("--version", action="version", version=f"pentrix {__version__}")

    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("health", help="Check API health", parents=[shared])
    sp.set_defaults(func=cmd_health)

    sp = sub.add_parser("meta", help="Show scan modes, layers, nuclei status, demo targets", parents=[shared])
    sp.set_defaults(func=cmd_meta)

    sp = sub.add_parser("owner-status", help="Show whether this request is in owner mode", parents=[shared])
    sp.set_defaults(func=cmd_owner_status)

    sp = sub.add_parser("scan", help="Start an authorized scan", parents=[shared])
    sp.add_argument("target", help="Target URL (e.g. https://demo.testfire.net)")
    sp.add_argument("--mode", choices=["light", "deep", "aggressive"], default="light")
    sp.add_argument("--layers", nargs="+", default=None, help="Depth layers (default: 1 2)")
    sp.add_argument("--notes", default=None)
    sp.add_argument("--authorized", action="store_true",
                    help="Confirm you are authorized to test this target (required)")
    sp.add_argument("--include-nuclei", action="store_true",
                    help="Alias for deep-mode nuclei inclusion")
    sp.add_argument("--no-nuclei", action="store_true", help="Do not set include_nuclei")
    # auth
    sp.add_argument("--auth-kind", choices=["none", "cookies", "bearer", "headers", "form"],
                    default="none")
    sp.add_argument("--auth-cookie", default=None, help="Raw Cookie header value")
    sp.add_argument("--auth-bearer", default=None, help="Bearer token")
    sp.add_argument("--auth-header", action="append", default=None,
                    help="Custom header 'Name: value' (repeatable)")
    sp.add_argument("--auth-login-url", default=None)
    sp.add_argument("--auth-user-field", default="username")
    sp.add_argument("--auth-pass-field", default="password")
    sp.add_argument("--auth-username", default=None)
    sp.add_argument("--auth-password", default=None)
    sp.add_argument("--auth-extra", action="append", default=None,
                    help="Extra form field name=value (repeatable)")
    sp.add_argument("--wait", action="store_true", help="Poll until the scan finishes")
    sp.add_argument("--poll", type=float, default=2.0, help="Poll interval seconds with --wait")
    sp.add_argument("--fail-on", choices=list(SEV_RANK), default=None,
                    help="CI gate (needs --wait): exit 4 if any finding is at or above this severity")
    sp.add_argument("--confirmed-only", action="store_true",
                    help="With --fail-on: count only findings confirmed by live replay")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("diff", help="Compare a scan with an earlier scan of the same target", parents=[shared])
    sp.add_argument("scan_id")
    sp.add_argument("--against", help="baseline scan id (default: previous completed scan of the target)")
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("status", help="Show scan status / summary", parents=[shared])
    sp.add_argument("scan_id")
    sp.add_argument("--full", action="store_true", help="With --json, include full findings and logs")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("list", help="List scans for this client id", parents=[shared])
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("stop", help="Request stop for a running scan", parents=[shared])
    sp.add_argument("scan_id")
    sp.set_defaults(func=cmd_stop)

    sp = sub.add_parser("report", help="Download a report (json/md/html/pdf)", parents=[shared])
    sp.add_argument("scan_id")
    sp.add_argument("--format", "-f", default="json",
                    choices=["json", "md", "markdown", "html", "download-html", "pdf"])
    sp.add_argument("--out", "-o", default=None, help="Output file path")
    sp.set_defaults(func=cmd_report)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    owner = args.owner_token if args.owner_token is not None else os.getenv("PENTRIX_OWNER_TOKEN", "")
    # Never leave the token in argv echoes — argparse already has it; we just don't print it.
    client = Client(
        base=args.api,
        owner_token=owner or None,
        client_id=args.client_id,
        timeout=args.timeout,
    )
    try:
        return int(args.func(client, args) or 0)
    except ApiError as ex:
        die(str(ex), 1 if ex.status < 500 else 2)
    except KeyboardInterrupt:
        eprint("\npentrix: interrupted")
        return 130
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
