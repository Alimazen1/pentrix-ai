"""
PENTRIX AI - REST API
"""
from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from ..agents.verifier import VerifierAgent
from ..core import coverage as cov
from ..core import database as db
from ..core import exploit_path as epath
from ..core import memory as mem
from ..core import ownership as own
from ..core import owner as owner_auth
from ..core.cancel import request_stop as cancel_flag
from ..core.command_guard import inspect_request
from ..core.config import DEMO_SAFE_TARGETS, LAYER_LABELS, REPORTS_DIR, TLS_VERIFY, USER_AGENT
from ..core.config import DEMO_LAB_ENABLED, DEMO_LAB_FIXED_URL, DEMO_LAB_MODE, DEMO_LAB_URL, LIVE_DEMO_COOLDOWN, LIVE_DEMO_ENABLED
from ..core.config import LIVE_DEMO_CLIENT_ID, LIVE_DEMO_MAX_PER_DAY, LIVE_DEMO_MAX_PER_HOUR, LIVE_DEMO_URL
from ..core import ai_impact
from ..core.net import SafeFetcher, ScopeGuard, is_internal_host, is_lab_target
from ..core.orchestrator import STAGES, run_pipeline
from ..models.schemas import (
    FixDeployedBody, OwnershipIssue, OwnershipVerify, ScanCreated, ScanRequest, ScanStatus,
)

import httpx

router = APIRouter(prefix="/api")


def _normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        raise HTTPException(400, "target_url is required")
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    parsed = urlparse(url)
    if not parsed.hostname:
        raise HTTPException(400, "Invalid target URL")
    host = parsed.hostname.lower()
    if is_internal_host(host) and not is_lab_target(url):
        raise HTTPException(
            400,
            "For safety, local/internal addresses cannot be scanned. Use an authorized public target.",
        )
    return url


@router.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "PENTRIX AI",
        "version": "2.7.0",
        "message": "AI-powered vulnerability detection — ready",
    }


@router.get("/meta")
async def meta():
    return {
        "layers": LAYER_LABELS,
        "demo_targets": DEMO_SAFE_TARGETS,
        "stages": [{"key": k, "label": l} for k, l in STAGES],
        "scan_modes": ["light", "deep", "aggressive"],
        "nuclei": _nuclei_meta(),
        "demo_lab": ({"url": DEMO_LAB_URL, "mode": DEMO_LAB_MODE} if DEMO_LAB_ENABLED and DEMO_LAB_URL else None),
        "ai": _ai_meta(),
    }


def _ai_meta() -> dict:
    try:
        from ..core.llm import llm_configured
        return {"configured": bool(llm_configured())}
    except Exception:  # pragma: no cover
        return {"configured": False}


def _nuclei_meta() -> dict:
    try:
        from ..agents.nuclei_agent import available, templates_version
        ok, why = available()
        return {"available": ok, "detail": why, "templates_version": templates_version() if ok else None}
    except Exception as e:  # pragma: no cover
        return {"available": False, "detail": str(e)}


@router.post("/scan", response_model=ScanCreated)
async def start_scan(payload: ScanRequest, background: BackgroundTasks, request: Request):
    if not payload.authorized:
        raise HTTPException(
            403,
            "Refused: you must confirm you are authorized to test this target (authorized=true). "
            "PENTRIX AI is for authorized security testing only.",
        )
    target = _normalize_url(payload.target_url)
    layers = [int(x) for x in (payload.layers or [1, 2]) if int(x) in (1, 2)]
    if not layers:
        layers = [1, 2]
    is_demo = own.is_demo_target(target)
    is_owner = owner_auth.is_owner(request)
    raw_mode = str(payload.mode or "light").lower()
    if raw_mode == "aggressive":
        mode = "aggressive"
    elif raw_mode == "deep" or payload.include_nuclei:
        mode = "deep"
    else:
        mode = "light"
    if mode in ("deep", "aggressive") and not is_owner and is_demo:
        raise HTTPException(
            403,
            f"{mode.capitalize()} mode is only available on the owner instance or on a domain you have "
            "verified via DNS TXT. Demo targets run in light (passive) mode.",
        )

    # Ownership gate: everyone except the instance owner must pass DNS verification (non-demo)
    if not is_demo and not is_owner:
        result = await own.require_for_scan(target)
        if not result.get("ok"):
            raise HTTPException(403, result.get("detail") or "Ownership proof required for non-demo targets.")

    scan_id = uuid.uuid4().hex[:12]
    db.create_scan(scan_id, target, authorized=True, layers=layers, is_demo=is_demo, client_id=_client_id(request))
    db.add_log(scan_id, f"Scan session created. Target={target}. Notes={payload.notes or '-'}", "info")
    _mode_note = {"deep": " (nuclei template engine, read-only)", "aggressive": " (active exploitation + deep engines)"}.get(mode, " (passive)")
    db.add_log(scan_id, f"Scan mode requested: {mode}" + _mode_note, "info")
    if is_owner:
        db.add_log(scan_id, "Started by the instance owner — DNS ownership verification bypassed.", "info")
    elif is_demo:
        db.add_log(scan_id, "Demo target — ownership proof skipped.", "info")
    # Authenticated-session credentials (optional). Passed in memory only - never persisted or logged.
    auth_in = None
    if payload.auth is not None:
        try:
            a = payload.auth.model_dump(exclude_none=True)
        except AttributeError:
            a = payload.auth.dict(exclude_none=True)
        auth_in = a or None
        if auth_in:
            _ak = auth_in.get("kind") or ("form" if auth_in.get("login_url") else
                                          ("bearer" if auth_in.get("bearer_token") else "raw"))
            db.add_log(scan_id, f"Authenticated-session credentials supplied (kind={_ak}); applied to in-scope "
                                "requests only and never stored or shown.", "info")
    autonomous = bool(getattr(payload, "autonomous", False))
    if autonomous:
        db.add_log(scan_id, "Autonomous AI agent requested (toggle on top of the base mode).", "info")
    background.add_task(run_pipeline, scan_id, target, layers, is_owner, mode, auth_in, autonomous)
    return ScanCreated(id=scan_id, message="Scan started in the background", target_url=target, is_demo=is_demo)


class OwnerLogin(BaseModel):
    token: str


@router.get("/owner/status")
async def owner_status(request: Request):
    return {"owner": owner_auth.is_owner(request), "owner_mode_configured": owner_auth.enabled()}


@router.post("/owner/login")
async def owner_login(payload: OwnerLogin):
    if not owner_auth.check_token(payload.token):
        import asyncio
        await asyncio.sleep(1.0)  # slow down guessing
        raise HTTPException(401, "Invalid owner token")
    resp = JSONResponse({"ok": True, "owner": True})
    resp.set_cookie(owner_auth.COOKIE_NAME, owner_auth.session_value(), max_age=owner_auth.COOKIE_MAX_AGE,
                    httponly=True, secure=True, samesite="strict", path="/")
    return resp


@router.post("/owner/logout")
async def owner_logout():
    resp = JSONResponse({"ok": True, "owner": False})
    resp.delete_cookie(owner_auth.COOKIE_NAME, path="/")
    return resp


@router.post("/scan/{scan_id}/stop")
async def stop_scan(scan_id: str):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan["status"] not in ("queued", "running"):
        raise HTTPException(409, f"Scan is not running (status={scan['status']})")
    db.request_stop(scan_id)
    cancel_flag(scan_id)
    db.add_log(scan_id, "Kill switch: stop requested by operator.", "warn")
    return {"ok": True, "id": scan_id, "message": "Stop requested — scan will halt between requests."}


@router.get("/scan/{scan_id}", response_model=ScanStatus)
async def get_scan_status(scan_id: str):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    findings = db.get_findings(scan_id)
    logs = db.get_logs(scan_id)
    stages = []
    saved = scan.get("stages") or {}
    for key, label in STAGES:
        st = saved.get(key) or {"key": key, "label": label, "state": "pending", "detail": ""}
        stages.append({**st, "key": key, "label": label})
    host = mem.host_of(scan["target_url"])
    return ScanStatus(
        id=scan["id"],
        target_url=scan["target_url"],
        status=scan["status"],
        authorized=scan["authorized"],
        progress=scan["progress"] or 0,
        current_stage=scan["current_stage"] or "",
        created_at=scan["created_at"],
        updated_at=scan["updated_at"],
        summary=scan.get("summary") or {},
        error=scan.get("error"),
        stages=stages,
        memory=mem.read(scan["target_url"]),
        findings=findings,
        logs=logs,
        depth_layers=scan.get("depth_layers") or [],
        attack_classes=scan.get("attack_classes") or [],
        is_demo=scan.get("is_demo") or False,
        coverage=cov.snapshot(host),
    )


@router.get("/scan/{scan_id}/ai-impact")
async def get_ai_impact(scan_id: str):
    """Before/After-AI headline numbers, derived read-only from the stored scan record."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    findings = db.get_findings(scan_id)
    out = ai_impact.compute(scan.get("summary") or {}, findings)
    out.update(scan_id=scan_id, status=scan.get("status"), target_url=scan.get("target_url"))
    try:
        from ..core.risk_score import compute as _risk
        out["risk"] = _risk(findings)
    except Exception as e:  # additive: never break the panel
        out["risk"] = None
    return out


@router.delete("/scan/{scan_id}")
async def delete_scan(scan_id: str, request: Request):
    """Delete a scan and its findings, logs and evidence. Allowed for the browser/CLI client that started it
    and for the instance owner. Running scans must be stopped first."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    cid = _client_id(request)
    if not (owner_auth.is_owner(request) or (cid and scan.get("client_id") == cid)):
        raise HTTPException(403, "Only the client that started this scan, or the instance owner, can delete it")
    if scan.get("status") in ("queued", "running"):
        raise HTTPException(409, "Stop the scan before deleting it")
    db.delete_scan(scan_id)
    return {"ok": True, "deleted": scan_id}


@router.get("/scan/{scan_id}/diff")
async def get_scan_diff(scan_id: str, request: Request, against: Optional[str] = None):
    """Compare this scan with an earlier scan of the same target: fixed, new and still-open findings.
    Without ?against=, the previous completed scan of the same target that this client can see is used."""
    from ..core import scan_diff
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if against:
        base = db.get_scan(against)
        if not base:
            raise HTTPException(404, "Baseline scan not found")
        if base.get("target_url") != scan.get("target_url"):
            raise HTTPException(400, "Both scans must be of the same target")
    else:
        visible = db.list_scans_all(limit=200) if owner_auth.is_owner(request) else \
            db.list_scans(limit=200, client_id=_client_id(request))
        older = [s for s in visible if s.get("target_url") == scan.get("target_url") and s.get("id") != scan_id
                 and s.get("status") == "completed" and (s.get("created_at") or "") < (scan.get("created_at") or "")]
        if not older:
            raise HTTPException(404, "No earlier completed scan of this target to compare with")
        base = max(older, key=lambda s: s.get("created_at") or "")
    out = scan_diff.compare(db.get_findings(base["id"]), db.get_findings(scan_id))
    out.update(scan_id=scan_id, baseline_id=base["id"], target_url=scan.get("target_url"),
               baseline_at=base.get("created_at"), scan_at=scan.get("created_at"))
    return out


# ------------------------------------------------------------------ public live demo
# Anyone may watch a real Light scan of the seeded demo lab (and its hardened twin). The target is fixed by the
# server configuration and never taken from the request, so this cannot be used to scan anything else.
# While a live demo scan is running, every visitor who presses the button joins that same scan.
_live_state: dict = {"running": {}, "last_by_ip": {}, "starts": [], "reach": {}}
_live_lock = None


def _get_live_lock():
    import asyncio
    global _live_lock
    if _live_lock is None:
        _live_lock = asyncio.Lock()
    return _live_lock


class LiveDemoRequest(BaseModel):
    variant: str = "vulnerable"   # "vulnerable" | "fixed"


def _live_targets() -> dict:
    out = {}
    if DEMO_LAB_ENABLED and LIVE_DEMO_URL:
        out["vulnerable"] = LIVE_DEMO_URL
        if DEMO_LAB_FIXED_URL:
            out["fixed"] = DEMO_LAB_FIXED_URL
    return out


async def _reachable(url: str) -> bool:
    import time as _t
    hit = _live_state["reach"].get(url)
    if hit and _t.time() - hit[0] < 10:   # cache: the status endpoint is hit on every landing-page view
        return hit[1]
    ok = await _reachable_now(url)
    _live_state["reach"][url] = (_t.time(), ok)
    return ok


async def _reachable_now(url: str) -> bool:
    try:
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, verify=TLS_VERIFY) as c:
            r = await c.get(url, timeout=3.0)
            return r.status_code < 500
    except Exception:
        return False


@router.get("/demo/live")
async def live_demo_status():
    targets = _live_targets()
    if not (LIVE_DEMO_ENABLED and targets):
        return {"enabled": False}
    return {"enabled": True, "variants": {k: await _reachable(v) for k, v in targets.items()}}


@router.post("/demo/live")
async def live_demo_start(payload: LiveDemoRequest, background: BackgroundTasks, request: Request):
    import time as _t
    targets = _live_targets()
    if not (LIVE_DEMO_ENABLED and targets):
        raise HTTPException(404, "The live demo is not enabled on this instance")
    variant = payload.variant if payload.variant in targets else "vulnerable"
    target = targets[variant]
    async with _get_live_lock():   # one shared run per lab: concurrent clicks join instead of starting twice
        # join a scan of the same lab that is still running
        sid = _live_state["running"].get(variant)
        if sid:
            row = db.get_scan(sid)
            if row and row.get("status") in ("queued", "running"):
                return {"id": sid, "joined": True, "variant": variant, "target_url": target}
        # cooldown per client IP and lab, so "scan the fixed version" right after act 1 is not blocked
        ip = ((request.client.host if request.client else "") or "-") + "|" + variant
        now = _t.time()
        wait = LIVE_DEMO_COOLDOWN - (now - _live_state["last_by_ip"].get(ip, 0))
        if wait > 0:
            raise HTTPException(429, f"Please wait {int(wait) + 1} seconds before starting another live demo")
        starts = _live_state["starts"] = [x for x in _live_state["starts"] if now - x < 86400]
        if len(starts) >= LIVE_DEMO_MAX_PER_DAY or sum(1 for x in starts if now - x < 3600) >= LIVE_DEMO_MAX_PER_HOUR:
            raise HTTPException(429, "The live demo is busy right now. Please try again a bit later")
        if not await _reachable_now(target):
            raise HTTPException(503, "The demo lab is offline right now")
        _live_state["last_by_ip"][ip] = now
        if len(_live_state["last_by_ip"]) > 5000:
            _live_state["last_by_ip"].clear()
        starts.append(now)
        scan_id = uuid.uuid4().hex[:12]
        db.create_scan(scan_id, target, authorized=True, layers=[1, 2], is_demo=False, client_id=LIVE_DEMO_CLIENT_ID)
        db.add_log(scan_id, f"Public live demo ({variant} lab). Target fixed by server configuration: {target}", "info")
        _live_state["running"][variant] = scan_id
    # owner=True: the target is the server's own lab, never user input; mode stays Light.
    background.add_task(run_pipeline, scan_id, target, [1, 2], True, "light", None, False)
    return {"id": scan_id, "joined": False, "variant": variant, "target_url": target}


@router.get("/demo/compare")
async def live_demo_compare(before: str, after: str):
    """Compare a scan of the vulnerable lab with a scan of its hardened twin (public demo only)."""
    from ..core import scan_diff
    targets = set(_live_targets().values())
    b, a = db.get_scan(before), db.get_scan(after)
    if not b or not a:
        raise HTTPException(404, "Scan not found")
    if b.get("target_url") not in targets or a.get("target_url") not in targets:
        raise HTTPException(400, "Only live demo scans can be compared here")
    out = scan_diff.compare(db.get_findings(before), db.get_findings(after))
    out.update(before=before, after=after)
    return out


@router.get("/demo/lab")
async def demo_lab_status(request: Request):
    """Seeded demo lab preset (hackathon). Scanning it still requires owner mode."""
    if not (DEMO_LAB_ENABLED and DEMO_LAB_URL):
        return {"enabled": False}
    reachable = False
    try:
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, verify=TLS_VERIFY) as c:
            r = await c.get(DEMO_LAB_URL, timeout=3.0)
            reachable = r.status_code == 200
    except Exception:
        reachable = False
    return {"enabled": True, "url": DEMO_LAB_URL, "mode": DEMO_LAB_MODE, "reachable": reachable,
            "owner": owner_auth.is_owner(request)}


def _client_id(request: Request) -> Optional[str]:
    cid = (request.headers.get("x-pentrix-client") or "").strip()
    return cid if re.fullmatch(r"[A-Za-z0-9_-]{16,64}", cid) else None


@router.get("/scans")
async def list_all_scans(request: Request) -> List[dict]:
    # The owner instance sees every scan (any browser/session); everyone else only their own client's scans.
    if owner_auth.is_owner(request):
        return db.list_scans_all(limit=100)
    return db.list_scans(client_id=_client_id(request))


@router.get("/overview")
async def overview(request: Request) -> dict:
    # Read-only aggregate for the Mission Control overview (same visibility rules as /scans).
    if owner_auth.is_owner(request):
        return db.get_overview(all_scans=True)
    return db.get_overview(client_id=_client_id(request))


@router.get("/memory/{host:path}")
async def get_target_memory(host: str):
    h = mem.host_of(host)
    if not h:
        raise HTTPException(400, "Invalid host")
    return mem.read(h)


@router.get("/coverage")
async def get_coverage(host: Optional[str] = None):
    return cov.snapshot(host)


@router.post("/ownership/issue")
async def ownership_issue(payload: OwnershipIssue):
    try:
        return own.issue_token(payload.host)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/ownership/verify")
async def ownership_verify(payload: OwnershipVerify):
    return await own.verify(payload.host, payload.token)


@router.get("/ownership/{host:path}")
async def ownership_status(host: str):
    row = own.get_token(host)
    demo = own.is_demo_target("https://" + own.host_of(host))
    return {"host": own.host_of(host), "demo": demo, "token": row}


@router.post("/finding/{finding_id}/fix-deployed")
async def mark_fix_deployed(finding_id: int, payload: FixDeployedBody = None):
    payload = payload or FixDeployedBody()
    f = db.get_finding(finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    event = db.append_remediation_event(finding_id, "Fix Deployed", payload.note or "Operator marked fix as deployed")
    db.add_log(f["scan_id"], f"Remediation: finding #{finding_id} → Fix Deployed", "info")
    return {"ok": True, "finding_id": finding_id, "state": "Fix Deployed", "event": event}


@router.post("/finding/{finding_id}/retest")
async def retest_finding(finding_id: int, request: Request):
    f = db.get_finding(finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    scan = db.get_scan(f["scan_id"])
    if not scan:
        raise HTTPException(404, "Parent scan not found")
    db.append_remediation_event(finding_id, "Retesting", "Single-finding verification replay started")
    db.add_log(f["scan_id"], f"Retest started for finding #{finding_id}: {f.get('title')}", "info")

    target = scan["target_url"]
    cf0 = f.get("case_file") or {}
    if (cf0.get("check_type") == "nuclei") or str(cf0.get("check_id") or "").startswith("nuclei."):
        return await _retest_nuclei(f, scan, cf0, request)
    if cf0.get("check_type") == "aggressive":
        return await _retest_aggressive(f, scan, cf0, request)
    try:
        guard = ScopeGuard(target)
        await guard.check(target)
        # Deep-mode findings on a discovered subdomain: same gate as the deep scan that produced them.
        probe_host = (urlparse(((cf0.get("probe") or {}).get("url")) or "").hostname or "").lower()
        base = cf0.get("scope_base")
        if probe_host and probe_host not in guard.allowed and base:
            from ..core.orchestrator import nuclei_permitted
            own_result = await own.require_for_scan(target, owner=owner_auth.is_owner(request))
            if not nuclei_permitted(own_result, "deep"):
                raise HTTPException(403, "Retesting discovered assets requires the owner instance or a DNS-verified domain.")
            await guard.allow_host(probe_host, base)
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, verify=TLS_VERIFY) as client:
            fetcher = SafeFetcher(client, guard, max_requests=10, label="retest", scan_id=f["scan_id"])
            verifier = VerifierAgent(fetcher)
            # Rebuild finding shape expected by verifier
            cf = f.get("case_file") or {}
            probe = cf.get("probe") or f.get("probe")
            if not probe:
                raise HTTPException(400, "Finding has no replayable probe")
            shaped = {
                "probe": probe,
                "original": cf.get("original") or {},
                "title": f.get("title"),
                "evidence_hash": f.get("evidence_hash"),
            }
            replay = await verifier.replay(shaped)
            gate = verifier.gate(replay)
            still = bool(gate.get("verified"))
            new_state = "Still Vulnerable" if still else "Fixed"
            note = gate.get("reason") or ""
            db.append_remediation_event(finding_id, new_state, note)
            # Update case file replay
            cf["replay"] = replay
            cf["gate"] = gate
            path = epath.build({**f, "probe": probe, "original": cf.get("original") or {}}, replay=replay)
            db.update_finding(finding_id, case_file=cf, verified=gate.get("verified"), exploit_path=path,
                              evidence_hash=replay.get("evidence_sha256") or f.get("evidence_hash"))
            db.add_log(
                f["scan_id"],
                f"Retest result for #{finding_id}: {new_state} ({gate.get('verdict')})",
                "success" if not still else "warn",
            )
            return {
                "ok": True,
                "finding_id": finding_id,
                "state": new_state,
                "verdict": gate.get("verdict"),
                "replay": replay,
                "finding": db.get_finding(finding_id),
            }
    except HTTPException:
        raise
    except Exception as e:
        db.append_remediation_event(finding_id, "Still Vulnerable", f"Retest error: {e}")
        raise HTTPException(500, f"Retest failed: {e}")


async def _retest_aggressive(f: dict, scan: dict, cf: dict, request: Request):
    """Retest an aggressive finding by re-running its active exploitation proof — same gate as deep/aggressive."""
    from ..agents.aggressive_agent import AggressiveAgent
    from ..core.orchestrator import aggressive_permitted
    target = scan["target_url"]
    own_result = await own.require_for_scan(target, owner=owner_auth.is_owner(request))
    if not aggressive_permitted(own_result, "aggressive"):
        raise HTTPException(403, "Aggressive retests require the owner instance or a DNS-verified domain.")
    finding_id = f["id"]
    probe = cf.get("probe") or f.get("probe")
    if not probe:
        raise HTTPException(400, "Finding has no replayable probe")
    guard = ScopeGuard(target)
    await guard.check(target)
    probe_host = (urlparse(probe.get("url") or "").hostname or "").lower()
    if probe_host and probe_host not in guard.allowed and cf.get("scope_base"):
        await guard.allow_host(probe_host, cf["scope_base"])
    log = lambda m, l="info": db.add_log(f["scan_id"], m, l)
    agent = AggressiveAgent(log=log, scan_id=f["scan_id"])
    shaped = {"probe": probe, "original": cf.get("original") or {}, "title": f.get("title")}
    replay = await agent.replay(shaped, guard)
    gate = VerifierAgent.gate(replay)
    still = bool(gate.get("verified"))
    new_state = "Still Vulnerable" if still else "Fixed"
    db.append_remediation_event(finding_id, new_state, gate.get("reason") or "")
    cf["replay"] = replay
    cf["gate"] = gate
    path = epath.build({**f, "probe": probe, "original": cf.get("original") or {}}, replay=replay)
    db.update_finding(finding_id, case_file=cf, verified=gate.get("verified"), exploit_path=path,
                      evidence_hash=replay.get("evidence_sha256") or f.get("evidence_hash"))
    db.add_log(f["scan_id"], f"Retest result for #{finding_id}: {new_state} ({gate.get('verdict')})",
               "success" if not still else "warn")
    return {"ok": True, "finding_id": finding_id, "state": new_state, "verdict": gate.get("verdict"),
            "replay": replay, "finding": db.get_finding(finding_id)}


async def _retest_nuclei(f: dict, scan: dict, cf: dict, request: Request):
    """Retest a nuclei finding by re-running its template — same gate as a deep scan."""
    from ..agents.nuclei_agent import NucleiAgent
    from ..core.orchestrator import nuclei_permitted
    target = scan["target_url"]
    own_result = await own.require_for_scan(target, owner=owner_auth.is_owner(request))
    if not nuclei_permitted(own_result, "deep"):
        raise HTTPException(403, "Nuclei retests require the owner instance or a DNS-verified domain.")
    finding_id = f["id"]
    guard = ScopeGuard(target)
    await guard.check(target)
    shaped = {"nuclei": cf.get("nuclei") or {}, "_nuclei_key": None}
    if not shaped["nuclei"].get("template_id"):
        raise HTTPException(400, "Finding has no nuclei template id")
    log = lambda m, l="info": db.add_log(f["scan_id"], m, l)
    targets = [target]
    fu = f.get("url") or ""
    fh = (urlparse(fu).hostname or "").lower()
    if fh and fh != guard.host and cf.get("scope_base"):
        if await guard.allow_host(fh, cf["scope_base"]):
            p = urlparse(fu)
            targets.append(f"{p.scheme}://{p.netloc}")
    reproduced = await NucleiAgent(log=log).replay(targets, [shaped])
    tid = shaped["nuclei"]["template_id"]
    hit = any(k[0] == tid and (not f.get("url") or k[1] == f.get("url")) for k in reproduced)
    from datetime import datetime, timezone
    replay = {"executed": True, "matched": hit, "replayed_at": datetime.now(timezone.utc).isoformat(),
              "evidence_sha256": (cf.get("original") or {}).get("evidence_sha256") if hit else None,
              "hash_match": hit, "excerpt": f"nuclei template {tid} " + ("reproduced" if hit else "did not reproduce"),
              "reason": "nuclei template re-executed against the live target"}
    gate = VerifierAgent.gate(replay)
    new_state = "Still Vulnerable" if hit else "Fixed"
    db.append_remediation_event(finding_id, new_state, gate.get("reason") or "")
    cf["replay"] = replay
    cf["gate"] = gate
    db.update_finding(finding_id, case_file=cf, verified=hit)
    db.add_log(f["scan_id"], f"Retest result for #{finding_id}: {new_state} ({gate.get('verdict')})",
               "warn" if hit else "success")
    return {"ok": True, "finding_id": finding_id, "state": new_state, "verdict": gate.get("verdict"),
            "replay": replay, "finding": db.get_finding(finding_id)}


@router.post("/guard/inspect")
async def guard_inspect(payload: dict):
    """Unit-style endpoint: inspect a proposed request without sending it."""
    v = inspect_request(
        method=payload.get("method", "GET"),
        url=payload.get("url", ""),
        headers=payload.get("headers"),
        body=payload.get("body"),
        query=payload.get("query"),
    )
    return {
        "allowed": v.allowed,
        "reason": v.reason,
        "pattern": v.pattern,
        "method": v.method,
        "url": v.url,
        "impact": v.impact,
    }


@router.get("/guard/blocks")
async def guard_blocks(scan_id: Optional[str] = None):
    return db.list_guard_blocks(scan_id)


@router.get("/report/{scan_id}")
async def get_report(scan_id: str, format: str = "json"):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan["status"] not in ("completed", "stopped"):
        raise HTTPException(409, f"Report not ready yet (status: {scan['status']})")
    summary = scan.get("summary") or {}
    report = summary.get("report") or {}
    fmt = (format or "json").lower()
    if fmt == "html":
        path = Path(report.get("html_path") or REPORTS_DIR / f"pentrix-report-{scan_id}.html")
        if not path.exists():
            raise HTTPException(404, "HTML report file not found")
        return HTMLResponse(path.read_text(encoding="utf-8"))
    if fmt in ("markdown", "md"):
        path = Path(report.get("markdown_path") or REPORTS_DIR / f"pentrix-report-{scan_id}.md")
        if not path.exists():
            raise HTTPException(404, "Markdown report file not found")
        return PlainTextResponse(path.read_text(encoding="utf-8"), media_type="text/markdown; charset=utf-8")
    if fmt == "download-html":
        path = Path(report.get("html_path") or REPORTS_DIR / f"pentrix-report-{scan_id}.html")
        if not path.exists():
            raise HTTPException(404, "HTML report file not found")
        return FileResponse(path, filename=path.name, media_type="text/html")
    if fmt == "pdf":
        # Professional bilingual PDF of confirmed-important findings. Built on demand
        # from the stored scan (never re-runs the assessment). Cached under reports/.
        from ..agents.pdf_report import build_pdf, filter_confirmed_important
        pdf_path = Path(report.get("pdf_path") or REPORTS_DIR / f"pentrix-report-{scan_id}.pdf")
        findings = db.get_findings(scan_id)
        # Generate on demand from stored findings (never re-runs the scan). Always rebuild so
        # filter/layout code changes take effect immediately; cost is modest (~1s, <5 MB).
        data = build_pdf(
            scan_id=scan_id,
            target_url=scan["target_url"],
            findings=findings,
            summary=summary,
            mode=(summary.get("mode") or None),
            created_at=scan.get("created_at") or scan.get("updated_at"),
        )
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        pdf_path.write_bytes(data)
        try:
            report = dict(report)
            report["pdf_path"] = str(pdf_path)
            summary = dict(summary)
            summary["report"] = report
            summary["pdf_findings_count"] = len(filter_confirmed_important(findings))
            db.update_scan(scan_id, summary=summary)
        except Exception:
            pass
        return FileResponse(
            pdf_path,
            filename=pdf_path.name,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{pdf_path.name}"'},
        )
    return {
        "scan_id": scan_id,
        "target_url": scan["target_url"],
        "summary": summary,
        "findings": db.get_findings(scan_id),
        "report_files": report,
    }


