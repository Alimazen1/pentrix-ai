"""
PENTRIX AI - Orchestrator
TARGET -> AUDIT -> SCAN -> ANALYSIS -> FINDING -> EVIDENCE -> VERIFICATION -> MEMORY -> REPORT
Supports depth layers, coverage ledger, exploit paths, standards, ownership, kill switch.
"""
from __future__ import annotations

import asyncio
import time
import traceback
import warnings
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from ..agents.analyzer import AnalyzerAgent
from ..agents import discovery_agent as disc_mod
from ..agents import techcve_agent as tc_mod
from ..agents.discovery_agent import DiscoveryAgent, scope_base_for
from ..agents.crawler_agent import KatanaAgent, is_static_asset
from ..agents.portscan_agent import PortScanAgent, to_findings as portscan_to_findings
from ..agents.sqlmap_agent import SqlmapAgent
from ..agents.nuclei_agent import TECH_SUBDIRS, NucleiAgent, owasp_for, result_key, to_finding
from ..agents.techcve_agent import TechCveAgent
from ..agents.recon import ReconAgent
from ..agents.reporter import ReporterAgent
from ..agents.summary_agent import SummaryAgent
from ..agents.ai_verifier import AIVerifierAgent
from ..agents.ai_remediation import AIRemediationAgent
from ..agents.autonomous_agent import AutonomousAgent
from ..core.config import AGENT_ENABLED, AGENT_EXTRA_REQUESTS
from ..agents.scanner import ScannerAgent
from ..agents.verifier import VerifierAgent, demote
from ..core import coverage as cov
from ..core import database as db
from ..core import exploit_path as epath
from ..core import memory as mem
from ..core import ownership as own
from ..core import standards as std
from ..core.cancel import ScanStopped, clear as clear_stop
from ..core.command_guard import CommandGuard
from ..core.config import AI_VERIFY_ENABLED, AI_VERIFY_MAX, AI_REMEDIATION_ENABLED, AI_REMEDIATION_MAX
from ..core.config import (
    AGGRESSIVE_ENABLED, AGGRESSIVE_MAX_REQUESTS, AUTH_ENABLED, AUTH_ALLOW_FORM_LOGIN, KATANA_ENABLED, KATANA_MAX_URLS, NMAP_ENABLED, SQLMAP_ENABLED,
    CHECK_ATTACK_CLASS, DEEP_TOTAL_BUDGET, DEEP_VERIFY_REQUESTS, DEFAULT_LAYERS, DISCOVERY_ENABLED, LAYER_CHECKS,
    MAX_RECON_REQUESTS, MAX_REQUESTS_PER_SCAN, MAX_VERIFY_REQUESTS, NUCLEI_EXTRA_MAX_SECONDS, NUCLEI_EXTRA_MAX_TARGETS,
    NUCLEI_EXTRA_SEVERITY, NUCLEI_EXTRA_SUBDIRS, NUCLEI_MAX_SECONDS, NUCLEI_TECH_MAX_SECONDS, TLS_VERIFY, USER_AGENT,
)
from ..core.auth import AuthSession, build_session, perform_form_login, redact_headers


def _redact_probe(probe):
    """Return a copy of a stored probe with any auth headers redacted (never persist secrets)."""
    if not isinstance(probe, dict):
        return probe
    out = dict(probe)
    if isinstance(out.get("headers"), dict):
        out["headers"] = redact_headers(out["headers"])
    rp = out.get("replay")
    if isinstance(rp, dict) and isinstance(rp.get("headers"), dict):
        rp = dict(rp); rp["headers"] = redact_headers(rp["headers"]); out["replay"] = rp
    return out
from ..core.cvss import severity_from_score
from ..core.net import SafeFetcher, ScopeError, ScopeGuard

STAGES = [
    ("target", "Target"), ("audit", "Audit"), ("scan", "Scan"), ("analysis", "Analysis"),
    ("finding", "Finding"), ("evidence", "Evidence"), ("verification", "Verification"),
    ("memory", "Memory"), ("report", "Report"),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class StageTracker:
    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        self.stages: Dict[str, Dict[str, Any]] = {
            k: {"key": k, "label": label, "state": "pending", "detail": "", "started_at": None, "finished_at": None}
            for k, label in STAGES
        }
        self.current = "queued"
        self._save()

    def _save(self, progress: int | None = None) -> None:
        db.update_scan(self.scan_id, current_stage=self.current, progress=progress, stages=self.stages)

    def start(self, key: str, progress: int, detail: str = "") -> None:
        self.current = key
        s = self.stages[key]
        s.update(state="active", detail=detail, started_at=_now())
        self._save(progress)

    def note(self, key: str, detail: str, progress: int | None = None) -> None:
        self.stages[key]["detail"] = detail
        self._save(progress)

    def done(self, key: str, detail: str = "", progress: int | None = None) -> None:
        s = self.stages[key]
        s.update(state="done", finished_at=_now())
        if detail:
            s["detail"] = detail
        self._save(progress)

    def fail(self) -> None:
        for s in self.stages.values():
            if s["state"] == "active":
                s["state"] = "error"
                s["finished_at"] = _now()
        self.current = "error"
        self._save()


def _memory_note(f: Dict[str, Any], before: Dict[str, Any]) -> Dict[str, Any]:
    row = next((c for c in before["checks"] if c["check_type"] == f.get("check_type")), None)
    seen = mem.fact_times_seen(before, mem.finding_fact_key(f.get("check_id", ""), f.get("url", "")))
    parts = []
    if row and row["status"] == "fertile":
        parts.append(
            f"This check paid off before on this host ({row['scans_with_hits']} of {row['scans_run']} earlier scans, "
            f"yield {row['effective_score']})."
        )
    if seen:
        parts.append(f"This exact finding was already observed in {seen} earlier scan(s).")
    if not parts:
        parts.append("First observation on this host." if not before.get("known") else "No prior yield recorded for this check.")
    return {"note": " ".join(parts), "previously_seen": seen, "check_status": row["status"] if row else "untested"}


def _enabled_checks(layers: List[int]) -> List[str]:
    out: List[str] = []
    for layer in layers:
        out.extend(LAYER_CHECKS.get(int(layer), []))
    # preserve order, unique
    seen = set()
    ordered = []
    for c in out:
        if c not in seen:
            seen.add(c)
            ordered.append(c)
    return ordered


def _gate_ok(own_result: Dict[str, Any]) -> bool:
    """The shared ownership gate: owner instance, or a live DNS-verified non-demo domain."""
    if own_result.get("owner"):
        return True
    return bool(own_result.get("ok")) and not own_result.get("demo") and own_result.get("method") != "owner"


def nuclei_permitted(own_result: Dict[str, Any], mode: str) -> bool:
    """Deep engines (nuclei + asset discovery + tech->CVE) run for deep AND aggressive mode,
    and only behind the ownership gate. Demo targets / unverified users: never."""
    if mode not in ("deep", "aggressive"):
        return False
    return _gate_ok(own_result)


def aggressive_permitted(own_result: Dict[str, Any], mode: str) -> bool:
    """Active exploitation (aggressive mode) needs the explicit aggressive request AND the same
    ownership gate as deep. Demo targets / unverified users: never (403 upstream, downgraded here)."""
    if mode != "aggressive":
        return False
    return _gate_ok(own_result)


async def run_pipeline(scan_id: str, target_url: str, layers: Optional[List[int]] = None, owner: bool = False,
                       mode: str = "light", auth_in: Optional[Dict[str, Any]] = None,
                       autonomous: bool = False) -> None:
    def log(message: str, level: str = "info") -> None:
        db.add_log(scan_id, message, level)

    tracker = StageTracker(scan_id)
    clear_stop(scan_id)
    session_start = _now()
    layers = layers or DEFAULT_LAYERS
    try:
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
        try:
            import urllib3
            urllib3.disable_warnings()
        except Exception:
            pass
        db.update_scan(scan_id, status="running")

        # ------------------------------------------------------------- TARGET
        tracker.start("target", 3, "Validating authorization, ownership and scope")
        log(f"PENTRIX AI session started for target: {target_url}")
        scan_row = db.get_scan(scan_id)
        if not scan_row or not scan_row["authorized"]:
            raise PermissionError("Scan is not marked as authorized (authorized=true is required).")
        log("Authorization confirmation present - scope locked to the target host.", "success")

        own_result = await own.require_for_scan(target_url, owner=owner)
        if own_result.get("owner"):
            log("Owner instance — DNS ownership verification bypassed (owner privilege).", "info")
        elif own_result.get("demo"):
            log("Demo target — ownership proof skipped.", "info")
        elif not own_result.get("ok"):
            raise PermissionError(own_result.get("detail") or "Ownership proof required.")
        else:
            log(f"Ownership verified ({own_result.get('method') or 'cached'}).", "success")

        if mode not in ("deep", "aggressive"):
            mode = "light"
        run_nuclei = nuclei_permitted(own_result, mode)
        run_aggressive = aggressive_permitted(own_result, mode) and AGGRESSIVE_ENABLED
        if mode in ("deep", "aggressive") and not run_nuclei:
            log(f"{mode.capitalize()} mode refused: deep/aggressive engines only run on the owner instance or a "
                "DNS-verified domain. Continuing in light (passive) mode.", "warn")
            mode = "light"
            run_aggressive = False
        _mode_detail = " — passive built-in checks only."
        if run_aggressive:
            _mode_detail = (" — deep engines + ACTIVE exploitation payloads (gated, non-destructive, "
                            "authorized target only).")
        elif run_nuclei:
            _mode_detail = " — nuclei template engine enabled (rate-limited, read-only templates)."
        log(f"Scan mode: {mode}" + _mode_detail, "info")
        # Phase 3: autonomous AI agent toggle - same ownership gate as deep (owner / DNS-verified), never widens the mode.
        agent_on = bool(autonomous) and AGENT_ENABLED and _gate_ok(own_result)
        agent_trace: Optional[Dict[str, Any]] = None
        if autonomous and not agent_on:
            log("Autonomous AI agent refused: it runs only on the owner instance or a DNS-verified domain "
                "(or is disabled by config). Continuing with the normal orchestrated scan.", "warn")
        elif agent_on:
            log(f"Autonomous AI agent: ON (base mode {mode}) — the agent plans the scan stage itself, inside "
                f"the {mode} mode's safety limits.", "info")

        guard = ScopeGuard(target_url)
        await guard.check(target_url)
        host = mem.host_of(target_url)
        before = mem.read(host)
        if before["known"]:
            fertile = ", ".join(before["fertile"]) or "none"
            barren = ", ".join(before["barren"]) or "none"
            log(
                f"Memory read: host '{host}' seen in {before['scans_run']} earlier scan(s); "
                f"{before['learned_facts_count']} learned facts; fertile: {fertile}; barren: {barren}.",
                "info",
            )
        else:
            log(f"Memory read: no prior knowledge of host '{host}' - first assessment.", "info")
        order = mem.priority_order(before)
        enabled = _enabled_checks(layers)
        log(f"Depth layers enabled: {layers} → checks: {', '.join(enabled)}", "info")
        cov.seed_target(scan_id, target_url)
        cov.mark_testing(scan_id, target_url)
        tracker.done("target", f"Scope: {guard.host} · demo={bool(own_result.get('demo'))} · memory: {before['learned_facts_count']} facts", 6)

        cmd_guard = CommandGuard(scan_id=scan_id)
        limits = httpx.Limits(max_connections=10, max_keepalive_connections=5)
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, limits=limits, verify=TLS_VERIFY) as client:
            # ------------------------------------------------- AUTHENTICATED SESSION (optional, gated)
            auth = AuthSession()
            if auth_in and AUTH_ENABLED and _gate_ok(own_result):
                auth = build_session(auth_in)
                if (auth_in.get("login_url") or auth.kind == "form") and AUTH_ALLOW_FORM_LOGIN:
                    auth = await perform_form_login(client, guard, auth_in, auth, log=log)
                elif auth_in.get("login_url") and not AUTH_ALLOW_FORM_LOGIN:
                    log("Authenticated scan: form login is disabled on this instance.", "warn")
                if auth.active():
                    log(f"Authenticated scan: session active (kind={auth.kind}); applied to in-scope requests "
                        f"only. Credentials are never logged, stored or shown in the report.", "success")
                else:
                    log("Authenticated scan requested but no usable session was established; continuing "
                        "unauthenticated.", "info")
            elif auth_in:
                log("Authenticated scan: credentials ignored - only available on the owner instance or a "
                    "DNS-verified non-demo target.", "warn")
            auth_hdr_dict = auth.as_dict() if auth.active() else {}
            auth_hdr_list = auth.header_list() if auth.active() else []
            # -------------------------------------------------------------- AUDIT
            tracker.start("audit", 8, "Mapping the attack surface")
            recon_fetcher = SafeFetcher(client, guard, max_requests=MAX_RECON_REQUESTS, log=log, label="audit",
                                        scan_id=scan_id, command_guard=cmd_guard, auth=auth)
            recon: Dict[str, Any] = await ReconAgent(recon_fetcher, log=log).run(target_url)
            if recon.get("error") == "unreachable":
                raise RuntimeError("Target is unreachable")
            tracker.done("audit", f"HTTP {recon.get('status_code')} - {recon.get('server') or 'server unknown'}", 20)

            # --------------------------------------------------------------- SCAN
            tracker.start("scan", 22, "Running prioritised checks")
            scan_fetcher = SafeFetcher(client, guard,
                                       max_requests=MAX_REQUESTS_PER_SCAN + (AGENT_EXTRA_REQUESTS if agent_on else 0),
                                       log=log, label="scan", scan_id=scan_id, command_guard=cmd_guard, auth=auth)
            scanner = ScannerAgent(scan_fetcher, log=log)
            if agent_on:
                tracker.note("scan", "autonomous AI agent planning the checks", 23)
                agent = AutonomousAgent(scanner, log=log, mode=mode,
                                        should_stop=lambda: db.is_stop_requested(scan_id),
                                        on_update=lambda tr: db.update_scan(scan_id, summary={
                                            "mode": mode, "autonomous": True, "ai_agent": tr, "live": True}))
                raw = await agent.run(target_url, recon, before, order, enabled)
                agent_trace = agent.trace
                if db.is_stop_requested(scan_id):
                    raise ScanStopped(f"Scan {scan_id} stopped")
            else:
                raw = await scanner.run(target_url, recon, memory=before, order=order, enabled_checks=enabled)
            light_count = len(raw)
            discovery: Dict[str, Any] = {}
            tech_list: List[Dict[str, Any]] = []
            nuclei_targets: List[str] = []
            deep_counts: Dict[str, int] = {}
            portscan: Dict[str, Any] = {"ran": False, "open_count": 0, "hosts": []}
            aggr_agent = None
            if run_nuclei:
                deep_t0 = time.monotonic()
                stop = lambda: db.is_stop_requested(scan_id)  # noqa: E731
                final_url = recon.get("final_url") or target_url
                nuclei_targets = [final_url]
                # ---- 1. asset discovery (passive subfinder -> httpx -> ffuf), same gate as nuclei
                base = scope_base_for(guard.host, bool(own_result.get("owner")))
                # ---- 0. katana deep crawl (seeds discovery + the aggressive harvester)
                crawl: Dict[str, Any] = {"ran": False, "kept": 0, "with_params": 0, "urls": []}
                if KATANA_ENABLED and KatanaAgent.available():
                    tracker.note("scan", f"{light_count} built-in findings · deep crawl (katana)", 23)
                    crawl = await KatanaAgent(log=log, should_stop=stop).run(final_url, base, headers=auth_hdr_list)
                    if stop():
                        raise ScanStopped(f"Scan {scan_id} stopped")
                    # merge crawled endpoints into recon links so the aggressive harvester injects them too
                    if crawl.get("urls"):
                        existing = set(recon.get("links") or [])
                        merged = list(recon.get("links") or [])
                        for u in crawl["urls"]:
                            if u not in existing and not is_static_asset(u):
                                existing.add(u)
                                merged.append(u)
                        recon["links"] = merged[:400]
                        log(f"Deep mode: katana crawled {crawl['kept']} in-scope URL(s) "
                            f"({crawl.get('with_params', 0)} with params); recon links now {len(recon['links'])} "
                            f"(seeds the aggressive harvester).", "info")
                if DISCOVERY_ENABLED:
                    tracker.note("scan", f"{light_count} built-in findings · asset discovery (subfinder/httpx/ffuf)", 24)
                    log(f"Deep mode: asset discovery scope = {'*.' + base if base else guard.host} "
                        f"({'owner: registrable domain' if own_result.get('owner') else 'verified domain only'}).", "info")
                    discovery = await DiscoveryAgent(log=log, should_stop=stop).run(final_url, base, seed_urls=crawl.get("urls") or None, headers=auth_hdr_list)
                    if stop():
                        raise ScanStopped(f"Scan {scan_id} stopped")
                    admitted = 0
                    for h in discovery.get("hosts") or []:
                        if not h.get("primary") and base and await guard.allow_host(h["host"], base):
                            admitted += 1
                    n_cov = cov.record_discovered(scan_id, target_url, discovery.get("hosts") or [],
                                                  discovery.get("paths") or [])
                    log(f"Coverage ledger: {n_cov} discovered asset(s) recorded; {admitted} subdomain(s) admitted "
                        f"to the scan scope.", "info")
                # ---- 2. technology fingerprint (httpx tech-detect + nuclei http/technologies + headers)
                live_extra = [h for h in discovery.get("hosts") or []
                              if not h.get("primary") and h["host"] in guard.allowed
                              and ((h.get("status") or 0) < 400 or h.get("status") in (401, 403))]
                tracker.note("scan", "fingerprinting technologies", 27)
                tech_raw = await NucleiAgent(log=log, should_stop=stop, extra_headers=auth_hdr_dict).run_custom(
                    [final_url] + [h["url"] for h in live_extra[:2]], TECH_SUBDIRS, "info", NUCLEI_TECH_MAX_SECONDS,
                    label="nuclei-tech")
                kept = {h["host"] for h in discovery.get("hosts") or []}
                rows = [r for r in discovery.get("httpx_rows") or [] if (urlparse(r.get("url") or "").hostname or "").lower() in kept]
                tech_list = TechCveAgent.collect(recon, rows, tech_raw, final_url)
                log("Technologies: " + (", ".join(f"{t['name']}{' ' + t['version'] if t['version'] else ''}"
                                                  for t in tech_list[:25]) or "none identified"), "info")
                tca = TechCveAgent(log=log, should_stop=stop)
                cve_task = asyncio.create_task(tca.correlate(tech_list))   # NVD lookups overlap the nuclei run
                # ---- 3. main nuclei run on the primary target
                tracker.note("scan", f"{light_count} built-in findings · starting nuclei templates", 28)

                def _np(pct: int, st: Dict[str, Any]) -> None:
                    tracker.note("scan", f"nuclei {pct}% · {st.get('requests', 0)} requests · "
                                         f"{st.get('matched', 0)} matches", 28 + int(14 * min(100, pct) / 100))

                elapsed = time.monotonic() - deep_t0
                main_cap = int(max(600, min(NUCLEI_MAX_SECONDS, DEEP_TOTAL_BUDGET - elapsed - 420)))
                nuc = NucleiAgent(log=log, progress=_np, should_stop=stop, extra_headers=auth_hdr_dict)
                nuclei_raw = await nuc.run(final_url, hard_cap=main_cap)
                if stop():
                    cve_task.cancel()
                    raise ScanStopped(f"Scan {scan_id} stopped")
                # ---- 4. lighter template set on discovered hosts / interesting directories
                extra = [h["url"] for h in live_extra]
                extra += [p["url"] for p in discovery.get("paths") or []
                          if p["status"] == 200 and p["path"].endswith("/") and p["severity"] != "info"][:2]
                extra = list(dict.fromkeys(extra))[:NUCLEI_EXTRA_MAX_TARGETS]
                remaining = int(DEEP_TOTAL_BUDGET - (time.monotonic() - deep_t0) - 180)
                extra_findings: List[Dict[str, Any]] = []
                if extra and remaining > 60:
                    tracker.note("scan", f"nuclei on {len(extra)} discovered asset(s)", 43)
                    log(f"Deep mode: nuclei ({', '.join(NUCLEI_EXTRA_SUBDIRS)}; {NUCLEI_EXTRA_SEVERITY}) on {len(extra)} "
                        f"discovered asset(s), cap {min(NUCLEI_EXTRA_MAX_SECONDS, remaining)}s.", "info")
                    xr = await NucleiAgent(log=log, should_stop=stop, extra_headers=auth_hdr_dict).run_custom(
                        extra, NUCLEI_EXTRA_SUBDIRS, NUCLEI_EXTRA_SEVERITY, min(NUCLEI_EXTRA_MAX_SECONDS, remaining),
                        label="nuclei-extra")
                    seen_k = {tuple(f.get("_nuclei_key") or ()) for f in nuclei_raw}
                    for r in xr:
                        k = result_key(r)
                        host_ok = (r.get("matched-at") or "").split("/")[2:3]
                        if k in seen_k or not host_ok or host_ok[0].split(":")[0].lower() not in guard.allowed:
                            continue
                        seen_k.add(k)
                        try:
                            extra_findings.append(to_finding(r))
                        except Exception:
                            continue
                    nuclei_targets += extra
                    log(f"Deep mode: nuclei on discovered assets -> {len(extra_findings)} additional finding(s).", "success")
                elif extra:
                    log("Deep mode: time budget exhausted - discovered assets not template-scanned this run.", "warn")
                if stop():
                    cve_task.cancel()
                    raise ScanStopped(f"Scan {scan_id} stopped")
                all_nuclei = nuclei_raw + extra_findings
                if nuc.ran:
                    scanner.check_stats["nuclei"] = {"ran": True, "hits": len(all_nuclei)}
                # ---- 5. CVE correlation results
                try:
                    await asyncio.wait_for(cve_task, timeout=240)
                except asyncio.TimeoutError:
                    log("CVE correlation: still waiting on NVD after 240s - continuing with what was resolved.", "warn")
                except Exception as e:
                    log(f"CVE correlation failed: {e}", "warn")
                kev = tc_mod.load_kev()
                confirmed_cves = set()
                for f in all_nuclei:
                    ids = (f.get("nuclei") or {}).get("cve") or []
                    confirmed_cves.update(ids)
                    k = [c for c in ids if c in kev]
                    if k:
                        f["nuclei"]["kev"] = k
                        f["description"] += f"\n\nCISA KEV: {', '.join(k)} - known to be exploited in the wild."
                tech_findings = tc_mod.to_findings(tech_list, confirmed_cves)
                disc_findings = disc_mod.to_findings(discovery, {(f.get("url") or "").rstrip("/") for f in raw + all_nuclei}) if discovery else []
                scanner.check_stats["discovery"] = {"ran": bool(discovery), "hits": len(disc_findings)}
                scanner.check_stats["katana"] = {"ran": bool(crawl.get("ran")), "hits": crawl.get("kept", 0)}
                scanner.check_stats["tech_cve"] = {"ran": True, "hits": len(tech_findings)}
                raw.extend(all_nuclei)
                raw.extend(disc_findings)
                raw.extend(tech_findings)
                # ---- 6. nmap perimeter port/service scan (recon only; same ownership gate)
                nmap_findings: List[Dict[str, Any]] = []
                if NMAP_ENABLED and PortScanAgent.available():
                    tracker.note("scan", "perimeter port/service scan (nmap)", 44)
                    scan_hosts = [h["host"] for h in (discovery.get("hosts") or [])
                                  if not h.get("primary") and h["host"] in guard.allowed]
                    portscan = await PortScanAgent(log=log, should_stop=stop).run(final_url, scan_hosts)
                    if stop():
                        raise ScanStopped(f"Scan {scan_id} stopped")
                    nmap_findings = portscan_to_findings(portscan)
                    scanner.check_stats["nmap"] = {"ran": bool(portscan.get("ran")), "hits": len(nmap_findings)}
                    raw.extend(nmap_findings)
                    log(f"Perimeter scan: {portscan.get('open_count', 0)} open port(s) -> "
                        f"{len(nmap_findings)} finding(s).", "success")
                deep_counts = {"light": light_count, "nuclei_primary": len(nuclei_raw), "nuclei_extra": len(extra_findings),
                               "discovery": len(disc_findings), "tech_cve": len(tech_findings),
                               "katana_urls": crawl.get("kept", 0),
                               "nmap_ports": portscan.get("open_count", 0),
                               "deep_seconds": int(time.monotonic() - deep_t0)}
                log(f"Findings before/after deep mode: {light_count} built-in → {len(raw)} total "
                    f"(nuclei +{len(nuclei_raw)}, nuclei on discovered assets +{len(extra_findings)}, "
                    f"asset discovery +{len(disc_findings)}, version-based CVEs +{len(tech_findings)}) "
                    f"in {deep_counts['deep_seconds']}s.", "success")
            # --------------------------------------------- AGGRESSIVE (active exploitation)
            if run_aggressive:
                from ..agents.aggressive_agent import AggressiveAgent
                tracker.note("scan", "aggressive: active exploitation checks (SSTI/LFI/SQLi/XSS/RCE/SSRF/XXE/JWT…)", 44)
                final_url = recon.get("final_url") or target_url
                aggr_agent = AggressiveAgent(log=log, should_stop=lambda: db.is_stop_requested(scan_id), scan_id=scan_id)
                aggr_raw = await aggr_agent.run(final_url, recon, guard, max_requests=AGGRESSIVE_MAX_REQUESTS, auth=auth)
                if db.is_stop_requested(scan_id):
                    raise ScanStopped(f"Scan {scan_id} stopped")
                scanner.check_stats["aggressive"] = {"ran": True, "hits": len(aggr_raw)}
                raw.extend(aggr_raw)
                deep_counts["aggressive"] = len(aggr_raw)
                log(f"Aggressive mode: +{len(aggr_raw)} confirmed active-exploitation finding(s) "
                    f"({getattr(aggr_agent, '_requests', 0)} active requests).", "success")
                # ---- advanced SQLi confirmation with sqlmap (aggressive only; reuses harvested targets)
                if SQLMAP_ENABLED and SqlmapAgent.available():
                    tracker.note("scan", "aggressive: advanced SQLi confirmation (sqlmap)", 45)
                    sql_targets = getattr(aggr_agent, "targets", []) or []
                    sqlmap_raw = await SqlmapAgent(log=log, should_stop=lambda: db.is_stop_requested(scan_id),
                                                   scan_id=scan_id).run(sql_targets, guard, auth=auth)
                    if db.is_stop_requested(scan_id):
                        raise ScanStopped(f"Scan {scan_id} stopped")
                    scanner.check_stats["sqlmap"] = {"ran": True, "hits": len(sqlmap_raw)}
                    raw.extend(sqlmap_raw)
                    deep_counts["sqlmap"] = len(sqlmap_raw)
                    log(f"Aggressive mode: sqlmap confirmed {len(sqlmap_raw)} SQL injection finding(s).", "success")
            attack_classes = sorted({CHECK_ATTACK_CLASS.get(ct, ct) for ct in scanner.check_stats})
            db.update_scan(scan_id, attack_classes=attack_classes)
            tracker.done("scan", f"{len(raw)} raw findings - {scan_fetcher.request_count} requests", 45)

            # ----------------------------------------------------------- ANALYSIS
            tracker.start("analysis", 47, "Scoring findings with CVSS v3.1")
            analyzer = AnalyzerAgent(log=log)
            findings = analyzer.triage(raw)
            for f in findings:
                stds = std.for_check(f.get("check_id") or "")
                f["standards"] = {k: stds[k] for k in ("owasp_top10", "mitre_attack", "mitre_attack_name", "soc2", "iso27001")}
                f["ready_fix"] = stds.get("ready_fix")
                if f.get("check_type") == "nuclei":
                    f["standards"]["owasp_top10"] = owasp_for(f)
                    f["ready_fix"] = {"summary": f.get("remediation") or "", "snippets": {}}
                elif f.get("check_type") == "tech_cve":
                    f["standards"]["owasp_top10"] = "A06:2021 – Vulnerable and Outdated Components"
                    f["standards"]["mitre_attack"] = "T1190"
                    f["standards"]["mitre_attack_name"] = "Exploit Public-Facing Application"
                    f["ready_fix"] = {"summary": f.get("remediation") or "", "snippets": {}}
                elif f.get("check_type") == "discovery":
                    f["standards"]["owasp_top10"] = (owasp_for({**f, "category": ""}) if f.get("cvss_score")
                                                     else "A05:2021 – Security Misconfiguration")
                    f["standards"]["mitre_attack"] = "T1595.003" if f.get("discovery", {}).get("kind") == "path" else "T1596"
                    f["standards"]["mitre_attack_name"] = ("Active Scanning: Wordlist Scanning"
                                                           if f.get("discovery", {}).get("kind") == "path"
                                                           else "Search Open Technical Databases")
                    f["ready_fix"] = {"summary": f.get("remediation") or "", "snippets": {}}
                elif f.get("check_type") == "aggressive":
                    from ..agents.aggressive_agent import standards_for
                    f["standards"].update(standards_for(f))
                    f["ready_fix"] = {"summary": f.get("remediation") or "", "snippets": {}}
                elif f.get("check_type") == "nmap":
                    f["standards"]["owasp_top10"] = "A05:2021 – Security Misconfiguration"
                    f["standards"]["mitre_attack"] = "T1046"
                    f["standards"]["mitre_attack_name"] = "Network Service Discovery"
                    f["ready_fix"] = {"summary": f.get("remediation") or "", "snippets": {}}
                elif f.get("check_type") == "sqlmap":
                    f["standards"]["owasp_top10"] = "A03:2021 – Injection"
                    f["standards"]["mitre_attack"] = "T1190"
                    f["standards"]["mitre_attack_name"] = "Exploit Public-Facing Application"
                    f["ready_fix"] = {"summary": f.get("remediation") or "", "snippets": {}}
            tracker.done("analysis", f"{len(findings)} findings scored", 52)

            # ------------------------------------------------------------ FINDING
            tracker.start("finding", 53, "Recording findings")
            for f in findings:
                f["verified"] = None
                f["remediation_state"] = "Open"
                f["id"] = db.add_finding(scan_id, f)
            log(f"{len(findings)} findings recorded.", "success")
            tracker.done("finding", f"{len(findings)} recorded", 57)

            # ----------------------------------------------------------- EVIDENCE
            tracker.start("evidence", 58, "Assembling case files and exploit paths")
            for f in findings:
                f["case_file"] = {
                    "finding_id": f["id"], "check_id": f.get("check_id"), "check_type": f.get("check_type"),
                    "probe": _redact_probe(f.get("probe")), "original": f.get("original"), "replay": None,
                    "gate": {"verdict": "PENDING", "reason": "Awaiting verification gate."},
                    "cwe": f.get("cwe"),
                    "cvss": {"vector": f.get("cvss_vector"), "score": f.get("cvss_score"), "severity": f.get("severity")},
                    "severity": {"initial_heuristic": f.get("severity_initial"), "cvss_derived": f.get("severity"),
                                 "final": f.get("severity"), "demoted": False},
                    "remediation": f.get("remediation"),
                    "standards": f.get("standards"),
                    "ready_fix": f.get("ready_fix"),
                    "memory": _memory_note(f, before),
                    "nuclei": f.get("nuclei"),
                    "tech_cve": f.get("tech_cve"),
                    "discovery": f.get("discovery"),
                    "nmap": f.get("nmap"),
                    "sqlmap": f.get("sqlmap"),
                    "scope_base": discovery.get("base_domain") if f.get("check_type") in ("discovery", "tech_cve", "nuclei") else None,
                }
                f["evidence_hash"] = (f.get("original") or {}).get("evidence_sha256")
                f["exploit_path"] = epath.build(f, session_start=session_start)
                db.update_finding(
                    f["id"], case_file=f["case_file"], evidence_hash=f["evidence_hash"],
                    exploit_path=f["exploit_path"], standards=f.get("standards"), ready_fix=f.get("ready_fix"),
                )
                if f["case_file"]["memory"]["previously_seen"] or f["case_file"]["memory"]["check_status"] == "fertile":
                    log(f"Memory: {f['title']} - {f['case_file']['memory']['note']}", "info")
            tracker.done("evidence", f"{len(findings)} case files", 62)

            # ------------------------------------------------------- VERIFICATION
            tracker.start("verification", 63, "Replaying probes against the live target")
            verify_fetcher = SafeFetcher(client, guard, max_requests=DEEP_VERIFY_REQUESTS if run_nuclei else MAX_VERIFY_REQUESTS,
                                         log=log, label="verify",
                                         scan_id=scan_id, command_guard=cmd_guard, auth=auth)
            verifier = VerifierAgent(verify_fetcher, log=log)
            n = max(1, len(findings))
            nuclei_fs = [f for f in findings if f.get("check_type") == "nuclei"]
            nuclei_reproduced: set = set()
            if nuclei_fs:
                tracker.note("verification", f"Re-running {len(nuclei_fs)} matched nuclei template(s)", 63)
                log(f"Verification gate: re-executing the {len({f['nuclei']['template_id'] for f in nuclei_fs})} "
                    f"matched nuclei template(s) against the live target.", "info")
                nuclei_reproduced = await NucleiAgent(
                    log=log, should_stop=lambda: db.is_stop_requested(scan_id), extra_headers=auth_hdr_dict
                ).replay(nuclei_targets or [recon.get("final_url") or target_url], nuclei_fs)
            for i, f in enumerate(findings, 1):
                if db.is_stop_requested(scan_id):
                    raise ScanStopped(f"Scan {scan_id} stopped")
                if f.get("check_type") == "nuclei":
                    hit = tuple(f.get("_nuclei_key") or ()) in nuclei_reproduced
                    replay = {
                        "executed": True, "matched": hit, "status": None, "size": None, "body_sha256": None,
                        "evidence_sha256": (f.get("original") or {}).get("evidence_sha256") if hit else None,
                        "excerpt": (f.get("evidence") or "")[:300], "final_url": f.get("url"),
                        "replayed_at": _now(), "shared_request": True, "hash_match": hit,
                        "reason": "nuclei template re-executed against the live target"
                                  + ("" if hit else " - the match did not reproduce"),
                    }
                elif f.get("check_type") == "aggressive":
                    if aggr_agent is None:
                        from ..agents.aggressive_agent import AggressiveAgent
                        aggr_agent = AggressiveAgent(log=log, should_stop=lambda: db.is_stop_requested(scan_id), scan_id=scan_id)
                    replay = await aggr_agent.replay(f, guard, auth=auth)
                elif f.get("check_type") == "nmap":
                    replay = await PortScanAgent(log=log).replay(f)
                elif f.get("check_type") == "sqlmap":
                    replay = await SqlmapAgent(log=log, should_stop=lambda: db.is_stop_requested(scan_id),
                                               scan_id=scan_id).replay(f, guard, auth=auth)
                else:
                    replay = await verifier.replay(f)
                gate = verifier.gate(replay)
                f["verified"] = gate["verified"]
                cf = f["case_file"]
                cf["replay"] = replay
                cf["gate"] = {**gate, "hash_match": replay.get("hash_match"), "at": replay.get("replayed_at")}
                if replay.get("executed") and replay.get("matched"):
                    f["evidence_hash"] = replay["evidence_sha256"]
                final = f["severity"] if gate["verified"] else demote(f["severity"])
                cf["severity"]["final"] = final
                cf["severity"]["demoted"] = final != f["severity"]
                f["severity"] = final
                cf["cvss"]["severity"] = severity_from_score(f.get("cvss_score") or 0.0)
                f["exploit_path"] = epath.build(f, session_start=session_start, replay=replay)
                db.update_finding(
                    f["id"], verified=f["verified"], evidence_hash=f["evidence_hash"],
                    severity=final, case_file=cf, exploit_path=f["exploit_path"],
                )
                lvl = "success" if gate["verified"] else "warn"
                log(f"Verification gate: {gate['verdict']} - {f['title']} (CVSS {f.get('cvss_score')})", lvl)
                tracker.note("verification", f"{i}/{len(findings)} replayed", 63 + int(22 * i / n))
            confirmed = sum(1 for f in findings if f["verified"])
            log(
                f"Verification complete: {confirmed} confirmed, {len(findings) - confirmed} unverified "
                f"(demoted, not dropped) - {verify_fetcher.request_count} replay requests.",
                "success",
            )
            # ---- Phase 1 (additive): AI second-opinion verification + demonstration-only PoC.
            # Runs only on confirmed-important findings; any AI failure leaves findings untouched.
            ai_verify_summary: Dict[str, Any] = {"ai_status": "skipped", "ai_reason": "disabled"}
            if AI_VERIFY_ENABLED and not db.is_stop_requested(scan_id):
                try:
                    tracker.note("verification", "AI second opinion + PoC", 86)
                    ai_verify_summary = await AIVerifierAgent(log=log, max_items=AI_VERIFY_MAX).run(findings)
                    for f in findings:
                        if "ai_status" in f and isinstance(f.get("case_file"), dict):
                            db.update_finding(f["id"], case_file=f["case_file"])
                except Exception as e:  # never let the AI layer fail a scan
                    log(f"AI verification layer skipped ({type(e).__name__}).", "warn")
                    ai_verify_summary = {"ai_status": "unavailable", "ai_reason": "error"}
            # ---- Phase 2 (additive): AI remediation guidance on the same confirmed-important groups.
            ai_remediation_summary: Dict[str, Any] = {"ai_status": "skipped", "ai_reason": "disabled"}
            if AI_REMEDIATION_ENABLED and not db.is_stop_requested(scan_id):
                try:
                    tracker.note("verification", "AI remediation guidance", 86)
                    ai_remediation_summary = await AIRemediationAgent(log=log, max_items=AI_REMEDIATION_MAX).run(findings, recon=recon)
                    for f in findings:
                        if "ai_remediation_status" in f and isinstance(f.get("case_file"), dict):
                            db.update_finding(f["id"], case_file=f["case_file"])
                except Exception as e:  # never let the AI layer fail a scan
                    log(f"AI remediation layer skipped ({type(e).__name__}).", "warn")
                    ai_remediation_summary = {"ai_status": "unavailable", "ai_reason": "error"}
            tracker.done("verification", f"{confirmed} confirmed / {len(findings) - confirmed} unverified", 86)

            # ------------------------------------------------------------- MEMORY
            tracker.start("memory", 87, "Writing per-target memory")
            results: Dict[str, Dict[str, Any]] = {}
            for ct, st in scanner.check_stats.items():
                hit_fs = [f for f in findings if f.get("check_type") == ct and (f.get("cvss_score") or 0) > 0]
                weights = [mem.SEVERITY_WEIGHT.get(f["severity"], 0.1) for f in hit_fs]
                strength = min(1.0, (max(weights) if weights else 0) + 0.1 * max(0, len(weights) - 1))
                results[ct] = {
                    "ran": st["ran"], "hits": len(hit_fs),
                    "confirmed": sum(1 for f in hit_fs if f["verified"]), "strength": strength,
                }
            facts: Dict[str, str] = {}
            if recon.get("server"):
                facts["banner|server"] = str(recon["server"])
            if recon.get("technologies"):
                facts["stack|technologies"] = ", ".join(recon["technologies"])[:300]
            if recon.get("title"):
                facts["site|title"] = str(recon["title"])
            facts["transport|https_available"] = str(bool(recon.get("https_available") or str(recon.get("final_url", "")).startswith("https")))
            for f in findings:
                if (f.get("cvss_score") or 0) <= 0:
                    continue
                facts[mem.finding_fact_key(f.get("check_id", ""), f.get("url", ""))] = f.get("title", "")[:200]
                cand = (f.get("probe") or {}).get("candidate")
                if cand and f["verified"]:
                    facts[f"hit_url:{f['check_type']}|{cand}"[:300]] = cand
            written = mem.write(host, scan_id, results, facts)
            for ch in written["checks"]:
                log(
                    f"Memory write: {ch['check_type']} {ch['direction']} "
                    f"(yield {ch['score_before']} -> {ch['score_after']}, hits={ch['hits']})", "info",
                )
            log(f"Memory write: {written['facts_written']} facts stored ({written['new_facts']} new) for '{host}'.", "success")
            after = mem.read(host)
            tracker.done("memory", f"{after['learned_facts_count']} facts - {len(after['fertile'])} fertile checks", 90)

            # Coverage finalize
            probed = list(dict.fromkeys(
                (recon_fetcher.probed_urls or []) + (scan_fetcher.probed_urls or []) + (verify_fetcher.probed_urls or [])
            ))
            coverage_snap = cov.finalize(scan_id, target_url, findings, probed_urls=probed, discovered=discovery)
            log(f"Coverage ledger updated: {coverage_snap['total']} assets · {coverage_snap['counts']}", "info")

            # ------------------------------------------------------------- REPORT
            tracker.start("report", 91, "Generating reports")
            analyzed = await analyzer.run(target_url, recon, findings, memory=after)
            findings = analyzed["findings"]
            analysis = analyzed["analysis"]
            try:
                bilingual = await SummaryAgent(log=log).run(target_url, findings, analysis)
            except Exception as e:  # AI is additive: a summary failure must never fail the scan
                log(f"Bilingual summary failed ({type(e).__name__}); continuing without it.", "warn")
                bilingual = {"summary_en": "", "summary_ar": "", "generated_by": "template",
                             "ai_status": "unavailable", "ai_reason": "error"}
            report_info = await ReporterAgent(log=log).run(
                scan_id, target_url, recon, findings, analysis, memory=after, coverage=coverage_snap,
                attack_classes=attack_classes, layers=layers,
                deep={"discovery": discovery or None, "technologies": tech_list or None, "portscan": portscan if portscan.get("ran") else None} if run_nuclei else None,
                authenticated=auth.active(), auth_kind=(auth.kind if auth.active() else "none"),
                bilingual=bilingual,
            )

            summary = {
                "risk_level": analysis.get("risk_level"),
                "risk_level_en": analysis.get("risk_level_en"),
                "risk_score": analysis.get("risk_score"),
                "top_cvss": analysis.get("top_cvss"),
                "severity_counts": analysis.get("severity_counts"),
                "verification": analysis.get("verification"),
                "findings_count": len(findings),
                "engine": analysis.get("engine"),
                "executive_summary": analysis.get("executive_summary"),
                "summary_en": bilingual.get("summary_en"),
                "summary_ar": bilingual.get("summary_ar"),
                "summary_generated_by": bilingual.get("generated_by"),
                "ai_status": bilingual.get("ai_status") or analysis.get("ai_status"),
                "ai_verification": ai_verify_summary,
                "ai_remediation": ai_remediation_summary,
                "autonomous": bool(agent_on),
                "ai_agent": agent_trace,
                "ai_reason": bilingual.get("ai_reason") or analysis.get("ai_reason"),
                "memory": {"host": host, "scans_run": after["scans_run"], "changes": written["checks"],
                           "learned_facts_count": after["learned_facts_count"]},
                "coverage": coverage_snap.get("counts"),
                "attack_classes": attack_classes,
                "layers": layers,
                "mode": mode,
                "authenticated": auth.active(),
                "auth_kind": auth.kind if auth.active() else "none",
                "nuclei": {"enabled": run_nuclei,
                           "findings": sum(1 for f in findings if f.get("check_type") == "nuclei")},
                "deep": deep_counts or None,
                "discovery": ({
                    "base_domain": discovery.get("base_domain"), "subdomains_found": discovery.get("subdomains_found"),
                    "wildcard": discovery.get("wildcard"), "collapsed_hosts": discovery.get("collapsed_hosts"),
                    "crawled": discovery.get("crawled"), "crawled_probed": discovery.get("crawled_probed"),
                    "hosts": [{k: h.get(k) for k in ("url", "host", "status", "title", "tech", "webserver", "ip", "primary")}
                              for h in discovery.get("hosts") or []],
                    "paths": [{k: p.get(k) for k in ("url", "path", "status", "length", "content_type", "severity", "title")}
                              for p in discovery.get("paths") or []],
                } if discovery else None),
                "portscan": ({"open_count": portscan.get("open_count"), "hosts": portscan.get("hosts")}
                             if portscan.get("ran") else None),
                "technologies": (tc_mod.tech_summary(tech_list, {c for f in findings for c in ((f.get("nuclei") or {}).get("cve") or [])})
                                 if run_nuclei else None),
                "is_demo": bool(own_result.get("demo")),
                "guard_blocks": len(cmd_guard.blocks),
                "report": {"markdown_path": report_info.get("markdown_path"), "html_path": report_info.get("html_path")},
                "recon": {
                    "final_url": recon.get("final_url"), "status_code": recon.get("status_code"),
                    "title": recon.get("title"), "server": recon.get("server"),
                    "technologies": recon.get("technologies"),
                },
            }
            tracker.done("report", "Markdown + HTML ready", 99)
            tracker.current = "done"
            db.update_scan(scan_id, status="completed", progress=100, current_stage="done", summary=summary,
                           attack_classes=attack_classes)
            log("Scan completed successfully.", "success")

    except ScanStopped as e:
        log(f"Kill switch engaged — scan stopped by operator. {e}", "warn")
        tracker.fail()
        db.update_scan(scan_id, status="stopped", current_stage="stopped", error="Stopped by operator",
                       progress=db.get_scan(scan_id).get("progress") if db.get_scan(scan_id) else None)
        log("Audit: scan status set to stopped.", "warn")
    except (ScopeError, PermissionError) as e:
        log(f"Scan refused: {e}", "error")
        tracker.fail()
        db.update_scan(scan_id, status="failed", current_stage="error", error=str(e))
    except Exception as e:
        if db.is_stop_requested(scan_id):
            log(f"Kill switch engaged — scan stopped. {e}", "warn")
            tracker.fail()
            db.update_scan(scan_id, status="stopped", current_stage="stopped", error="Stopped by operator")
        else:
            log(f"Scan failed: {e}", "error")
            log(traceback.format_exc(), "error")
            tracker.fail()
            db.update_scan(scan_id, status="failed", current_stage="error", error=str(e))
    finally:
        clear_stop(scan_id)
