"""
PENTRIX AI - AutonomousAgent  (Phase 3: the AI plans and drives the SCAN stage itself)

Loop (bounded):  observe -> hypothesize -> choose actions -> run them -> observe again ... -> stop
  * observation = redacted recon facts + findings so far + checks still available + request budget left
  * actions are picked from a CLOSED whitelist and executed by the EXISTING ScannerAgent code paths:
        run_check    : one of the built-in read-only checks enabled for this scan (security_headers, cors, ...)
        probe_paths  : extra same-origin relative paths (GET) classified with ScannerAgent._classify_path
        probe_params : same-origin URLs with query parameters handed to the XSS / SQL-error checks first
        finish       : stop planning
  * everything goes through the scan's SafeFetcher (scope guard, internal-address guard, request budget,
    kill switch); the agent never builds its own HTTP client and never sends anything but GET.
  * it never touches severity / CVSS / verdicts: its raw findings go through the normal ANALYSIS ->
    EVIDENCE -> live-replay VERIFICATION gate exactly like the normal pipeline.
  * Deep / aggressive engines are NOT controlled here - they still run afterwards only if the base mode and
    the ownership gate allow them (the agent can never widen what the mode permits).

Hard caps: AGENT_MAX_ITERATIONS planning rounds, AGENT_MAX_AI_CALLS LLM calls, AGENT_MAX_SECONDS wall time,
AGENT_MAX_EXTRA_PATHS / AGENT_MAX_EXTRA_URLS extra probes.  Graceful fallback (mandatory): any LLM failure
(no key / 401 / 402 / 429 / timeout / bad JSON / exception) ends planning and the agent runs every remaining
enabled check in the normal memory order - i.e. the scan degrades to the normal orchestrated scan, never fails.
A final "coverage sweep" also guarantees coverage is never below the normal Light scan.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from ..core import llm
from ..core.config import (AGENT_MAX_AI_CALLS, AGENT_MAX_EXTRA_PATHS, AGENT_MAX_EXTRA_URLS, AGENT_MAX_ITERATIONS,
                           AGENT_MAX_SECONDS)
from .ai_verifier import _redact
from .scanner import EXPOSURE_FIX, ScannerAgent

LogFn = Callable[[str, str], None]

CHECK_DESC = {
    "security_headers": "passive: missing browser security headers",
    "info_disclosure": "passive: Server / X-Powered-By version disclosure",
    "cookies": "passive: cookie Secure / HttpOnly flags",
    "transport": "passive: HTTP without HTTPS enforcement",
    "cors": "read-only: CORS origin reflection (one GET with an Origin header)",
    "exposed_paths": "read-only: ~33 common sensitive files/paths (.env, .git, backups, phpinfo, admin...)",
    "xss_reflection": "read-only: harmless marker reflected in query parameters",
    "sql_errors": "read-only: quote characters in parameters -> database error messages",
}
# rough request cost of each check, reserved so the agent's extra probes never starve the baseline sweep
CHECK_COST = {"exposed_paths": 36, "xss_reflection": 20, "sql_errors": 30, "cors": 2}
_PATH_OK = re.compile(r"^[A-Za-z0-9._~/\-]{1,80}$")
_QUERY_OK = re.compile(r"^[A-Za-z0-9._~\-=&%+]{0,120}$")


class _AgentScanner(ScannerAgent):
    """ScannerAgent whose parameter checks try the agent's chosen URLs first (same code, same probes)."""

    def __init__(self, base: ScannerAgent):
        self.__dict__.update(base.__dict__)   # share fetcher / memory / recon_resp / soft404 / stats
        self._base = base
        self.agent_urls: List[str] = []

    def _candidate_param_urls(self, base: str, recon: Dict[str, Any], hint_prefix: str) -> List[str]:
        rest = ScannerAgent._candidate_param_urls(self, base, recon, hint_prefix)
        out, seen = [], set()
        for u in self.agent_urls + rest:
            if u not in seen:
                seen.add(u); out.append(u)
        return out[:24]


class AutonomousAgent:
    name = "AutonomousAgent"

    def __init__(self, scanner: ScannerAgent, log: Optional[LogFn] = None, mode: str = "light",
                 should_stop: Optional[Callable[[], bool]] = None,
                 on_update: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.scanner = scanner
        self.log = log or (lambda msg, level="info": None)
        self.mode = mode
        self.should_stop = should_stop or (lambda: False)
        self._soft_checked = False
        # checks that ran IN FULL (run_check / sweep). Targeted probe_paths / probe_params actions also add to
        # scanner.check_stats, but must never stop the full check from running (coverage >= normal scan).
        self.full_ran: set = set()
        self._on_update = on_update
        self.trace: Dict[str, Any] = {
            "enabled": True, "status": "running", "fallback": None, "iterations": [], "ai_calls": 0,
            "caps": {"iterations": AGENT_MAX_ITERATIONS, "ai_calls": AGENT_MAX_AI_CALLS,
                     "seconds": AGENT_MAX_SECONDS, "extra_paths": AGENT_MAX_EXTRA_PATHS,
                     "extra_urls": AGENT_MAX_EXTRA_URLS},
            "checks_by_agent": [], "checks_by_sweep": [], "extra_paths": 0, "extra_urls": 0,
            "findings_by_agent": 0, "model": None, "usage": {"total_tokens": 0},
        }

    # ------------------------------------------------------------------ helpers
    def _obs(self, base: str, recon: Dict[str, Any], findings: List[Dict[str, Any]], remaining: List[str],
             it: int) -> Dict[str, Any]:
        p = urlparse(base)
        links = []
        for l in (recon.get("links") or [])[:40]:
            lp = urlparse(l)
            if lp.netloc in ("", p.netloc):
                links.append(_redact((lp.path or "/") + (("?" + lp.query) if lp.query else ""), 120))
        return {
            "iteration": it, "max_iterations": AGENT_MAX_ITERATIONS, "scan_mode": self.mode,
            "target_origin": f"{p.scheme}://{p.netloc}",
            "recon": {
                "status": recon.get("status_code"), "title": _redact(recon.get("title"), 120),
                "server": _redact(recon.get("server"), 80), "powered_by": _redact(recon.get("powered_by"), 80),
                "technologies": [_redact(t, 60) for t in (recon.get("technologies") or [])[:10]],
                "response_headers": sorted(list((recon.get("headers") or {}).keys()))[:30],
                "same_origin_links": links[:25],
                "forms": len(recon.get("forms") or []),
                "robots_txt": _redact(recon.get("robots_txt"), 400) if recon.get("robots_txt") else None,
                "https_available": recon.get("https_available"),
            },
            "checks_available": {c: CHECK_DESC.get(c, "") for c in remaining},
            "checks_done": sorted(self.full_ran),
            "findings_so_far": [{"title": _redact(f.get("title"), 140), "severity": f.get("severity"),
                                 "path": _redact(urlparse(f.get("url") or "").path, 100)} for f in findings][:40],
            "budget": {"requests_used": self.scanner.request_count, "requests_max": self.scanner.fetcher.max_requests,
                       "extra_paths_left": AGENT_MAX_EXTRA_PATHS - self.trace["extra_paths"],
                       "extra_urls_left": AGENT_MAX_EXTRA_URLS - self.trace["extra_urls"]},
        }

    async def _plan(self, obs: Dict[str, Any]) -> llm.LLMResult:
        system = (
            "You are the planning brain of PENTRIX AI, an AUTHORIZED, non-destructive web vulnerability scanner. "
            "You drive the scan step by step: reason about the target from the observation, form hypotheses, and "
            "pick the next actions. You can ONLY choose from these actions: "
            "{\"type\":\"run_check\",\"check\":<one key of checks_available>} ; "
            "{\"type\":\"probe_paths\",\"paths\":[relative paths like \".git/config\" or \"backup.zip\", max 8]} - read-only "
            "GETs for files your findings/technologies suggest (e.g. .git/HEAD found -> .git/config; PHP -> info.php, "
            "composer.json; robots.txt Disallow entries; backups of found files) ; "
            "{\"type\":\"probe_params\",\"urls\":[same-origin relative URLs WITH a query parameter, e.g. \"/search?q=1\", max 6],"
            "\"checks\":[\"xss_reflection\"|\"sql_errors\"]} - feeds those URLs to the read-only XSS-marker / SQL-error checks ; "
            "{\"type\":\"finish\"}. Rules: never request destructive actions, logins, brute force or anything outside "
            "the target origin; prefer high-value checks first; at most 4 actions per iteration; finish when the "
            "remaining work is unlikely to find more. Keep each thought to 1-2 sentences, factual, no secrets. "
            "Arabic must be fluent professional Arabic. Reply with JSON only: "
            "{\"thought_en\":\"...\",\"thought_ar\":\"...\",\"hypotheses\":[\"short\"],\"hypotheses_ar\":[\"same in Arabic\"],\"actions\":[...],\"done\":false}"
        )
        res = await llm.chat_json(
            [{"role": "system", "content": system},
             {"role": "user", "content": "Observation:\n" + json.dumps(obs, ensure_ascii=False)}],
            purpose="agent_plan", max_tokens=900, timeout=25, retries=1,
            validate=lambda d: isinstance(d, dict) and isinstance(d.get("actions", []), list),
        )
        self.trace["ai_calls"] += 1
        if res.model:
            self.trace["model"] = res.model
        try:
            self.trace["usage"]["total_tokens"] += int((res.usage or {}).get("total_tokens") or 0)
        except (TypeError, ValueError):
            pass
        return res

    def _clean_paths(self, raw: Any, done_urls: set, root: str) -> List[str]:
        out = []
        for x in (raw if isinstance(raw, list) else [])[:8]:
            s = str(x or "").strip().lstrip("/")
            if not s or ".." in s or "//" in s or not _PATH_OK.match(s):
                continue
            u = urljoin(root, s)
            if u in done_urls:
                continue
            out.append(s)
        return out

    def _clean_urls(self, raw: Any, root: str, netloc: str) -> List[str]:
        out = []
        for x in (raw if isinstance(raw, list) else [])[:6]:
            s = str(x or "").strip()
            pu = urlparse(s)
            if pu.scheme or pu.netloc:
                if pu.netloc != netloc:
                    continue
                s = (pu.path or "/") + ("?" + pu.query if pu.query else "")
            if "?" not in s:
                continue
            path, _, q = s.partition("?")
            path = path.lstrip("/")
            if ".." in path or (path and not _PATH_OK.match(path)) or not _QUERY_OK.match(q) or "=" not in q:
                continue
            out.append(urljoin(root, path) + "?" + q)
        return out

    def _push(self) -> None:
        """Publish the live trace (for the UI panel). Never raises."""
        if self._on_update:
            try:
                self._on_update(self.trace)
            except Exception:  # noqa: BLE001
                pass

    def _extra_room(self, remaining: List[str]) -> int:
        """Requests the agent may still spend on EXTRA probes without eating the baseline checks' share."""
        reserve = sum(CHECK_COST.get(c, 0) for c in remaining)
        return max(0, self.scanner.fetcher.max_requests - self.scanner.request_count - reserve)

    # ------------------------------------------------------------------ main
    async def run(self, target_url: str, recon: Dict[str, Any], memory: Dict[str, Any], order: List[str],
                  enabled_checks: List[str]) -> List[Dict[str, Any]]:
        """Never raises (except stop). Returns raw findings, same shape as ScannerAgent.run()."""
        sc = self.scanner
        base = recon.get("final_url") or target_url
        p = urlparse(base)
        root = f"{p.scheme}://{p.netloc}/"
        # Initialise the shared scanner state exactly like ScannerAgent.run() does.
        from ..core.net import Fetched
        sc.memory = memory or {"facts": [], "checks": []}
        enabled = [c for c in (order or enabled_checks) if c in set(enabled_checks)]
        sc.order = list(enabled)
        sc.recon_resp = Fetched(
            url=base, status=int(recon.get("status_code") or 0), headers=dict(recon.get("headers") or {}),
            body=b"", text="", set_cookies=list(recon.get("set_cookies_raw") or []),
            size_override=recon.get("response_size"), sha_override=recon.get("response_sha256"),
        )
        sc.soft404 = False
        handlers = {
            "security_headers": sc._check_security_headers, "info_disclosure": sc._check_info_disclosure,
            "cookies": sc._check_cookies, "transport": sc._check_transport, "cors": sc._check_cors,
            "exposed_paths": sc._check_exposed_paths, "xss_reflection": sc._check_xss, "sql_errors": sc._check_sql,
        }
        findings: List[Dict[str, Any]] = []
        keys = set()

        def add(got: List[Dict[str, Any]]) -> int:
            n = 0
            for f in got or []:
                k = (f.get("check_id"), f.get("url"))
                if k in keys:
                    continue
                keys.add(k); findings.append(f); n += 1
            return n

        async def run_check(ct: str, by: str) -> int:
            fn = handlers.get(ct)
            if not fn or ct in self.full_ran or ct not in enabled:
                return 0
            prev = (sc.check_stats.get(ct) or {}).get("hits", 0)
            got = await fn(base, recon)
            self.full_ran.add(ct)
            sc._record(ct, got)
            sc.check_stats[ct]["hits"] += prev
            self.trace["checks_by_" + by].append(ct)
            return add(got)

        self.log(f"[agent] Autonomous AI agent engaged — caps: {AGENT_MAX_ITERATIONS} planning rounds, "
                 f"{AGENT_MAX_AI_CALLS} AI calls, {AGENT_MAX_SECONDS}s, request budget {sc.fetcher.max_requests}. "
                 f"Read-only actions only; every finding still goes through live-replay verification.", "info")
        t0 = time.monotonic()
        fallback = None
        try:
            if not llm.llm_configured():
                fallback = "no_key"
            it = 0
            transient_retry_used = False
            while fallback is None:
                if self.should_stop():
                    break
                it += 1
                if it > AGENT_MAX_ITERATIONS:
                    self.log(f"[agent] Iteration cap reached ({AGENT_MAX_ITERATIONS}); planning stopped.", "info")
                    break
                if self.trace["ai_calls"] >= AGENT_MAX_AI_CALLS:
                    self.log(f"[agent] AI-call cap reached ({AGENT_MAX_AI_CALLS}); planning stopped.", "info")
                    break
                if time.monotonic() - t0 > AGENT_MAX_SECONDS:
                    self.log(f"[agent] Time cap reached ({AGENT_MAX_SECONDS}s); planning stopped.", "info")
                    break
                if sc.fetcher.exhausted:
                    self.log("[agent] Request budget exhausted; planning stopped.", "info")
                    break
                remaining = [c for c in enabled if c not in self.full_ran]
                res = await self._plan(self._obs(base, recon, findings, remaining, it))
                if (not res.ok and not transient_retry_used and res.reason in ("server_error", "timeout", "bad_response", "bad_json", "invalid_json", "unavailable")
                        and self.trace["ai_calls"] < AGENT_MAX_AI_CALLS):
                    # provider hiccup (e.g. HTTP 503 "high demand"): one paced retry per scan, within the AI-call cap
                    transient_retry_used = True
                    self.log(f"[agent] AI planner hiccup ({res.reason}); retrying once...", "info")
                    await asyncio.sleep(4)
                    res = await self._plan(self._obs(base, recon, findings, remaining, it))
                if not res.ok:
                    if self.trace["iterations"]:
                        # planner already drove >= 1 round: stop planning, keep its results (not a fallback)
                        self.trace["stopped_reason"] = res.reason or "unavailable"
                        self.log(f"[agent] AI planner stopped ({self.trace['stopped_reason']}) after "
                                 f"{len(self.trace['iterations'])} round(s); remaining checks run as normal.", "info")
                        break
                    fallback = res.reason or "unavailable"
                    break
                d = res.data or {}
                thought_en = _redact(d.get("thought_en"), 400).strip()
                thought_ar = _redact(d.get("thought_ar"), 400).strip()
                hyps = [_redact(h, 140) for h in (d.get("hypotheses") or []) if isinstance(h, (str, int, float))][:4]
                hyps_ar = [_redact(h, 160) for h in (d.get("hypotheses_ar") or []) if isinstance(h, str)][:4]
                step = {"n": it, "thought_en": thought_en, "thought_ar": thought_ar, "hypotheses": hyps,
                        "hypotheses_ar": hyps_ar,
                        "actions": [], "new_findings": 0}
                self.trace["iterations"].append(step)
                self.log(f"[agent] Plan {it}/{AGENT_MAX_ITERATIONS}: {thought_en or '(no rationale given)'}", "info")
                self._push()
                if hyps:
                    self.log("[agent] Hypotheses: " + " | ".join(hyps), "info")
                actions = [a for a in (d.get("actions") or []) if isinstance(a, dict)][:4]
                finish = bool(d.get("done"))
                did_something = False
                for a in actions:
                    if self.should_stop() or sc.fetcher.exhausted:
                        break
                    typ = str(a.get("type") or "")
                    if typ == "finish":
                        finish = True
                        continue
                    if typ == "run_check":
                        ct = str(a.get("check") or "")
                        if ct not in remaining or ct in self.full_ran:
                            continue
                        self.log(f"[agent] Action: run check {ct}", "info")
                        n = await run_check(ct, "agent")
                        step["actions"].append({"type": typ, "check": ct, "new": n}); step["new_findings"] += n
                        did_something = True
                    elif typ == "probe_paths":
                        left = AGENT_MAX_EXTRA_PATHS - self.trace["extra_paths"]
                        done_urls = {f.get("url") for f in findings}
                        room = self._extra_room([c for c in enabled if c not in self.full_ran])
                        paths = self._clean_paths(a.get("paths"), done_urls, root)[:max(0, min(left, room - 1))]
                        if not paths:
                            continue
                        self.log(f"[agent] Action: probe {len(paths)} targeted path(s): {', '.join(paths)}", "info")
                        if not self._soft_checked and "exposed_paths" not in self.full_ran:
                            self._soft_checked = True   # same soft-404 baseline the exposed_paths check uses
                            pr = await sc.fetcher.get(urljoin(root, f"pentrix-{secrets.token_hex(6)}"))
                            sc.soft404 = bool(pr is not None and pr.status == 200)
                        got = []
                        for path in paths:
                            if sc.fetcher.exhausted:
                                break
                            self.trace["extra_paths"] += 1
                            url = urljoin(root, path)
                            resp = await sc.fetcher.get(url)
                            if resp is None or resp.status != 200:
                                continue
                            cls = await sc._classify_path(path, resp, recon)
                            if not cls:
                                continue
                            check_id, sev, title, desc, cwe, assertion = cls
                            got.append(sc._finding(
                                check_id=check_id, check_type="exposed_paths", title=title, severity=sev,
                                category="Exposure", cwe=cwe, description=desc,
                                evidence=f"HTTP {resp.status}; sample: {(resp.text or '')[:240]!r}",
                                remediation=EXPOSURE_FIX, url=url, assertion=assertion, original=resp, candidate=path,
                            ))
                            self.log(f"Discovered: {title}", "warn" if sev in ("high", "critical") else "info")
                        n = add(got)
                        st = sc.check_stats.setdefault("exposed_paths", {"ran": True, "hits": 0})
                        st["hits"] = st.get("hits", 0) + n
                        step["actions"].append({"type": typ, "paths": paths, "new": n}); step["new_findings"] += n
                        did_something = True
                    elif typ == "probe_params":
                        left = AGENT_MAX_EXTRA_URLS - self.trace["extra_urls"]
                        room = self._extra_room([c for c in enabled if c not in self.full_ran])
                        urls = self._clean_urls(a.get("urls"), root, p.netloc)[:max(0, min(left, room // 4))]
                        cks = [c for c in (a.get("checks") or ["xss_reflection", "sql_errors"])
                               if c in ("xss_reflection", "sql_errors") and c in enabled]
                        if not urls or not cks:
                            continue
                        self.trace["extra_urls"] += len(urls)
                        self.log(f"[agent] Action: targeted {'/'.join(cks)} probes on {len(urls)} URL(s): "
                                 + ", ".join(urlparse(u).path + "?" + urlparse(u).query for u in urls), "info")
                        asc = _AgentScanner(sc)
                        asc.agent_urls = urls
                        n = 0
                        for ct in cks:
                            fn = asc._check_xss if ct == "xss_reflection" else asc._check_sql
                            got = await fn(base, recon)
                            k = add(got); n += k
                            st = sc.check_stats.get(ct)
                            if st is None:
                                sc._record(ct, got); self.trace["checks_by_agent"].append(ct)
                            else:
                                st["hits"] = st.get("hits", 0) + k
                        step["actions"].append({"type": typ, "urls": [urlparse(u).path + "?" + urlparse(u).query for u in urls],
                                                "checks": cks, "new": n})
                        step["new_findings"] += n
                        did_something = True
                self._push()
                self.log(f"[agent] Iteration {it} result: {step['new_findings']} new finding(s), "
                         f"{sc.request_count}/{sc.fetcher.max_requests} requests used.", "info")
                if finish:
                    self.log("[agent] Agent decided the planned work is complete.", "success")
                    break
                if not did_something:
                    self.log("[agent] No further useful actions proposed; planning stopped.", "info")
                    break
        except Exception as e:  # noqa: BLE001 - the agent must never break a scan
            if e.__class__.__name__ == "ScanStopped":
                raise
            fallback = f"error:{type(e).__name__}"
        if fallback:
            self.trace["fallback"] = fallback
            self.log(f"[agent] AI planner unavailable ({fallback}); falling back to the normal orchestrated "
                     f"scan for the remaining checks.", "warn")
        # ---- coverage sweep: never below the normal Light/Deep built-in coverage
        rest = [c for c in enabled if c not in self.full_ran]
        if rest and not self.should_stop():
            self.log("[agent] Coverage sweep (baseline guarantee): " + ", ".join(rest), "info")
            for ct in rest:
                if self.should_stop():
                    break
                await run_check(ct, "sweep")
        self.trace["findings_by_agent"] = sum(s.get("new_findings", 0) for s in self.trace["iterations"])
        self.trace["status"] = "fallback" if fallback else "ok"
        self.trace["seconds"] = round(time.monotonic() - t0, 1)
        self.trace["requests"] = sc.request_count
        from ..core.config import CHECK_ATTACK_CLASS
        sc.attack_classes = sorted({CHECK_ATTACK_CLASS.get(ct, ct) for ct in sc.check_stats})
        self._push()
        self.log(f"[agent] Done: {len(self.trace['iterations'])} planning round(s), {self.trace['ai_calls']} AI call(s), "
                 f"{len(findings)} raw finding(s), {sc.request_count} requests.", "success")
        self.log(f"Scan complete - {len(findings)} raw findings, HTTP requests={sc.request_count}", "success")
        return findings
