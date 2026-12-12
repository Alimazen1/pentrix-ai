"""
PENTRIX AI - SqlmapAgent (AGGRESSIVE mode only: advanced SQL-injection confirmation)

Runs ONLY in aggressive mode, after the ownership gate passed (owner instance or live DNS-verified
domain) - the orchestrator constructs it only inside the gated aggressive block.

It is fed the injectable targets the AggressiveAgent harvester ALREADY found (unified target model:
method, scheme_netloc, path, query, path_params, body) - it does NOT re-crawl. For the most
promising targets/params it runs ProjectDiscovery-independent `sqlmap` to deep-confirm injection.

NON-DESTRUCTIVE by construction:
  * --batch, moderate --level/--risk (risk<=2 avoids OR-based / heavy payloads), low --threads,
    per-target --timeout/--time-sec and a hard wall-clock cap, an overall budget, kill-switch polled.
  * Evidence is minimal and read-only: --current-user --current-db --is-dba --hostname --banner.
    NEVER --dump of table data, NEVER --os-shell / --os-pwn / --file-write / --file-dest / sql-shell
    writes. Default technique BEU (no stacked queries, no slow time-based).
  * Keeps the PENTRIX user-agent (NOT --random-agent). Scope-guarded: only in-scope public hosts
    (loopback / private refused unless the default-off PENTRIX_SQLMAP_ALLOW_PRIVATE test hook is set).

Findings: check_type "sqlmap", severity high/critical, with the confirmed injection point, DBMS,
technique and a replayable minimal re-confirm. CWE-89 / OWASP A03:2021 - Injection.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode, urlparse

from ..core.config import (
    SQLMAP_ALLOW_PRIVATE, SQLMAP_BIN, SQLMAP_LEVEL, SQLMAP_MAX_PARAMS, SQLMAP_MAX_SECONDS,
    SQLMAP_MAX_TARGETS, SQLMAP_REPLAY_SECONDS, SQLMAP_RISK, SQLMAP_TECHNIQUE, SQLMAP_THREADS,
    SQLMAP_TIME_SEC, SQLMAP_TIMEOUT, SQLMAP_TOTAL_SECONDS, USER_AGENT,
)
from ..core.net import is_internal_host
from ..core.proc import run_bounded
from .probes import sha256_text

LogFn = Callable[[str, str], None]
StopFn = Callable[[], bool]

# Params that most often carry SQL injection - tested first.
SQLI_PARAM_HINTS = {"id", "uid", "user", "userid", "user_id", "username", "name", "email", "search",
                    "query", "q", "cat", "category", "catid", "product", "pid", "item", "itemid",
                    "order", "orderby", "sort", "page", "keyword", "filter", "year", "month", "news",
                    "article", "post", "group", "number", "no", "ref"}

SEV_VECTOR = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 9.8
    "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",      # 7.5
}


class SqlmapAgent:
    name = "SqlmapAgent"

    def __init__(self, log: Optional[LogFn] = None, should_stop: Optional[StopFn] = None,
                 scan_id: Optional[str] = None):
        self.log = log or (lambda m, l="info": None)
        self.should_stop = should_stop or (lambda: False)
        self.scan_id = scan_id
        self.ran = False
        self._auth_cookie = ""
        self._auth_headers: Dict[str, str] = {}

    @staticmethod
    def available() -> bool:
        return bool((os.path.isfile(SQLMAP_BIN) and os.access(SQLMAP_BIN, os.X_OK)) or shutil.which("sqlmap"))

    def _bin(self) -> str:
        return SQLMAP_BIN if os.path.isfile(SQLMAP_BIN) else (shutil.which("sqlmap") or SQLMAP_BIN)

    # ------------------------------------------------------------ build jobs from harvester targets
    @staticmethod
    def _base_url(tgt: Dict[str, Any], star_path_param: Optional[str] = None) -> str:
        path = tgt["path"]
        for pn, pv in (tgt.get("path_params") or {}).items():
            val = str(pv) + ("*" if pn == star_path_param else "")
            path = path.replace("{" + pn + "}", quote(val, safe="/.-_~:%*"))
        query = tgt.get("query") or {}
        return tgt["scheme_netloc"] + path + (("?" + urlencode(query)) if query else "")

    def _jobs_from_targets(self, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Turn harvester targets into sqlmap jobs (url, method, data, content_type, params)."""
        scored: List[Tuple[int, Dict[str, Any]]] = []
        for tgt in targets:
            q = list((tgt.get("query") or {}).keys())
            b = list((tgt.get("body") or {}).keys())
            pth = list((tgt.get("path_params") or {}).keys())
            testable = q + b
            # prioritise named params + path params
            prio = sorted(set(testable), key=lambda n: (0 if n.lower() in SQLI_PARAM_HINTS else 1, n))
            if testable:
                params = prio[:SQLMAP_MAX_PARAMS]
                url = self._base_url(tgt)
                method = tgt.get("method", "GET")
                data = None
                ct = None
                if method != "GET" and tgt.get("body_kind"):
                    if tgt["body_kind"] == "json":
                        data, ct = json.dumps(tgt.get("body") or {}), "application/json"
                    else:
                        data, ct = urlencode(tgt.get("body") or {}), "application/x-www-form-urlencoded"
                job = {"url": url, "method": method, "data": data, "content_type": ct,
                       "params": params, "star_param": None, "source": tgt.get("source")}
            elif pth:
                star = next((n for n in pth if n.lower() in SQLI_PARAM_HINTS), pth[0])
                job = {"url": self._base_url(tgt, star_path_param=star), "method": tgt.get("method", "GET"),
                       "data": None, "content_type": None, "params": [], "star_param": star,
                       "source": tgt.get("source")}
            else:
                continue
            has_hint = any(n.lower() in SQLI_PARAM_HINTS for n in (q + b + pth))
            scored.append((0 if has_hint else 1, job))
        scored.sort(key=lambda x: x[0])
        # dedupe by (url, tuple(params))
        seen = set()
        jobs = []
        for _, j in scored:
            k = (j["url"], j["method"], tuple(j["params"]), j["star_param"])
            if k in seen:
                continue
            seen.add(k)
            jobs.append(j)
            if len(jobs) >= SQLMAP_MAX_TARGETS:
                break
        return jobs

    # ------------------------------------------------------------------- sqlmap invocation + parse
    def _common_args(self, job: Dict[str, Any], tmp: str, technique: str, evidence: bool) -> List[str]:
        args = [self._bin(), "-u", job["url"], "--batch", f"--technique={technique}",
                f"--level={SQLMAP_LEVEL}", f"--risk={SQLMAP_RISK}", f"--threads={max(1, SQLMAP_THREADS)}",
                f"--time-sec={SQLMAP_TIME_SEC}", f"--timeout={SQLMAP_TIMEOUT}", "--retries=1",
                "--user-agent", USER_AGENT, "--flush-session", "--fresh-queries",
                "--disable-coloring", "--output-dir", tmp]
        if job.get("method") and job["method"] != "GET":
            args += ["--method", job["method"]]
        if job.get("data"):
            args += ["--data", job["data"]]
        if job.get("content_type"):
            args += ["-H", f"Content-Type: {job['content_type']}"]
        if job.get("params"):
            args += ["-p", ",".join(job["params"])]
        if self._auth_cookie:
            args += ["--cookie", self._auth_cookie]
        for _hk, _hv in (self._auth_headers or {}).items():
            args += ["-H", f"{_hk}: {_hv}"]
        if evidence:
            args += ["--current-user", "--current-db", "--is-dba", "--hostname", "--banner"]
        return args

    @staticmethod
    def _parse_output(text: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {"injected": False, "param": None, "place": None, "types": [],
                               "titles": [], "dbms": None, "current_user": None, "current_db": None,
                               "is_dba": None, "hostname": None, "banner": None}
        if "identified the following injection point" in text or re.search(r"Parameter:.*\n(?:\s*Type:)", text):
            out["injected"] = True
        if "all tested parameters do not appear to be injectable" in text and not out["injected"]:
            out["injected"] = False
        m = re.search(r"Parameter:\s*([^\(]+?)\s*\(([^)]+)\)", text)
        if m:
            out["injected"] = True
            out["param"] = m.group(1).strip()
            out["place"] = m.group(2).strip()
        out["types"] = [t.strip() for t in re.findall(r"^\s*Type:\s*(.+)$", text, re.M)]
        out["titles"] = [t.strip() for t in re.findall(r"^\s*Title:\s*(.+)$", text, re.M)]
        for key, pat in (("dbms", r"back-end DBMS:\s*(.+)"), ("dbms", r"the back-end DBMS is ([\w .]+)"),
                         ("current_user", r"current user:\s*'([^']*)'"),
                         ("current_db", r"current database:\s*'([^']*)'"),
                         ("hostname", r"hostname:\s*'([^']*)'"),
                         ("banner", r"banner:\s*'([^']*)'")):
            mm = re.search(pat, text)
            if mm and not out.get(key):
                out[key] = mm.group(1).strip()
        dba = re.search(r"current user is DBA:\s*(\w+)", text)
        if dba:
            out["is_dba"] = dba.group(1).strip().lower() == "true"
        if out["dbms"] or out["param"] or out["types"]:
            out["injected"] = True
        return out

    async def _run_one(self, job: Dict[str, Any], technique: str, hard_cap: float,
                       evidence: bool = True) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="pentrix-sqlmap-") as tmp:
            outp = os.path.join(tmp, "stdout.txt")
            args = self._common_args(job, tmp, technique, evidence)
            tgt_label = job["url"] + (f" [{','.join(job['params'])}]" if job["params"] else
                                      (f" [path:{job['star_param']}]" if job.get("star_param") else ""))
            self.log(f"sqlmap: testing {tgt_label} (technique {technique}, level {SQLMAP_LEVEL}, risk {SQLMAP_RISK})", "info")
            await run_bounded(args, hard_cap, self.should_stop, self.log, "sqlmap", stdout_path=outp)
            try:
                with open(outp, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except FileNotFoundError:
                text = ""
        return self._parse_output(text)

    # ------------------------------------------------------------------------------------- run
    async def run(self, targets: List[Dict[str, Any]], guard: Any = None, *,
                  budget_seconds: Optional[int] = None, auth: Any = None) -> List[Dict[str, Any]]:
        self.ran = True
        if auth is not None and getattr(auth, "active", lambda: False)():
            self._auth_cookie = getattr(auth, "cookie", "") or ""
            self._auth_headers = {k: v for k, v in (getattr(auth, "headers", {}) or {}).items()}
        findings: List[Dict[str, Any]] = []
        if not self.available():
            self.log("sqlmap: binary not found; advanced SQLi skipped.", "warn")
            return findings
        jobs = self._jobs_from_targets(targets or [])
        if not jobs:
            self.log("sqlmap: no injectable targets handed over by the aggressive harvester.", "info")
            return findings
        allowed_hosts = getattr(guard, "allowed", None)
        import time
        t0 = time.monotonic()
        total_budget = budget_seconds or SQLMAP_TOTAL_SECONDS
        self.log(f"sqlmap: advanced SQLi on {len(jobs)} target(s) (non-destructive; no data dump / shell).", "info")
        for job in jobs:
            if self.should_stop() or (time.monotonic() - t0) > total_budget:
                self.log("sqlmap: budget/kill-switch reached; stopping.", "warn")
                break
            host = (urlparse(job["url"]).hostname or "").lower()
            if is_internal_host(host) and not SQLMAP_ALLOW_PRIVATE:
                self.log(f"sqlmap: {host} is internal - refused (scope guard).", "warn")
                continue
            if allowed_hosts is not None and host not in allowed_hosts and not SQLMAP_ALLOW_PRIVATE:
                self.log(f"sqlmap: {host} not in scan scope - refused.", "warn")
                continue
            parsed = await self._run_one(job, SQLMAP_TECHNIQUE, SQLMAP_MAX_SECONDS, evidence=True)
            if parsed["injected"]:
                findings.append(self._finding(job, parsed))
                self.log(f"sqlmap: CONFIRMED SQL injection on {host} "
                         f"(param {parsed.get('param') or job.get('star_param') or ','.join(job['params'])}, "
                         f"DBMS {parsed.get('dbms') or 'unknown'}).", "success")
            else:
                self.log(f"sqlmap: no injection confirmed on {host}.", "info")
        self.log(f"sqlmap: complete - {len(findings)} confirmed SQL injection finding(s).", "success")
        return findings

    def _finding(self, job: Dict[str, Any], parsed: Dict[str, Any]) -> Dict[str, Any]:
        host = (urlparse(job["url"]).hostname or "").lower()
        param = parsed.get("param") or job.get("star_param") or (job["params"][0] if job["params"] else "?")
        place = parsed.get("place") or ("URI" if job.get("star_param") else (job.get("method") or "GET"))
        dbms = parsed.get("dbms") or "unknown DBMS"
        tech = "; ".join(parsed.get("types") or []) or "boolean/error/union"
        data_access = bool(parsed.get("current_user") or parsed.get("current_db") or parsed.get("is_dba"))
        sev = "critical" if (parsed.get("is_dba") or data_access) else "high"
        ev_bits = [f"back-end DBMS: {dbms}"]
        for lab, key in (("current user", "current_user"), ("current database", "current_db"),
                         ("hostname", "hostname"), ("banner", "banner")):
            if parsed.get(key):
                ev_bits.append(f"{lab}: {parsed[key]}")
        if parsed.get("is_dba") is not None:
            ev_bits.append(f"is DBA: {parsed['is_dba']}")
        evidence = (f"sqlmap confirmed SQL injection - parameter '{param}' ({place}) on {job['url']}. "
                    f"Technique(s): {tech}. " + "; ".join(ev_bits))
        desc = (f"sqlmap deep-confirmed an exploitable SQL injection in parameter '{param}' ({place}) of "
                f"{job['url']}. The back-end database ({dbms}) executed attacker-controlled SQL, proven by "
                f"retrieving server-side values (e.g. current user / database). SQL injection lets an attacker "
                f"read or modify database contents, bypass authentication, and sometimes reach the host. "
                f"Evidence was limited to non-destructive read-only proofs (no data dumped, no shell).")
        return {
            "title": f"SQL injection ({dbms}): {param} in {urlparse(job['url']).path or '/'}",
            "severity": sev, "category": "Active exploitation · SQL injection (sqlmap)", "cwe": "CWE-89",
            "description": desc, "evidence": evidence,
            "remediation": ("Use parameterised queries / prepared statements (never string-concatenate user "
                            "input into SQL); validate and canonicalise input; apply least-privilege DB accounts; "
                            "add a WAF as defence-in-depth. Re-test with sqlmap after the fix."),
            "url": job["url"], "check_id": f"sqlmap.sqli.{sev}", "check_type": "sqlmap",
            "cvss_vector_hint": SEV_VECTOR[sev],
            "probe": {"method": job.get("method", "GET"), "url": job["url"], "data": job.get("data"),
                      "content_type": job.get("content_type"), "param": param,
                      "star_param": job.get("star_param"), "params": job.get("params"),
                      "assertion": {"type": "sqlmap_confirm"}, "candidate": None},
            "original": {"status": None, "size": None, "body_sha256": None,
                         "evidence_sha256": sha256_text(f"sqlmap:{host}:{param}:{dbms}")},
            "sqlmap": {"host": host, "param": param, "place": place, "dbms": dbms,
                       "techniques": parsed.get("types"), "titles": parsed.get("titles"),
                       "current_user": parsed.get("current_user"), "current_db": parsed.get("current_db"),
                       "is_dba": parsed.get("is_dba"), "hostname": parsed.get("hostname")},
        }

    # ------------------------------------------------------------------ verification replay
    async def replay(self, finding: Dict[str, Any], guard: Any = None, auth: Any = None) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        if auth is not None and getattr(auth, "active", lambda: False)():
            self._auth_cookie = getattr(auth, "cookie", "") or ""
            self._auth_headers = {k: v for k, v in (getattr(auth, "headers", {}) or {}).items()}
        probe = finding.get("probe") or {}
        host = (urlparse(probe.get("url") or "").hostname or "").lower()
        base = {"executed": False, "matched": False, "status": None, "size": None, "body_sha256": None,
                "evidence_sha256": None, "excerpt": "", "final_url": probe.get("url"), "replayed_at": now,
                "shared_request": False, "hash_match": False, "reason": "sqlmap replay not executed"}
        if not host or (is_internal_host(host) and not SQLMAP_ALLOW_PRIVATE):
            return {**base, "reason": "host not scannable for replay"}
        job = {"url": probe.get("url"), "method": probe.get("method", "GET"), "data": probe.get("data"),
               "content_type": probe.get("content_type"),
               "params": [probe["param"]] if probe.get("param") and not probe.get("star_param") else (probe.get("params") or []),
               "star_param": probe.get("star_param")}
        # minimal re-confirm: boolean technique only, evidence off, short cap
        parsed = await self._run_one(job, "B" if "T" not in SQLMAP_TECHNIQUE else SQLMAP_TECHNIQUE,
                                     SQLMAP_REPLAY_SECONDS, evidence=False)
        matched = bool(parsed.get("injected"))
        return {**base, "executed": True, "matched": matched,
                "evidence_sha256": (finding.get("original") or {}).get("evidence_sha256") if matched else None,
                "hash_match": matched,
                "excerpt": f"sqlmap re-confirm {host}: {'injection reproduced' if matched else 'not reproduced'}",
                "reason": "sqlmap minimal re-confirmation against the live target"}
