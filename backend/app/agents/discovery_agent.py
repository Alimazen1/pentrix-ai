"""
PENTRIX AI - DiscoveryAgent (deep mode: asset discovery)

Runs ONLY after the ownership gate passed (owner instance or live DNS-verified domain) and
only in deep mode - the orchestrator enforces that before constructing this agent.

  1. subfinder  - passive sources only (certificate transparency, passive DNS ...), no API keys,
                  no packets sent to the target.
  2. httpx      - probes the in-scope names (status, title, tech-detect, IP). Strict scope: only
                  the scope base domain and its subdomains, public IPs only, same-host redirects.
                  Wildcard DNS catch-alls are detected with a random label and dropped.
  3. ffuf       - GET-only content discovery on the primary target with a curated wordlist
                  shipped in the app, low rate, auto-calibration against soft-404s.

Results become informational/low findings ("Discovered subdomain", "Hidden path found") or
higher-severity exposure findings for sensitive hits (backups, configs, VCS metadata, debug
endpoints) - each with a GET probe the verification gate replays.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ..core.config import (
    DISCOVERY_MAX_HOSTS, DISCOVERY_MAX_PATHS, DISCOVERY_MAX_PROBE, DISCOVERY_RATE_LIMIT, DISCOVERY_WORDLIST,
    FFUF_BIN, FFUF_MAX_SECONDS, HTTPX_MAX_SECONDS, PD_HTTPX_BIN, SUBFINDER_BIN, SUBFINDER_MAX_SECONDS, USER_AGENT,
)
from ..core.net import _ip_is_public, is_internal_host
from ..core.proc import run_bounded
from .probes import sha256_text

LogFn = Callable[[str, str], None]
StopFn = Callable[[], bool]

# Multi-label public suffixes we care about (small, dependency-free PSL subset).
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.kr", "co.in",
    "com.br", "com.tr", "com.sa", "com.eg", "com.iq", "edu.iq", "gov.iq", "org.iq", "net.iq", "com.cn",
    "com.mx", "com.ar", "co.za", "com.sg", "com.my", "com.pk", "com.ng", "github.io", "herokuapp.com",
    "appspot.com", "azurewebsites.net", "cloudfront.net", "vercel.app", "netlify.app", "pages.dev",
}
# Shared-hosting suffixes: enumerating their "subdomains" would hit other people's sites.
_SHARED_SUFFIXES = {"github.io", "herokuapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net",
                    "vercel.app", "netlify.app", "pages.dev"}

SEV_VECTORS = {
    "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",     # 7.5
    "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",   # 5.3
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",      # 3.7
    "info": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",     # 0.0
}

# (regex on the path, severity when HTTP 200, title, cwe, html_ok)
PATH_RULES: List[Tuple[re.Pattern, str, str, str, bool]] = [(re.compile(p, re.I), s, t, c, h) for p, s, t, c, h in [
    (r"(^|/)\.(git|svn|hg)/", "high", "Version-control metadata exposed", "CWE-527", False),
    (r"(^|/)\.env(\.|$)|(^|/)\.aws/|(^|/)\.ssh/|id_rsa|master\.key|secrets\.yml|\.htpasswd|"
     r"(server|private)\.key$|key\.pem$|\.npmrc$|\.bash_history$", "high", "Secrets / credentials file exposed", "CWE-538", False),
    (r"\.(sql|zip|tar\.gz|tgz|rar|bak|old)$|~$|(^|/)(backup|dump|db|database|data)\.sql", "high",
     "Backup or database dump exposed", "CWE-530", False),
    (r"wp-config|config\.(php|inc\.php|json|ya?ml|js)$|configuration\.php|settings\.(php|py)$|local_settings|"
     r"database\.yml|web\.config$|WEB-INF/", "high", "Configuration file exposed", "CWE-538", False),
    (r"actuator/(env|heapdump|configprops|beans|mappings|loggers)|(^|/)heapdump$|jolokia", "high",
     "Spring Boot actuator / JMX endpoint exposed", "CWE-215", True),
    (r"phpinfo|(^|/)(info|pi|i|php|test)\.php$|server-(status|info)|nginx_status|_profiler|app_dev\.php|"
     r"elmah\.axd|trace\.axd|(^|/)debug", "medium", "Debug / diagnostic endpoint exposed", "CWE-215", True),
    (r"\.htaccess$", "medium", "Web server configuration (.htaccess) exposed", "CWE-538", False),
    (r"\.log$|(^|/)logs?/|error_log", "medium", "Log file or directory exposed", "CWE-532", False),
    (r"graphiql|graphql|swagger|api-docs|openapi|redoc|playground|altair", "low",
     "API documentation / GraphQL console exposed", "CWE-200", True),
    (r"adminer|phpmyadmin|(^|/)pma/|myadmin|dbadmin|jmx-console|web-console|manager/html|_cat/|_cluster/|"
     r"(^|/)_all$|druid|nacos|solr|elasticsearch|kibana|grafana|jenkins|prometheus", "medium",
     "Infrastructure / database console reachable", "CWE-284", True),
    (r"composer\.(json|lock)|package(-lock)?\.json|yarn\.lock|Gemfile|requirements\.txt|installed\.json|"
     r"docker-compose|Dockerfile|Makefile|\.DS_Store|\.gitlab-ci|\.travis|\.idea/|\.vscode/", "low",
     "Build / dependency manifest exposed", "CWE-200", False),
    (r"(^|/)(install|setup|installer|upgrade|update)(/|\.php)", "medium", "Installer / setup script reachable", "CWE-284", True),
    (r"admin|administrator|login|signin|dashboard|cpanel|console|manage|backend|backoffice|wp-admin|wp-login|"
     r"panel|portal", "low", "Administrative / login interface exposed", "CWE-284", True),
]]


_STATIC_EXT_D = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                 ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm",
                 ".mp3", ".avi", ".mov")


def _is_static(url: str) -> bool:
    p = urlparse(url)
    if p.query:
        return False
    return p.path.lower().rsplit("/", 1)[-1].endswith(_STATIC_EXT_D)


def registrable_domain(host: str) -> str:
    h = (host or "").lower().strip(".")
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    last2 = ".".join(parts[-2:])
    if last2 in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return last2


def scope_base_for(host: str, owner: bool) -> Optional[str]:
    """Domain whose subdomains may be enumerated. Owner: the registrable domain. DNS-verified user:
    the verified host itself (www stripped) - never wider than what was proven."""
    h = (host or "").lower()
    h = h[4:] if h.startswith("www.") else h
    if not h or is_internal_host(h) or re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", h):
        return None
    base = registrable_domain(h) if owner else h
    if any(base == s or base.endswith("." + s) for s in _SHARED_SUFFIXES) and base.count(".") <= 1:
        return None
    return base


def in_scope(host: str, base: str) -> bool:
    h = (host or "").lower().strip(".")
    return bool(base) and (h == base or h.endswith("." + base)) and not is_internal_host(h)


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def classify_path(path: str, status: int, ctype: str) -> Tuple[str, str, str]:
    """Return (severity, title, cwe)."""
    if status in (401, 403):
        return "info", "Protected path found", "CWE-200"
    for rx, sev, title, cwe, html_ok in PATH_RULES:
        if rx.search(path):
            if not html_ok and "text/html" in (ctype or "").lower() and not path.endswith("/"):
                return "info", "Hidden path found", "CWE-200"     # SPA/soft-404 shell, not the real file
            return sev, title, cwe
    return "info", "Hidden path found", "CWE-200"


class DiscoveryAgent:
    name = "DiscoveryAgent"

    def __init__(self, log: Optional[LogFn] = None, should_stop: Optional[StopFn] = None):
        self.log = log or (lambda m, l="info": None)
        self.should_stop = should_stop or (lambda: False)
        self.stats: Dict[str, Any] = {}
        self._hdrs: List[str] = []

    @staticmethod
    def available() -> Dict[str, bool]:
        return {n: bool(os.path.isfile(p) and os.access(p, os.X_OK)) for n, p in
                (("subfinder", SUBFINDER_BIN), ("httpx", PD_HTTPX_BIN), ("ffuf", FFUF_BIN))}

    # ------------------------------------------------------------------ engines
    async def _subfinder(self, base: str, tmp: str) -> List[str]:
        out = os.path.join(tmp, "subs.txt")
        args = [SUBFINDER_BIN, "-d", base, "-silent", "-duc", "-nc", "-timeout", "20",
                "-max-time", str(max(1, SUBFINDER_MAX_SECONDS // 60)), "-o", out]
        self.log(f"Discovery: subfinder (passive sources only) on {base}", "info")
        rc, to, st, tail = await run_bounded(args, SUBFINDER_MAX_SECONDS + 15, self.should_stop, self.log, "subfinder")
        names: List[str] = []
        try:
            with open(out, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    n = line.strip().lower().strip(".")
                    if n and in_scope(n, base) and re.fullmatch(r"[a-z0-9.*_-]+", n) and "*" not in n:
                        names.append(n)
        except FileNotFoundError:
            if rc not in (0, None):
                self.log(f"subfinder exited {rc}: {' | '.join(tail[-2:])[:300]}", "warn")
        return sorted(set(names))

    async def _httpx(self, inputs: List[str], tmp: str) -> List[Dict[str, Any]]:
        lst = os.path.join(tmp, "probe.txt")
        out = os.path.join(tmp, "httpx.jsonl")
        with open(lst, "w") as fh:
            fh.write("\n".join(inputs) + "\n")
        args = [PD_HTTPX_BIN, "-l", lst, "-duc", "-silent", "-nc", "-j", "-sc", "-title", "-td", "-ip", "-server",
                "-cl", "-ct", "-rl", str(DISCOVERY_RATE_LIMIT), "-t", "10", "-timeout", "8", "-retries", "1",
                "-fhr", "-maxr", "3", "-H", f"User-Agent: {USER_AGENT}", "-o", out]
        for _h in (self._hdrs or []):
            args += ["-H", _h]
        self.log(f"Discovery: httpx probing {len(inputs)} in-scope name(s) at {DISCOVERY_RATE_LIMIT} req/s", "info")
        await run_bounded(args, HTTPX_MAX_SECONDS, self.should_stop, self.log, "httpx")
        rows: List[Dict[str, Any]] = []
        try:
            with open(out, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        continue
        except FileNotFoundError:
            pass
        return rows

    async def _ffuf(self, base_url: str, tmp: str) -> List[Dict[str, Any]]:
        if not DISCOVERY_WORDLIST.is_file():
            self.log(f"Discovery: wordlist missing ({DISCOVERY_WORDLIST}); content discovery skipped.", "warn")
            return []
        out = os.path.join(tmp, "ffuf.json")
        url = base_url.rstrip("/") + "/FUZZ"
        args = [FFUF_BIN, "-u", url, "-w", str(DISCOVERY_WORDLIST), "-X", "GET", "-ac", "-rate", str(DISCOVERY_RATE_LIMIT),
                "-t", "6", "-timeout", "8", "-mc", "200,204,301,302,307,308,401,403", "-maxtime", str(FFUF_MAX_SECONDS),
                "-H", f"User-Agent: {USER_AGENT}", "-o", out, "-of", "json", "-s", "-noninteractive"]
        for _h in (self._hdrs or []):
            args += ["-H", _h]
        self.log(f"Discovery: ffuf content discovery on {base_url} ({sum(1 for _ in open(DISCOVERY_WORDLIST))} "
                 f"curated paths, GET only, {DISCOVERY_RATE_LIMIT} req/s, auto-calibration)", "info")
        await run_bounded(args, FFUF_MAX_SECONDS + 20, self.should_stop, self.log, "ffuf")
        try:
            with open(out, encoding="utf-8", errors="replace") as fh:
                return (json.load(fh) or {}).get("results") or []
        except Exception:
            return []

    async def _probe_seed_paths(self, seed_urls: List[str], primary_origin: str, tmp: str,
                                existing: Set[str]) -> List[Dict[str, Any]]:
        """httpx-probe crawled (katana) in-scope URLs on the primary host and classify them as paths."""
        from ..core.config import KATANA_PROBE_MAX
        phost = (urlparse(primary_origin).hostname or "").lower()
        cand: List[str] = []
        seen: Set[str] = set()
        for u in seed_urls:
            if (urlparse(u).hostname or "").lower() != phost or _is_static(u):
                continue
            k = u.rstrip("/")
            if k in existing or k in seen:
                continue
            seen.add(k)
            cand.append(u)
            if len(cand) >= KATANA_PROBE_MAX:
                break
        if not cand:
            return []
        self.log(f"Discovery: probing {len(cand)} crawled endpoint(s) from katana on {phost}.", "info")
        rows = await self._httpx(cand, tmp)
        out: List[Dict[str, Any]] = []
        for r in rows:
            url = r.get("url") or ""
            if (urlparse(url).hostname or "").lower() != phost:
                continue
            st = int(r.get("status_code") or 0)
            if not st:
                continue
            pp = urlparse(url)
            path = pp.path or "/"
            if pp.query:
                path = path + "?" + pp.query
            ctype = r.get("content_type") or ""
            if st in (301, 302, 307, 308):
                sev, title, cwe = "info", "Redirecting path found", "CWE-200"
            else:
                sev, title, cwe = classify_path(path, st, ctype)
            out.append({"url": url, "path": path, "status": st, "length": r.get("content_length"),
                        "words": None, "content_type": ctype[:60], "redirect": r.get("location") or "",
                        "severity": sev, "title": title, "cwe": cwe, "source": "crawl"})
        return out

    # --------------------------------------------------------------------- run
    async def run(self, target_url: str, base: Optional[str], seed_urls: Optional[List[str]] = None,
                  headers: Optional[List[str]] = None) -> Dict[str, Any]:
        self._hdrs = headers or []
        av = self.available()
        result: Dict[str, Any] = {"base_domain": base, "subdomains_found": 0, "hosts": [], "paths": [],
                                  "httpx_rows": [], "wildcard": False, "tools": av,
                                  "crawled": len(seed_urls or []), "crawled_probed": 0}
        primary_host = (urlparse(target_url).hostname or "").lower()
        primary_origin = _origin(target_url)
        with tempfile.TemporaryDirectory(prefix="pentrix-disc-") as tmp:
            subs: List[str] = []
            if base and av["subfinder"]:
                subs = await self._subfinder(base, tmp)
                result["subdomains_found"] = len(subs)
                self.log(f"Discovery: subfinder returned {len(subs)} in-scope name(s) for {base}.", "info")
            elif not base:
                self.log("Discovery: no enumerable scope base (IP / shared-hosting / internal) - subdomain "
                         "enumeration skipped.", "info")
            if self.should_stop():
                return result
            # httpx: primary + subdomains (+ a random wildcard canary)
            canary = f"pentrix-wc-{secrets.token_hex(5)}.{base}" if base else None
            probe = [target_url] + [s for s in subs if s != primary_host][:DISCOVERY_MAX_PROBE]
            if canary:
                probe.append(canary)
            rows = await self._httpx(probe, tmp) if av["httpx"] else []
            result["httpx_rows"] = rows
            wc_fps: Set[Tuple] = set()
            hosts: List[Dict[str, Any]] = []
            for r in rows:
                url = r.get("url") or ""
                h = (urlparse(url).hostname or "").lower()
                fin = r.get("final_url") or url
                fh = (urlparse(fin).hostname or "").lower()
                fp = (r.get("status_code"), (r.get("title") or "").strip(), r.get("content_length"))
                if canary and h == canary:
                    wc_fps.add(fp)
                    continue
                if not (h == primary_host or (base and in_scope(h, base))) or (fh and base and fh != h and not in_scope(fh, base)):
                    continue
                ips = r.get("a") or ([r["host"]] if r.get("host") else [])
                if ips and not all(_ip_is_public(ip) for ip in ips if ip):
                    continue
                hosts.append({
                    "url": url, "host": h, "status": r.get("status_code"), "title": (r.get("title") or "")[:120],
                    "tech": r.get("tech") or [], "webserver": r.get("webserver"), "ip": (ips or [None])[0],
                    "content_length": r.get("content_length"), "content_type": r.get("content_type"),
                    "primary": h in (primary_host, "www." + primary_host) or primary_host == "www." + h, "_fp": fp,
                })
            if wc_fps:
                result["wildcard"] = True
                before = len(hosts)
                hosts = [x for x in hosts if x["primary"] or x["_fp"] not in wc_fps]
                self.log(f"Discovery: wildcard DNS catch-all detected on *.{base} - {before - len(hosts)} "
                         f"look-alike host(s) dropped.", "info")
            # collapse identical error pages (e.g. one vhost 404 page answering for many names)
            seen_fp: Dict[Tuple, int] = {}
            deduped = []
            for x in sorted(hosts, key=lambda x: (not x["primary"], _rank(x["status"]), x["host"])):
                if not x["primary"] and (x["status"] or 0) >= 400:
                    seen_fp[x["_fp"]] = seen_fp.get(x["_fp"], 0) + 1
                    if seen_fp[x["_fp"]] > 2:
                        continue
                deduped.append(x)
            collapsed = len(hosts) - len(deduped)
            hosts = deduped[:DISCOVERY_MAX_HOSTS]
            for x in hosts:
                x.pop("_fp", None)
            result["hosts"] = hosts
            result["collapsed_hosts"] = collapsed
            self.log(f"Discovery: {len(hosts)} live in-scope host(s) kept (of {len(rows)} httpx answers; "
                     f"{collapsed} duplicate error-page vhosts collapsed).", "success")
            if self.should_stop():
                return result
            # ffuf on the primary target
            ff = await self._ffuf(primary_origin, tmp) if av["ffuf"] else []
            groups: Dict[Tuple, int] = {}
            for r in ff:
                groups[(r.get("status"), r.get("length"))] = groups.get((r.get("status"), r.get("length")), 0) + 1
            paths = []
            for r in ff:
                u = r.get("url") or ""
                if (urlparse(u).hostname or "").lower() != (urlparse(primary_origin).hostname or "").lower():
                    continue
                if len(ff) >= 10 and groups[(r.get("status"), r.get("length"))] > max(5, len(ff) * 0.5):
                    continue          # mass identical responses = soft-404 that slipped past calibration
                path = "/" + str((r.get("input") or {}).get("FUZZ") or urlparse(u).path.lstrip("/"))
                st = int(r.get("status") or 0)
                ctype = r.get("content-type") or ""
                sev, title, cwe = classify_path(path, st, ctype) if st not in (301, 302, 307, 308) else ("info", "Redirecting path found", "CWE-200")
                paths.append({"url": u, "path": path, "status": st, "length": r.get("length"), "words": r.get("words"),
                              "content_type": ctype[:60], "redirect": r.get("redirectlocation") or "",
                              "severity": sev, "title": title, "cwe": cwe})
            if seed_urls:
                crawled_paths = await self._probe_seed_paths(
                    seed_urls, primary_origin, tmp, {p["url"].rstrip("/") for p in paths})
                result["crawled_probed"] = len(crawled_paths)
                paths.extend(crawled_paths)
                if crawled_paths:
                    self.log(f"Discovery: {len(crawled_paths)} crawled endpoint(s) merged into paths "
                             f"({sum(1 for p in crawled_paths if p['severity'] != 'info')} sensitive).", "success")
            order = {"high": 0, "medium": 1, "low": 2, "info": 3}
            paths.sort(key=lambda p: (order.get(p["severity"], 9), p["path"]))
            if len(paths) > DISCOVERY_MAX_PATHS:
                self.log(f"Discovery: {len(paths)} paths found, keeping the {DISCOVERY_MAX_PATHS} most interesting.", "info")
            result["paths"] = paths[:DISCOVERY_MAX_PATHS]
            self.log(f"Discovery: ffuf found {len(ff)} candidate path(s), {len(result['paths'])} kept "
                     f"({sum(1 for p in result['paths'] if p['severity'] != 'info')} sensitive).", "success")
        return result


def _rank(status: Optional[int]) -> int:
    s = status or 0
    if 200 <= s < 300:
        return 0
    if 300 <= s < 400:
        return 1
    if s in (401, 403):
        return 2
    return 3


def to_findings(disc: Dict[str, Any], existing_urls: Set[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    base = disc.get("base_domain")
    for h in disc.get("hosts") or []:
        st = h.get("status") or 0
        if h.get("primary") or st == 404:
            continue          # 404 vhosts stay in the asset inventory but are not findings
        title = f"Discovered subdomain: {h['host']}"
        ev = (f"httpx: {h['url']} -> HTTP {st}; title={h.get('title') or '-'}; server={h.get('webserver') or '-'}; "
              f"tech={', '.join(h.get('tech') or []) or '-'}; ip={h.get('ip') or '-'}")
        artifact = f"discovery:host|{h['url']}|{st}"
        out.append({
            "title": title, "severity": "info", "category": "Asset discovery · Subdomain", "cwe": "CWE-200",
            "description": (f"Live host {h['host']} was found through passive subdomain enumeration of {base} and "
                            f"answers over HTTP(S). Every exposed host is additional attack surface: confirm it is "
                            f"intended to be public, patched, and covered by your security controls."),
            "evidence": ev, "remediation": "Inventory the host; decommission it or restrict access if it is not meant "
                                           "to be public, and include it in regular scans.",
            "url": h["url"], "check_id": "discovery.subdomain", "check_type": "discovery",
            "cvss_vector_hint": SEV_VECTORS["info"], "scope_base": base,
            "probe": {"method": "GET", "url": h["url"], "headers": {},
                      "assertion": {"type": "status_body", "status": st}, "candidate": None},
            "original": {"status": st, "size": h.get("content_length"), "body_sha256": None,
                         "evidence_sha256": sha256_text(f"status_body:None:{st}")},
            "discovery": {"kind": "host", **{k: h.get(k) for k in ("host", "status", "title", "tech", "webserver", "ip")}},
            "_artifact": artifact,
        })
    for p in disc.get("paths") or []:
        if p["status"] in (301, 302, 307, 308):
            continue
        if p["url"].rstrip("/") in existing_urls:
            continue
        existing_urls = existing_urls | {p["url"].rstrip("/")}
        sev = p["severity"]
        desc = {
            "info": f"The path {p['path']} exists on the target (HTTP {p['status']}) but is not linked from the site. "
                    f"Review whether it should be reachable.",
        }.get(sev, f"{p['title']}: {p['path']} returned HTTP {p['status']} ({p.get('content_type') or 'unknown type'}, "
                   f"{p.get('length')} bytes). Content like this commonly leaks source code, credentials, "
                   f"internal structure or administrative functionality.")
        out.append({
            "title": f"{p['title']}: {p['path']}" if sev != "info" or p["title"] != "Hidden path found" else f"Hidden path found: {p['path']}",
            "severity": sev, "category": "Asset discovery · Content", "cwe": p["cwe"],
            "description": desc,
            "evidence": f"ffuf: GET {p['url']} -> HTTP {p['status']}, {p.get('length')} bytes, {p.get('words')} words, "
                        f"content-type={p.get('content_type') or '-'} (auto-calibrated against soft-404 responses)",
            "remediation": "Remove the file/endpoint from the web root or restrict it (authentication / IP allow-list); "
                           "rotate any secret it may have exposed.",
            "url": p["url"], "check_id": f"discovery.path.{sev}", "check_type": "discovery",
            "cvss_vector_hint": SEV_VECTORS.get(sev, SEV_VECTORS["info"]),
            "probe": {"method": "GET", "url": p["url"], "headers": {},
                      "assertion": {"type": "status_body", "status": p["status"]}, "candidate": None},
            "original": {"status": p["status"], "size": p.get("length"), "body_sha256": None,
                         "evidence_sha256": sha256_text(f"status_body:None:{p['status']}")},
            "discovery": {"kind": "path", "path": p["path"], "status": p["status"]},
        })
    for f in out:
        f.pop("_artifact", None)
    return out
