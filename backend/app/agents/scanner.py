"""
PENTRIX AI - ScannerAgent (SCAN stage)
Safe, non-destructive checks (GET only, rate-limited, scope-guarded):
  security_headers, info_disclosure, cookies, transport, cors,
  exposed_paths, xss_reflection, sql_errors.

Every finding carries a replayable *probe* (request + assertion) so the verification gate can
re-execute it later. Checks are executed in the order suggested by per-target memory.
"""
from __future__ import annotations

import re
import secrets
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

from ..core.config import MAX_REQUESTS_PER_SCAN
from ..core.memory import CHECK_TYPES, hint_values
from ..core.net import Fetched, SafeFetcher
from .probes import EVIL_ORIGIN, XSS_PAYLOAD, evaluate, sha256_text

LogFn = Callable[[str, str], None]

COMMON_PATHS = [
    "robots.txt", "sitemap.xml", ".git/HEAD", ".env", ".env.backup", "backup.sql", "dump.sql",
    "phpinfo.php", "admin/", "administrator/", "login", "login.jsp", "bank/login.jsp", "search.jsp",
    "wp-login.php", "wp-admin/", "server-status", "server-info", ".DS_Store", "config.php",
    "web.config", "crossdomain.xml", ".svn/entries", "api/", "swagger.json", "swagger/index.html",
    "openapi.json", "graphql", "test/", "debug/", "console/", "actuator/health", "status_check.jsp",
]

SECURITY_HEADERS = {
    "content-security-policy": {
        "check_id": "hdr.csp", "severity": "medium", "cwe": "CWE-693",
        "title": "Missing Content-Security-Policy",
        "desc": "No CSP header is sent. CSP helps mitigate cross-site scripting and content injection.",
        "fix": "Add a Content-Security-Policy header that restricts script and resource origins.",
    },
    "strict-transport-security": {
        "check_id": "hdr.hsts", "severity": "medium", "cwe": "CWE-319",
        "title": "Missing HSTS (Strict-Transport-Security)",
        "desc": "The site does not enforce HTTPS via HSTS, which enables SSL-stripping downgrade attacks.",
        "fix": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "x-frame-options": {
        "check_id": "hdr.xfo", "severity": "medium", "cwe": "CWE-1021",
        "title": "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
        "desc": "Without X-Frame-Options or CSP frame-ancestors the page can be framed for clickjacking attacks.",
        "fix": "Add X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    },
    "x-content-type-options": {
        "check_id": "hdr.xcto", "severity": "low", "cwe": "CWE-693",
        "title": "Missing X-Content-Type-Options",
        "desc": "Without 'nosniff' browsers may try to guess the content type (MIME sniffing).",
        "fix": "Add X-Content-Type-Options: nosniff",
    },
    "referrer-policy": {
        "check_id": "hdr.referrer", "severity": "low", "cwe": "CWE-200",
        "title": "Missing Referrer-Policy",
        "desc": "Path information may leak to third-party sites through the Referer header.",
        "fix": "Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer",
    },
    "permissions-policy": {
        "check_id": "hdr.permissions", "severity": "info", "cwe": "CWE-693",
        "title": "Missing Permissions-Policy",
        "desc": "No policy restricts powerful browser features (camera, geolocation, ...).",
        "fix": "Add a Permissions-Policy header that disables unused browser features.",
    },
}

_ERROR_PAGE_RE = re.compile(
    r"<(title|h1|h2)[^>]*>[^<]{0,80}(not\s*found|404|oops|error|does\s*not\s*exist|unavailable|forbidden)",
    re.I,
)


def _looks_like_error_page(text: str) -> bool:
    """An HTML page whose title/heading says it is an error page (a 200 that really means 404)."""
    return bool(_ERROR_PAGE_RE.search(text[:4000]))


SQL_PROBES = ["'", "\"", "1' OR '1'='1"]
SQL_ERROR_PATTERNS = [
    r"sql syntax", r"mysql_fetch", r"mysqli_", r"pg_query", r"postgresql", r"ora-\d{5}",
    r"unclosed quotation mark", r"sqlite3\.", r"you have an error in your sql", r"warning:.*mysql",
    r"odbc sql", r"syntax error.*query",
]
EXPOSURE_FIX = "Remove sensitive files from the public web root or protect them with authentication and server rules."


class ScannerAgent:
    name = "ScannerAgent"

    def __init__(self, fetcher: SafeFetcher, log: Optional[LogFn] = None):
        self.fetcher = fetcher
        self.log = log or (lambda msg, level="info": None)
        self.check_stats: Dict[str, Dict[str, Any]] = {}
        self.order: List[str] = []

    @property
    def request_count(self) -> int:
        return self.fetcher.request_count

    # ------------------------------------------------------------------ helpers
    def _finding(
        self, *, check_id: str, check_type: str, title: str, severity: str, category: str, cwe: str,
        description: str, evidence: str, remediation: str, url: str, assertion: Dict[str, Any],
        request_headers: Optional[Dict[str, str]] = None, original: Optional[Fetched] = None,
        candidate: Optional[str] = None,
    ) -> Dict[str, Any]:
        _, artifact, _ = evaluate(assertion, original) if original is not None else (True, "", "")
        return {
            "title": title, "severity": severity, "category": category, "cwe": cwe,
            "description": description, "evidence": evidence, "remediation": remediation, "url": url,
            "check_id": check_id, "check_type": check_type,
            "probe": {
                "method": "GET", "url": url, "headers": request_headers or {}, "assertion": assertion,
                "candidate": candidate,
            },
            "original": {
                "status": original.status if original is not None else None,
                "size": original.size if original is not None else None,
                "body_sha256": original.body_sha256 if original is not None else None,
                "evidence_sha256": sha256_text(artifact) if artifact else None,
            },
        }

    def _record(self, check_type: str, findings: List[Dict[str, Any]]) -> None:
        self.check_stats[check_type] = {"ran": True, "hits": len(findings)}

    # ------------------------------------------------------------------ main
    async def run(
        self,
        target_url: str,
        recon: Dict[str, Any],
        memory: Optional[Dict[str, Any]] = None,
        order: Optional[List[str]] = None,
        enabled_checks: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        self.log("Scan started: running safe, non-destructive checks...", "info")
        base = recon.get("final_url") or target_url
        self.memory = memory or {"facts": [], "checks": []}
        enabled = set(enabled_checks) if enabled_checks is not None else set(CHECK_TYPES)
        self.order = [c for c in (order or list(CHECK_TYPES)) if c in enabled]
        # Pseudo-response built from the audit stage so passive checks use the exact same assertions.
        self.recon_resp = Fetched(
            url=base, status=int(recon.get("status_code") or 0), headers=dict(recon.get("headers") or {}),
            body=b"", text="", set_cookies=list(recon.get("set_cookies_raw") or []),
            size_override=recon.get("response_size"), sha_override=recon.get("response_sha256"),
        )
        findings: List[Dict[str, Any]] = []

        handlers = {
            "security_headers": self._check_security_headers,
            "info_disclosure": self._check_info_disclosure,
            "cookies": self._check_cookies,
            "transport": self._check_transport,
            "cors": self._check_cors,
            "exposed_paths": self._check_exposed_paths,
            "xss_reflection": self._check_xss,
            "sql_errors": self._check_sql,
        }
        self.attack_classes = []
        self.log("Check order (per-target memory): " + " > ".join(self.order), "info")
        self.log("Enabled checks (depth layers): " + ", ".join(self.order) if self.order else "none", "info")
        for ct in self.order:
            fn = handlers.get(ct)
            if not fn:
                continue
            got = await fn(base, recon)
            self._record(ct, got)
            findings.extend(got)

        from ..core.config import CHECK_ATTACK_CLASS
        self.attack_classes = sorted({CHECK_ATTACK_CLASS.get(ct, ct) for ct in self.check_stats})
        self.log(
            f"Scan complete - {len(findings)} raw findings, HTTP requests={self.request_count}", "success"
        )
        return findings

    # ------------------------------------------------------------ passive checks
    async def _check_security_headers(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Checking security headers...", "info")
        out = []
        for header, meta in SECURITY_HEADERS.items():
            if header == "strict-transport-security" and not str(base).startswith("https://"):
                continue
            assertion = {"type": "header_absent", "header": header}
            ok, _, _ = evaluate(assertion, self.recon_resp)
            if ok:
                out.append(self._finding(
                    check_id=meta["check_id"], check_type="security_headers", title=meta["title"],
                    severity=meta["severity"], category="Security Headers", cwe=meta["cwe"],
                    description=meta["desc"], evidence=f"Header '{header}' is not present in the response.",
                    remediation=meta["fix"], url=base, assertion=assertion, original=self.recon_resp,
                ))
        return out

    async def _check_info_disclosure(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Checking information disclosure headers...", "info")
        out = []
        if recon.get("server"):
            out.append(self._finding(
                check_id="disc.server", check_type="info_disclosure",
                title="Server software disclosed (Server header)", severity="info",
                category="Information Disclosure", cwe="CWE-200",
                description="The Server header reveals the web server type/version and can help attackers target known vulnerabilities.",
                evidence=f"Server: {recon['server']}", remediation="Remove or genericize the Server header in the web server configuration.",
                url=base, assertion={"type": "header_present", "header": "server"}, original=self.recon_resp,
            ))
        if recon.get("powered_by"):
            out.append(self._finding(
                check_id="disc.powered_by", check_type="info_disclosure",
                title="Backend technology disclosed (X-Powered-By)", severity="low",
                category="Information Disclosure", cwe="CWE-200",
                description="The X-Powered-By header reveals the application framework or language.",
                evidence=f"X-Powered-By: {recon['powered_by']}", remediation="Disable the X-Powered-By header.",
                url=base, assertion={"type": "header_present", "header": "x-powered-by"}, original=self.recon_resp,
            ))
        return out

    async def _check_cookies(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Checking cookie flags...", "info")
        out = []
        for c in recon.get("cookies") or []:
            name = c.get("name") or "cookie"
            if not c.get("secure") and str(base).startswith("https://"):
                out.append(self._finding(
                    check_id="cookie.secure", check_type="cookies", title=f"Cookie without Secure flag: {name}",
                    severity="medium", category="Cookies", cwe="CWE-614",
                    description="A cookie without the Secure flag can be transmitted over plain HTTP.",
                    evidence=str(c), remediation="Set the Secure flag on all sensitive cookies.",
                    url=base, assertion={"type": "cookie_flag", "cookie": name, "flag": "secure"}, original=self.recon_resp,
                ))
            if not c.get("httponly"):
                out.append(self._finding(
                    check_id="cookie.httponly", check_type="cookies", title=f"Cookie without HttpOnly flag: {name}",
                    severity="medium", category="Cookies", cwe="CWE-1004",
                    description="Without HttpOnly, scripts injected via XSS can read the cookie.",
                    evidence=str(c), remediation="Set the HttpOnly flag on session cookies.",
                    url=base, assertion={"type": "cookie_flag", "cookie": name, "flag": "httponly"}, original=self.recon_resp,
                ))
        return out

    async def _check_transport(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Checking transport security...", "info")
        out = []
        if not str(base).startswith("https://") and not recon.get("https_available") and not recon.get("http_to_https_redirect"):
            out.append(self._finding(
                check_id="transport.http", check_type="transport", title="Served over HTTP without HTTPS enforcement",
                severity="medium", category="Transport", cwe="CWE-319",
                description="The target is served over HTTP and does not upgrade visitors to HTTPS.",
                evidence=f"scheme={recon.get('scheme')}, https_available={recon.get('https_available')}",
                remediation="Enable HTTPS, redirect HTTP to HTTPS and send an HSTS header.",
                url=base, assertion={"type": "http_no_https"}, original=self.recon_resp,
            ))
        return out

    # ------------------------------------------------------------ active (GET) checks
    async def _check_cors(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Checking CORS policy...", "info")
        resp = await self.fetcher.get(base, headers={"Origin": EVIL_ORIGIN})
        if resp is None:
            return []
        assertion = {"type": "cors_reflect", "origin": EVIL_ORIGIN}
        ok, _, _ = evaluate(assertion, resp)
        if not ok:
            return []
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "")
        creds = acac.lower() == "true" and acao == EVIL_ORIGIN
        return [self._finding(
            check_id="cors.credentials" if creds else "cors.wildcard", check_type="cors",
            title="CORS misconfiguration", severity="high" if creds else "medium", category="CORS", cwe="CWE-942",
            description="The server reflects an untrusted Origin or allows '*', which can enable cross-origin data theft in a victim's browser.",
            evidence=f"ACA-Origin={acao!r}, ACA-Credentials={acac!r}",
            remediation="Allow only explicitly trusted origins and never combine '*' with credentials.",
            url=base, assertion=assertion, request_headers={"Origin": EVIL_ORIGIN}, original=resp,
        )]

    async def _classify_path(self, path: str, resp: Fetched, recon: Dict[str, Any]):
        """Return (check_id, severity, title, desc, cwe, assertion) for an interesting 200 response, else None."""
        sample = (resp.text or "")[:500]
        low = sample.lower()
        if path in (".env", ".env.backup") and re.search(r"(API_KEY|SECRET|PASSWORD|DB_|TOKEN)\s*=", sample, re.I):
            return ("exposure.env", "critical", "Exposed .env environment file",
                    "An environment configuration file is publicly accessible and appears to contain secrets.", "CWE-260",
                    {"type": "status_body", "status": 200, "regex": r"(API_KEY|SECRET|PASSWORD|DB_|TOKEN)\s*="})
        if path == ".git/HEAD" and re.match(r"\s*ref:\s*refs/", sample):
            return ("exposure.git", "high", "Exposed Git repository (.git/HEAD)",
                    "The .git directory is reachable over the web; source code can potentially be reconstructed.", "CWE-538",
                    {"type": "status_body", "status": 200, "regex": r"^\s*ref:\s*refs/"})
        if path.endswith(".sql") and ("create table" in low or "insert into" in low):
            return ("exposure.sql", "critical", f"Exposed database backup: {path}",
                    "A SQL file that appears to contain database structure or data is publicly accessible.", "CWE-530",
                    {"type": "status_body", "status": 200, "regex": r"create table|insert into"})
        if path == "phpinfo.php" and ("phpinfo()" in low or "php version" in low):
            return ("exposure.phpinfo", "high", "Exposed phpinfo page",
                    "phpinfo discloses server configuration, filesystem paths and loaded extensions.", "CWE-200",
                    {"type": "status_body", "status": 200, "regex": r"phpinfo\(\)|PHP Version"})
        if path in ("swagger.json", "openapi.json") and ("swagger" in low or "openapi" in low):
            return ("exposure.api_docs", "medium", "Exposed API documentation",
                    "An OpenAPI/Swagger document is publicly available and reveals the API attack surface.", "CWE-200",
                    {"type": "status_body", "status": 200, "regex": r"swagger|openapi"})
        if path in ("robots.txt", "sitemap.xml"):
            return ("exposure.public_file", "info", f"Public file present: {path}",
                    "Informational public file; it may point to hidden paths.", "CWE-200",
                    {"type": "status_body", "status": 200, "min_len": 5})
        if path in ("admin/", "administrator/", "wp-admin/", "login", "wp-login.php", "login.jsp", "bank/login.jsp") and len(sample) > 50:
            return ("exposure.admin_login", "info", f"Possible admin/login interface: /{path}",
                    "This path looks like a login page or administration panel.", "CWE-200",
                    {"type": "status_body", "status": 200, "min_len": 50})
        if self.soft404:
            return None  # catch-all site: generic 200s are meaningless
        if _looks_like_error_page(resp.text or ""):
            return None  # "friendly" error page served with HTTP 200 - nothing is exposed
        if len(sample) > 20 and resp.headers.get("content-type", "").startswith("text"):
            page_title = recon.get("title") or ""
            if page_title and page_title in sample and len(sample) > 1000:
                return None
            return ("exposure.generic", "low", f"Exposed path: /{path}",
                    f"The path /{path} returns HTTP 200 and may expose sensitive information.", "CWE-538",
                    {"type": "status_body", "status": 200, "text_only": True, "min_len": 20})
        return None

    async def _check_exposed_paths(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Probing common sensitive paths and files...", "info")
        out: List[Dict[str, Any]] = []
        p = urlparse(base)
        root = f"{p.scheme}://{p.netloc}/"
        # Soft-404 baseline: a random path should 404; if it returns 200 the site is a catch-all.
        self.soft404 = False
        probe = await self.fetcher.get(urljoin(root, f"pentrix-{secrets.token_hex(6)}"))
        if probe is not None and probe.status == 200:
            self.soft404 = True
            self.log("Catch-all (soft-404) behaviour detected; generic path findings suppressed", "info")

        remembered = [v for v in hint_values(self.memory, "hit_url:exposed_paths") if v in COMMON_PATHS]
        paths = remembered + [x for x in COMMON_PATHS if x not in remembered]
        if remembered:
            self.log(f"Memory: probing {len(remembered)} previously productive path(s) first: {', '.join(remembered)}", "info")
        for path in paths:
            if self.fetcher.exhausted or self.request_count >= getattr(self.fetcher, "max_requests", MAX_REQUESTS_PER_SCAN):
                break
            url = urljoin(root, path)
            resp = await self.fetcher.get(url)
            if resp is None or resp.status != 200:
                continue
            cls = await self._classify_path(path, resp, recon)
            if not cls:
                continue
            check_id, sev, title, desc, cwe, assertion = cls
            out.append(self._finding(
                check_id=check_id, check_type="exposed_paths", title=title, severity=sev, category="Exposure", cwe=cwe,
                description=desc, evidence=f"HTTP {resp.status}; sample: {(resp.text or '')[:240]!r}",
                remediation=EXPOSURE_FIX, url=url, assertion=assertion, original=resp, candidate=path,
            ))
            self.log(f"Discovered: {title}", "warn" if sev in ("high", "critical") else "info")
        return out

    def _candidate_param_urls(self, base: str, recon: Dict[str, Any], hint_prefix: str) -> List[str]:
        urls: List[str] = list(hint_values(self.memory, hint_prefix))  # remembered productive URLs first
        urls.append(base)
        for link in (recon.get("links") or [])[:25]:
            if "?" in link:
                urls.append(link)
        p = urlparse(recon.get("final_url") or base)
        origin = f"{p.scheme}://{p.netloc}"
        for path, param in (
            ("/search.jsp", "query"), ("/search.php", "test"), ("/listproducts.php", "cat"),
            ("/artists.php", "artist"), ("/product.jsp", "id"), ("/", "q"), ("/", "search"), ("/", "id"),
        ):
            urls.append(f"{origin}{path}?{urlencode({param: '1'})}")
        for param in ("id", "page", "cat", "search", "q", "artist", "name", "query", "content"):
            urls.append(urlunparse((p.scheme, p.netloc, p.path or "/", "", urlencode({param: "1"}), "")))
        seen, out = set(), []
        for u in urls:
            if u not in seen:
                seen.add(u)
                out.append(u)
        return out[:18]

    async def _check_xss(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Probing for unencoded reflection of query parameters (XSS indicator)...", "info")
        for url in self._candidate_param_urls(base, recon, "hit_url:xss_reflection"):
            if self.fetcher.exhausted:
                return []
            parsed = urlparse(url)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if not qs:
                qs = {"q": ["1"]}
            key = next(iter(qs.keys()))
            qs[key] = [XSS_PAYLOAD]
            test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode({k: v[0] for k, v in qs.items()}), ""))
            resp = await self.fetcher.get(test_url)
            if resp is None:
                continue
            assertion = {"type": "body_contains", "needle": XSS_PAYLOAD}
            if evaluate(assertion, resp)[0]:
                self.log(f"Possible reflected XSS via parameter '{key}'", "warn")
                return [self._finding(
                    check_id="xss.reflected", check_type="xss_reflection",
                    title=f"Unencoded parameter reflection (potential reflected XSS): {key}",
                    severity="high", category="XSS", cwe="CWE-79",
                    description=(
                        "A value sent in a query parameter was reflected verbatim in the response. This is a strong "
                        "indicator of reflected XSS when no context-aware output encoding is applied."
                    ),
                    evidence=f"payload={XSS_PAYLOAD!r} reflected in response; url={test_url}",
                    remediation="Apply context-aware output encoding (HTML/attribute/JS) and deploy a strict CSP.",
                    url=test_url, assertion=assertion, original=resp, candidate=url,
                )]
        return []

    async def _check_sql(self, base: str, recon: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.log("Probing for database error disclosure (SQL injection indicator)...", "info")
        for url in self._candidate_param_urls(base, recon, "hit_url:sql_errors"):
            if self.fetcher.exhausted:
                return []
            parsed = urlparse(url)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if not qs:
                qs = {"id": ["1"]}
            key = next(iter(qs.keys()))
            for probe in SQL_PROBES:
                if self.fetcher.exhausted:
                    return []
                qs_test = {k: v[0] for k, v in qs.items()}
                qs_test[key] = probe
                test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(qs_test), ""))
                resp = await self.fetcher.get(test_url)
                if resp is None:
                    continue
                for pat in SQL_ERROR_PATTERNS:
                    assertion = {"type": "body_regex", "pattern": pat}
                    if evaluate(assertion, resp)[0]:
                        self.log(f"Database error reflected via parameter '{key}'", "warn")
                        return [self._finding(
                            check_id="sqli.error", check_type="sql_errors",
                            title=f"Database error disclosure via parameter: {key}",
                            severity="high", category="Injection", cwe="CWE-89",
                            description=(
                                "Special characters in a query parameter caused a database error message to be returned. "
                                "This indicates possible SQL injection and weak input handling."
                            ),
                            evidence=f"probe={probe!r}; pattern={pat!r}; url={test_url}",
                            remediation="Use parameterized queries (prepared statements) and never expose database errors to users.",
                            url=test_url, assertion=assertion, original=resp, candidate=url,
                        )]
        return []
