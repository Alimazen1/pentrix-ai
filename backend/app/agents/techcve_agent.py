"""
PENTRIX AI - TechCveAgent (deep mode: technology fingerprint -> known CVEs)

Sources of technology + version evidence (all passive / read-only):
  * httpx -tech-detect (wappalyzer fingerprints) + the Server header, for every discovered live host,
  * nuclei `http/technologies` templates (read-only detection templates),
  * the primary response headers (Server, X-Powered-By, X-AspNet-Version, X-Generator) and the
    HTML <meta name="generator"> tag collected by recon.

Correlation: product -> CPE (vendor:product) from a curated table, then the NVD 2.0 API
(`virtualMatchString=cpe:2.3:a:<vendor>:<product>:<version>`), cached on disk for 7 days and
throttled to the public rate limit. Every returned CVE is RE-CHECKED locally against the CPE
version ranges; a CVE is only reported when a version was actually identified and falls inside
an affected range. CISA KEV membership (catalog refreshed daily) is attached.

Status: "potential (version-based)" unless a nuclei CVE template confirmed the same CVE, in
which case the version-based duplicate is folded into the nuclei finding.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

import httpx

from ..core.config import (
    CVE_CACHE_DIR, CVE_MAX_PER_PRODUCT, CVE_MAX_TOTAL, KEV_URL, NVD_API_KEY, NVD_API_URL, NVD_CACHE_TTL_DAYS,
    NVD_MAX_LOOKUPS, USER_AGENT,
)

KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
from ..core.cvss import score_vector
from .probes import sha256_text

LogFn = Callable[[str, str], None]

# key -> (display name, cpe vendor, cpe product, body/header regex used to re-confirm the version)
PRODUCTS: Dict[str, Tuple[str, str, str, str]] = {
    "nginx": ("nginx", "f5", "nginx", r"nginx"),
    "apache": ("Apache HTTP Server", "apache", "http_server", r"apache"),
    "tomcat": ("Apache Tomcat", "apache", "tomcat", r"tomcat"),
    "iis": ("Microsoft IIS", "microsoft", "internet_information_services", r"iis"),
    "php": ("PHP", "php", "php", r"php"),
    "openssl": ("OpenSSL", "openssl", "openssl", r"openssl"),
    "openssh": ("OpenSSH", "openbsd", "openssh", r"openssh"),
    "openresty": ("OpenResty", "openresty", "openresty", r"openresty"),
    "lighttpd": ("lighttpd", "lighttpd", "lighttpd", r"lighttpd"),
    "jetty": ("Eclipse Jetty", "eclipse", "jetty", r"jetty"),
    "litespeed": ("LiteSpeed Web Server", "litespeedtech", "litespeed_web_server", r"litespeed"),
    "caddy": ("Caddy", "caddyserver", "caddy", r"caddy"),
    "nodejs": ("Node.js", "nodejs", "node.js", r"node"),
    "express": ("Express", "expressjs", "express", r"express"),
    "jquery": ("jQuery", "jquery", "jquery", r"jquery"),
    "jqueryui": ("jQuery UI", "jqueryui", "jquery_ui", r"jquery[ ._-]?ui"),
    "jquerymigrate": ("jQuery Migrate", "jquery", "jquery-migrate", r"jquery[ ._-]?migrate"),
    "bootstrap": ("Bootstrap", "getbootstrap", "bootstrap", r"bootstrap"),
    "angularjs": ("AngularJS", "angularjs", "angular.js", r"angular"),
    "lodash": ("Lodash", "lodash", "lodash", r"lodash"),
    "moment": ("Moment.js", "momentjs", "moment", r"moment"),
    "vue": ("Vue.js", "vuejs", "vue.js", r"vue"),
    "handlebars": ("Handlebars", "handlebarsjs", "handlebars", r"handlebars"),
    "underscore": ("Underscore.js", "underscorejs", "underscore", r"underscore"),
    "dompurify": ("DOMPurify", "cure53", "dompurify", r"dompurify|purify"),
    "tinymce": ("TinyMCE", "tiny", "tinymce", r"tinymce"),
    "ckeditor": ("CKEditor", "ckeditor", "ckeditor", r"ckeditor"),
    "nextjs": ("Next.js", "vercel", "next.js", r"next"),
    "wordpress": ("WordPress", "wordpress", "wordpress", r"wordpress|wp-"),
    "drupal": ("Drupal", "drupal", "drupal", r"drupal"),
    "joomla": ("Joomla!", "joomla", "joomla\\!", r"joomla"),
    "typo3": ("TYPO3", "typo3", "typo3", r"typo3"),
    "mediawiki": ("MediaWiki", "mediawiki", "mediawiki", r"mediawiki"),
    "moodle": ("Moodle", "moodle", "moodle", r"moodle"),
    "prestashop": ("PrestaShop", "prestashop", "prestashop", r"prestashop"),
    "phpmyadmin": ("phpMyAdmin", "phpmyadmin", "phpmyadmin", r"phpmyadmin"),
    "grafana": ("Grafana", "grafana", "grafana", r"grafana"),
    "jenkins": ("Jenkins", "jenkins", "jenkins", r"jenkins"),
    "gitlab": ("GitLab", "gitlab", "gitlab", r"gitlab"),
    "kibana": ("Kibana", "elastic", "kibana", r"kibana"),
    "elasticsearch": ("Elasticsearch", "elastic", "elasticsearch", r"elasticsearch"),
    "django": ("Django", "djangoproject", "django", r"django"),
    "laravel": ("Laravel", "laravel", "framework", r"laravel"),
    "rails": ("Ruby on Rails", "rubyonrails", "rails", r"rails"),
    "aspnet": ("ASP.NET", "microsoft", "asp.net", r"asp\.net"),
    "varnish": ("Varnish Cache", "varnish-cache", "varnish", r"varnish"),
    "squid": ("Squid", "squid-cache", "squid", r"squid"),
}
ALIASES = {
    "nginx": "nginx", "apache": "apache", "apache http server": "apache", "apache httpd": "apache", "httpd": "apache",
    "apache tomcat": "tomcat", "tomcat": "tomcat", "microsoft iis": "iis", "iis": "iis", "microsoft-iis": "iis",
    "php": "php", "openssl": "openssl", "openssh": "openssh", "openresty": "openresty", "lighttpd": "lighttpd",
    "jetty": "jetty", "eclipse jetty": "jetty", "litespeed": "litespeed", "litespeed web server": "litespeed",
    "caddy": "caddy", "node.js": "nodejs", "nodejs": "nodejs", "express": "express", "jquery": "jquery",
    "jquery ui": "jqueryui", "jquery-ui": "jqueryui", "jquery migrate": "jquerymigrate", "jquery-migrate": "jquerymigrate",
    "bootstrap": "bootstrap", "angularjs": "angularjs", "angular.js": "angularjs", "lodash": "lodash",
    "moment.js": "moment", "moment": "moment", "momentjs": "moment", "vue.js": "vue", "vue": "vue", "vuejs": "vue",
    "handlebars": "handlebars", "underscore.js": "underscore", "underscore": "underscore", "dompurify": "dompurify",
    "tinymce": "tinymce", "ckeditor": "ckeditor", "next.js": "nextjs", "nextjs": "nextjs", "wordpress": "wordpress",
    "drupal": "drupal", "joomla": "joomla", "joomla!": "joomla", "typo3": "typo3", "typo3 cms": "typo3",
    "mediawiki": "mediawiki", "moodle": "moodle", "prestashop": "prestashop", "phpmyadmin": "phpmyadmin",
    "grafana": "grafana", "jenkins": "jenkins", "gitlab": "gitlab", "kibana": "kibana", "elasticsearch": "elasticsearch",
    "django": "django", "laravel": "laravel", "ruby on rails": "rails", "rails": "rails", "asp.net": "aspnet",
    "varnish": "varnish", "squid": "squid",
}
_VER_RX = re.compile(r"(\d+\.\d+(?:\.\d+){0,3})")
_PROD_VER_RX = re.compile(r"([A-Za-z][A-Za-z0-9 ._!-]{0,30}?)[/ ]v?(\d+\.\d+(?:\.\d+){0,3})")

_nvd_lock = asyncio.Lock()
_nvd_last = 0.0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def norm_key(name: str) -> Optional[str]:
    n = re.sub(r"\s+", " ", (name or "").strip().lower())
    n = re.sub(r"[-_ ](detect|detection|version|panel|login|exposure|tech)$", "", n)
    if n in ALIASES:
        return ALIASES[n]
    n2 = n.replace("-", " ").replace("_", " ")
    return ALIASES.get(n2)


def clean_version(v: Optional[str]) -> Optional[str]:
    m = _VER_RX.search(str(v or ""))
    return m.group(1) if m else None


def _vparts(v: str) -> List[Any]:
    out: List[Any] = []
    for p in re.split(r"[.\-_+]", v.lower()):
        if not p:
            continue
        m = re.match(r"^(\d+)(.*)$", p)
        if m:
            out.append(int(m.group(1)))
            if m.group(2):
                out.append(m.group(2))
        else:
            out.append(p)
    return out


def vcmp(a: str, b: str) -> int:
    pa, pb = _vparts(a), _vparts(b)
    n = max(len(pa), len(pb))
    for i in range(n):
        x = pa[i] if i < len(pa) else 0
        y = pb[i] if i < len(pb) else 0
        if type(x) is not type(y):
            x, y = str(x), str(y)
        if x != y:
            return -1 if x < y else 1
    return 0


def version_in_match(version: str, m: Dict[str, Any]) -> bool:
    """Local re-check of an NVD cpeMatch entry."""
    parts = str(m.get("criteria") or "").split(":")
    if len(parts) < 6:
        return False
    cver = parts[5]
    if cver not in ("*", "-", ""):
        if parts[6] not in ("*", "-", "") if len(parts) > 6 else False:
            return False          # update-specific (e.g. rc1) - can't tell from a banner
        return vcmp(version, cver) == 0
    si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
    ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
    if not (ei or ee):
        return False              # open-ended "all versions" entries are too vague for a banner match
    if si and vcmp(version, si) < 0:
        return False
    if se and vcmp(version, se) <= 0:
        return False
    if ei and vcmp(version, ei) > 0:
        return False
    if ee and vcmp(version, ee) >= 0:
        return False
    return True


def _range_text(m: Dict[str, Any]) -> str:
    parts = str(m.get("criteria") or "").split(":")
    if len(parts) > 5 and parts[5] not in ("*", "-"):
        return f"= {parts[5]}"
    bits = []
    if m.get("versionStartIncluding"):
        bits.append(f">= {m['versionStartIncluding']}")
    if m.get("versionStartExcluding"):
        bits.append(f"> {m['versionStartExcluding']}")
    if m.get("versionEndIncluding"):
        bits.append(f"<= {m['versionEndIncluding']}")
    if m.get("versionEndExcluding"):
        bits.append(f"< {m['versionEndExcluding']}")
    return ", ".join(bits)


# ------------------------------------------------------------------------- KEV
def kev_path() -> Path:
    return CVE_CACHE_DIR / "kev.json"


def refresh_kev(force: bool = False, log: Optional[LogFn] = None) -> int:
    """Download the CISA KEV catalog if missing/older than 24h. Returns entry count (sync)."""
    log = log or (lambda m, l="info": None)
    CVE_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    p = kev_path()
    if not force and p.exists() and time.time() - p.stat().st_mtime < 86400:
        return len(load_kev())
    try:
        data = None
        last_err: Optional[Exception] = None
        # cisa.gov's CDN rejects user agents containing "Scanner"; the cisagov GitHub mirror is the fallback.
        for url in (KEV_URL, KEV_MIRROR_URL):
            try:
                r = httpx.get(url, timeout=60, headers={"User-Agent": "PENTRIX-AI/2.1 (KEV catalog sync)"},
                              follow_redirects=True)
                r.raise_for_status()
                data = r.json()
                break
            except Exception as e:
                last_err = e
        if data is None:
            raise last_err or RuntimeError("KEV download failed")
        slim = {v["cveID"]: {"date_added": v.get("dateAdded"), "due": v.get("dueDate"),
                             "ransomware": v.get("knownRansomwareCampaignUse"), "name": v.get("vulnerabilityName")}
                for v in data.get("vulnerabilities") or [] if v.get("cveID")}
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"catalog_version": data.get("catalogVersion"), "fetched_at": _now(), "kev": slim}))
        tmp.replace(p)
        _KEV_CACHE.clear()
        log(f"CISA KEV catalog refreshed: {len(slim)} entries (version {data.get('catalogVersion')}).", "info")
        return len(slim)
    except Exception as e:
        log(f"CISA KEV refresh failed ({e}); using the cached copy if any.", "warn")
        return len(load_kev())


_KEV_CACHE: Dict[str, Any] = {}


def load_kev() -> Dict[str, Dict[str, Any]]:
    p = kev_path()
    try:
        mt = p.stat().st_mtime
    except FileNotFoundError:
        return {}
    if _KEV_CACHE.get("mtime") != mt:
        try:
            _KEV_CACHE.update(mtime=mt, kev=json.loads(p.read_text()).get("kev") or {})
        except Exception:
            return {}
    return _KEV_CACHE.get("kev") or {}


def prune_cache(max_age_days: float = 30) -> int:
    d = CVE_CACHE_DIR / "nvd"
    n = 0
    if d.is_dir():
        for f in d.glob("*.json"):
            if time.time() - f.stat().st_mtime > max_age_days * 86400:
                f.unlink(missing_ok=True)
                n += 1
    return n


def daily_refresh() -> Dict[str, int]:
    """Called by the daily update timer."""
    return {"kev_entries": refresh_kev(force=True), "pruned_nvd_cache": prune_cache()}


# ------------------------------------------------------------------------- NVD
def _metric(cve: Dict[str, Any]) -> Tuple[Optional[str], Optional[float], str, str]:
    """(v3 vector, score, severity, source-version)"""
    mets = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        arr = mets.get(key) or []
        arr = sorted(arr, key=lambda x: 0 if x.get("type") == "Primary" else 1)
        if arr:
            d = arr[0].get("cvssData") or {}
            return d.get("vectorString"), d.get("baseScore"), str(d.get("baseSeverity") or "").lower(), key
    for key in ("cvssMetricV40", "cvssMetricV2"):
        arr = mets.get(key) or []
        if arr:
            d = arr[0].get("cvssData") or {}
            sev = str(d.get("baseSeverity") or arr[0].get("baseSeverity") or "").lower()
            return None, d.get("baseScore"), sev, key
    return None, None, "", ""


def _slim(cve: Dict[str, Any], vendor: str, product: str, version: str) -> Optional[Dict[str, Any]]:
    ranges = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = str(m.get("criteria") or "").split(":")
                if len(parts) > 4 and parts[3] == vendor and parts[4] == product and m.get("vulnerable"):
                    if version_in_match(version, m):
                        ranges.append(_range_text(m))
    if not ranges:
        return None
    vec, score, sev, src = _metric(cve)
    cwe = None
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value") or ""
            if v.startswith("CWE-"):
                cwe = v
                break
        if cwe:
            break
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    refs = [r.get("url") for r in (cve.get("references") or [])[:4] if r.get("url")]
    return {"id": cve.get("id"), "published": (cve.get("published") or "")[:10], "vector": vec, "score": score,
            "severity": sev, "metric": src, "cwe": cwe, "description": desc[:900], "references": refs,
            "affected": sorted(set(ranges))[:3]}


class TechCveAgent:
    name = "TechCveAgent"

    def __init__(self, log: Optional[LogFn] = None, should_stop: Optional[Callable[[], bool]] = None):
        self.log = log or (lambda m, l="info": None)
        self.should_stop = should_stop or (lambda: False)
        self.lookups = 0
        self.cache_hits = 0

    # ------------------------------------------------------------ fingerprint
    @staticmethod
    def collect(recon: Dict[str, Any], httpx_rows: Iterable[Dict[str, Any]],
                nuclei_tech: Iterable[Dict[str, Any]], primary_url: str) -> List[Dict[str, Any]]:
        techs: Dict[Tuple[str, Optional[str]], Dict[str, Any]] = {}

        def add(name: str, version: Optional[str], source: str, url: str, evidence: str = "") -> None:
            name = (name or "").strip()
            if not name or len(name) > 60:
                return
            key = norm_key(name)
            ver = clean_version(version)
            label = PRODUCTS[key][0] if key else name
            k = (key or label.lower(), ver)
            t = techs.setdefault(k, {"name": label, "product": key, "version": ver, "sources": set(), "urls": [],
                                     "evidence": evidence})
            t["sources"].add(source)
            if url and url not in t["urls"] and len(t["urls"]) < 6:
                t["urls"].append(url)
            if evidence and not t.get("evidence"):
                t["evidence"] = evidence

        def from_banner(val: str, source: str, url: str) -> None:
            found = False
            for m in _PROD_VER_RX.finditer(val or ""):
                add(m.group(1).strip(" ./-"), m.group(2), source, url, f"{source}: {val}")
                found = True
            if not found and val:
                add(re.split(r"[/ (]", val.strip())[0], None, source, url, f"{source}: {val}")

        hdrs = {str(k).lower(): v for k, v in (recon.get("headers") or {}).items()}
        final = recon.get("final_url") or primary_url
        for h, src in (("server", "Server header"), ("x-powered-by", "X-Powered-By header"),
                       ("x-aspnet-version", "X-AspNet-Version header"), ("x-generator", "X-Generator header")):
            if hdrs.get(h):
                val = hdrs[h] if h != "x-aspnet-version" else f"ASP.NET/{hdrs[h]}"
                from_banner(str(val), src, final)
        if recon.get("generator"):
            from_banner(str(recon["generator"]), "meta generator", final)
        for r in httpx_rows or []:
            url = r.get("url") or ""
            for t in r.get("tech") or []:
                name, _, ver = str(t).partition(":")
                add(name, ver or None, "httpx tech-detect", url, f"wappalyzer: {t}")
            if r.get("webserver"):
                from_banner(str(r["webserver"]), "Server header", url)
        for r in nuclei_tech or []:
            tid = str(r.get("template-id") or "")
            mname = str(r.get("matcher-name") or "")
            url = str(r.get("matched-at") or r.get("host") or "")
            ext = [str(x) for x in (r.get("extracted-results") or [])]
            ver = next((clean_version(x) for x in ext if clean_version(x)), None)
            cand = mname if (mname and norm_key(mname)) else tid
            if ext and not ver and not norm_key(cand):
                continue
            add(cand if norm_key(cand) else (mname or tid), ver, f"nuclei {tid}", url,
                f"nuclei {tid}" + (f" [{mname}]" if mname else "") + (f" -> {', '.join(ext[:2])}" if ext else ""))
        out = []
        versioned = {(t["product"] or t["name"].lower()) for t in techs.values() if t["version"]}
        for (k, ver), t in techs.items():
            if not ver and k in versioned:
                continue          # the versioned entry already represents it
            t["sources"] = sorted(t["sources"])
            out.append(t)
        out.sort(key=lambda t: (t["version"] is None, t["product"] is None, t["name"].lower()))
        return out[:60]

    # ------------------------------------------------------------ NVD lookups
    def _cache_file(self, vendor: str, product: str, version: str) -> Path:
        h = hashlib.sha1(f"{vendor}:{product}:{version}".encode()).hexdigest()[:20]
        return CVE_CACHE_DIR / "nvd" / f"{h}.json"

    async def _nvd(self, client: httpx.AsyncClient, vendor: str, product: str, version: str) -> Optional[List[Dict[str, Any]]]:
        global _nvd_last
        cf = self._cache_file(vendor, product, version)
        try:
            if cf.exists() and time.time() - cf.stat().st_mtime < NVD_CACHE_TTL_DAYS * 86400:
                self.cache_hits += 1
                return json.loads(cf.read_text()).get("cves") or []
        except Exception:
            pass
        if self.lookups >= NVD_MAX_LOOKUPS:
            return None
        cpe = f"cpe:2.3:a:{vendor}:{product}:{version}"
        params = {"virtualMatchString": cpe, "resultsPerPage": "2000"}
        headers = {"User-Agent": USER_AGENT}
        if NVD_API_KEY:
            headers["apiKey"] = NVD_API_KEY
        gap = 0.8 if NVD_API_KEY else 6.5      # public limit: 5 requests / 30 s without a key
        async with _nvd_lock:
            wait = _nvd_last + gap - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self.lookups += 1
            data = None
            for attempt in range(2):
                try:
                    r = await client.get(NVD_API_URL, params={**params, "noRejected": ""}, headers=headers, timeout=45)
                    _nvd_last = time.monotonic()
                    if r.status_code in (403, 429, 503):
                        await asyncio.sleep(gap * 2)
                        continue
                    r.raise_for_status()
                    data = r.json()
                    break
                except Exception as e:
                    _nvd_last = time.monotonic()
                    if attempt:
                        self.log(f"NVD lookup failed for {cpe}: {e}", "warn")
            if data is None:
                return None
        cves = []
        for v in data.get("vulnerabilities") or []:
            s = _slim(v.get("cve") or {}, vendor, product, version)
            if s:
                cves.append(s)
        if int(data.get("totalResults") or 0) > 2000:
            self.log(f"NVD: {cpe} has {data.get('totalResults')} matches; first 2000 evaluated.", "warn")
        try:
            cf.parent.mkdir(parents=True, exist_ok=True)
            cf.write_text(json.dumps({"cpe": cpe, "fetched_at": _now(), "total": data.get("totalResults"), "cves": cves}))
        except Exception:
            pass
        return cves

    async def correlate(self, techs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Attach CVE lists to versioned, mapped technologies (mutates techs)."""
        await asyncio.to_thread(refresh_kev, False, self.log)
        kev = load_kev()
        todo = [t for t in techs if t["product"] and t["version"]]
        if not todo:
            self.log("CVE correlation: no technology with an identified version - nothing to look up "
                     "(version-less detections are never mapped to CVEs).", "info")
        async with httpx.AsyncClient(follow_redirects=True) as client:
            for t in todo:
                if self.should_stop():
                    break
                _, vendor, product, _ = PRODUCTS[t["product"]]
                cves = await self._nvd(client, vendor, product, t["version"])
                if cves is None:
                    t["cve_lookup"] = "skipped (lookup budget / NVD unavailable)"
                    continue
                for c in cves:
                    k = kev.get(c["id"])
                    c["kev"] = bool(k)
                    if k:
                        c["kev_date_added"] = k.get("date_added")
                        c["kev_ransomware"] = k.get("ransomware")
                cves.sort(key=lambda c: (not c["kev"], -(c.get("score") or 0), c["id"]))
                t["cpe"] = f"cpe:2.3:a:{vendor}:{product}:{t['version']}"
                t["cves_all"] = len(cves)
                t["cves"] = cves
                t["cve_lookup"] = "ok"
                self.log(f"CVE correlation: {t['name']} {t['version']} -> {len(cves)} CVE(s) in affected ranges"
                         + (f" ({sum(1 for c in cves if c['kev'])} in CISA KEV)" if cves else "") + ".",
                         "warn" if cves else "info")
        self.log(f"CVE correlation done: {self.lookups} NVD request(s), {self.cache_hits} cache hit(s).", "info")
        return techs


SEV_FALLBACK = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}


def _v31(vec: Optional[str]) -> Optional[str]:
    if not vec or not vec.upper().startswith("CVSS:3"):
        return None
    v = "CVSS:3.1/" + vec.split("/", 1)[1]
    try:
        score_vector(v)
        return v
    except Exception:
        return None


def to_findings(techs: List[Dict[str, Any]], confirmed_cves: Set[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for t in techs:
        cves = [c for c in (t.get("cves") or []) if c["id"] not in confirmed_cves]
        for c in cves[:CVE_MAX_PER_PRODUCT]:
            vec = _v31(c.get("vector")) or SEV_FALLBACK.get(c.get("severity") or "", SEV_FALLBACK["medium"])
            url = (t.get("urls") or [""])[0]
            kev_txt = (f"\n\nListed in the CISA Known Exploited Vulnerabilities catalog (added {c.get('kev_date_added')}"
                       f"{', used in ransomware campaigns' if str(c.get('kev_ransomware')).lower() == 'known' else ''}) - "
                       f"actively exploited in the wild; prioritise." if c.get("kev") else "")
            desc = (f"{t['name']} {t['version']} was identified on the target and this version falls inside the NVD "
                    f"affected range ({'; '.join(c.get('affected') or [])}) of {c['id']}.\n\n{c.get('description') or ''}"
                    f"{kev_txt}\n\nStatus: potential (version-based). Linux distributions often back-port security "
                    f"fixes without changing the version banner - confirm the exact package build before acting.\n\n"
                    f"References:\n- https://nvd.nist.gov/vuln/detail/{c['id']}"
                    + "".join(f"\n- {u}" for u in (c.get("references") or [])[:3]))
            artifact = f"tech_version:{t['product']}:{t['version']}"
            out.append({
                "title": f"{c['id']} - {t['name']} {t['version']} (potential, version-based)",
                "severity": c.get("severity") or "medium", "category": "Known CVE · Version-based", "cwe": c.get("cwe"),
                "description": desc,
                "evidence": (f"{t['name']} {t['version']} detected at {url} via {', '.join(t.get('sources') or [])}"
                             f"{' (' + t['evidence'] + ')' if t.get('evidence') else ''}; NVD {t.get('cpe')} -> {c['id']} "
                             f"CVSS {c.get('score')} ({c.get('metric')}){'; CISA KEV' if c.get('kev') else ''}"),
                "remediation": (f"Upgrade {t['name']} to a release outside the affected range "
                                f"({'; '.join(c.get('affected') or [])}) or apply the vendor/distribution patch for "
                                f"{c['id']}; hide exact version banners (e.g. server_tokens off / ServerTokens Prod)."),
                "url": url, "check_id": f"tech_cve.{c['id']}", "check_type": "tech_cve",
                "cvss_vector_hint": vec,
                "tech_cve": {"cve": c["id"], "product": t["name"], "product_key": t["product"], "version": t["version"],
                             "cpe": t.get("cpe"), "kev": c.get("kev"), "kev_date_added": c.get("kev_date_added"),
                             "kev_ransomware": c.get("kev_ransomware"), "nvd_score": c.get("score"),
                             "nvd_metric": c.get("metric"), "affected": c.get("affected"),
                             "status": "potential (version-based)", "sources": t.get("sources"),
                             "nvd_url": f"https://nvd.nist.gov/vuln/detail/{c['id']}"},
                "probe": {"method": "GET", "url": url, "headers": {},
                          "assertion": {"type": "tech_version", "product_key": t["product"], "version": t["version"],
                                        "name_regex": PRODUCTS[t["product"]][3]},
                          "candidate": None},
                "original": {"status": None, "size": None, "body_sha256": None, "evidence_sha256": sha256_text(artifact)},
            })
    out.sort(key=lambda f: (not f["tech_cve"]["kev"], -(f["tech_cve"]["nvd_score"] or 0)))
    return out[:CVE_MAX_TOTAL]


def tech_summary(techs: List[Dict[str, Any]], confirmed: Set[str]) -> List[Dict[str, Any]]:
    out = []
    for t in techs:
        cves = t.get("cves") or []
        out.append({
            "name": t["name"], "version": t.get("version"), "product": t.get("product"), "cpe": t.get("cpe"),
            "sources": t.get("sources") or [], "urls": (t.get("urls") or [])[:3],
            "cve_count": len(cves), "kev_count": sum(1 for c in cves if c.get("kev")),
            "top_cves": [{"id": c["id"], "score": c.get("score"), "kev": c.get("kev"),
                          "confirmed": c["id"] in confirmed} for c in cves[:5]],
            "cve_lookup": t.get("cve_lookup"),
        })
    return out
