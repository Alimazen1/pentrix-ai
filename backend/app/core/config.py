"""
PENTRIX AI - product configuration.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[3]
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
DB_PATH = DATA_DIR / "pentrix.db"

DATA_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

SCAN_TIMEOUT = 12.0
MAX_REQUESTS_PER_SCAN = 80
MAX_RECON_REQUESTS = 20
MAX_VERIFY_REQUESTS = 60
RATE_LIMIT_DELAY = 0.25
MAX_REDIRECTS = 5
USER_AGENT = "PENTRIX-AI/2.1 (Authorized Security Scanner)"

MEMORY_DECAY_PER_SCAN = 0.85
MEMORY_HALF_LIFE_DAYS = 14.0
MEMORY_REINFORCE = 0.40
MEMORY_FERTILE_THRESHOLD = 0.15

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()

# Intentionally vulnerable / public labs — ownership proof is skipped
DEMO_SAFE_TARGETS = [
    "https://demo.testfire.net",
    "http://demo.testfire.net",
    "http://testphp.vulnweb.com",
    "https://testphp.vulnweb.com",
    "https://public-firing-range.appspot.com",
    "http://public-firing-range.appspot.com",
    "https://badssl.com",
    "https://httpbin.org",
    "http://httpbin.org",
    "https://example.com",
    "http://example.com",
    "http://scanme.nmap.org",
    "https://scanme.nmap.org",
    "https://juice-shop.herokuapp.com",
    "http://testasp.vulnweb.com",
    "https://brokencrystals.com",
]

TLS_VERIFY = False

# Depth layers → check types
LAYER_CHECKS = {
    1: ["security_headers", "info_disclosure", "cookies", "transport", "exposed_paths"],
    2: ["cors", "xss_reflection", "sql_errors"],
}
LAYER_LABELS = {
    1: "Layer 1 — Perimeter (TLS/headers/DNS/exposed paths)",
    2: "Layer 2 — Application (XSS, SQLi errors, CORS, IDOR/SSRF indicators)",
    3: "Layer 3 — Authenticated (Coming soon)",
    4: "Layer 4 — Business logic (Coming soon)",
    5: "Layer 5 — Chained exploit simulation (Coming soon)",
}
DEFAULT_LAYERS = [1, 2]

# Command guard
GUARD_BLOCKED_METHODS = {"DELETE", "PUT", "PATCH", "TRACE", "CONNECT"}
GUARD_BLOCKED_PATTERNS = [
    r"\bDROP\s+TABLE\b", r"\bTRUNCATE\s+TABLE\b", r"\bDELETE\s+FROM\b",
    r"\bINSERT\s+INTO\b", r"\bUPDATE\s+\w+\s+SET\b", r"\bALTER\s+TABLE\b",
    r"\brm\s+-rf\b", r"\bshutdown\b", r"\breboot\b", r"\bmkfs\b",
    r";\s*rm\b", r"\|\s*rm\b", r"`[^`]*rm[^`]*`",
]
GUARD_EXCLUDED_PATH_PREFIXES = ["/.well-known/"]
GUARD_MAX_IMPACT = "read"  # read | probe — never write/destructive

CHECK_ATTACK_CLASS = {
    "security_headers": "headers",
    "info_disclosure": "headers",
    "cookies": "auth",
    "transport": "tls",
    "cors": "cors",
    "exposed_paths": "exposure",
    "xss_reflection": "xss",
    "sql_errors": "sqli",
}

# ---------------------------------------------------------------- nuclei (deep scan)
# Deep mode runs ProjectDiscovery nuclei templates. It ONLY runs when the scan requests
# mode="deep" AND the target passed the ownership gate (owner instance or DNS-verified).
NUCLEI_BIN = os.getenv("PENTRIX_NUCLEI_BIN", "/usr/local/bin/nuclei")
NUCLEI_HOME = Path(os.getenv("PENTRIX_NUCLEI_HOME", str(DATA_DIR / "nuclei-home")))
NUCLEI_TEMPLATES_DIR = Path(os.getenv("PENTRIX_NUCLEI_TEMPLATES", str(DATA_DIR / "nuclei-templates")))
NUCLEI_TEMPLATE_SUBDIRS = [s for s in os.getenv(
    "PENTRIX_NUCLEI_SUBDIRS",
    "http/exposures,http/misconfiguration,http/vulnerabilities,http/cves,http/takeovers,ssl",
).split(",") if s.strip()]
# Never run templates that could change state, brute-force, or touch third parties (osint/token-spray).
NUCLEI_EXCLUDE_TAGS = os.getenv(
    "PENTRIX_NUCLEI_EXCLUDE_TAGS",
    "intrusive,dos,fuzz,fuzzing,bruteforce,brute-force,default-login,osint,token-spray,"
    "fileupload,file-upload,credential-stuffing,oast",
)
NUCLEI_SEVERITY = os.getenv("PENTRIX_NUCLEI_SEVERITY", "low,medium,high,critical")
NUCLEI_RATE_LIMIT = int(os.getenv("PENTRIX_NUCLEI_RATE_LIMIT", "12"))       # requests / second
NUCLEI_CONCURRENCY = int(os.getenv("PENTRIX_NUCLEI_CONCURRENCY", "10"))
NUCLEI_REQUEST_TIMEOUT = int(os.getenv("PENTRIX_NUCLEI_REQUEST_TIMEOUT", "8"))
NUCLEI_MAX_SECONDS = int(os.getenv("PENTRIX_NUCLEI_MAX_SECONDS", "1500"))   # hard cap for one deep run
NUCLEI_MAX_FINDINGS = int(os.getenv("PENTRIX_NUCLEI_MAX_FINDINGS", "200"))
# Command-guard parity: by default only templates whose requests are GET/HEAD/OPTIONS run.
NUCLEI_ALLOW_POST = os.getenv("PENTRIX_NUCLEI_ALLOW_POST", "0") == "1"
SCAN_MODES = ("light", "deep", "aggressive")
CHECK_ATTACK_CLASS["nuclei"] = "templates"

# ---------------------------------------------------------------- asset discovery + tech/CVE (deep scan)
# Same gate as nuclei (deep mode AND owner/DNS-verified). Passive subfinder sources only,
# httpx probing restricted to the target domain's own subdomains, ffuf GET-only content discovery.
SUBFINDER_BIN = os.getenv("PENTRIX_SUBFINDER_BIN", "/usr/local/bin/subfinder")
PD_HTTPX_BIN = os.getenv("PENTRIX_PD_HTTPX_BIN", "/usr/local/bin/pd-httpx")   # ProjectDiscovery httpx (renamed: avoids clash with python httpx CLI)
FFUF_BIN = os.getenv("PENTRIX_FFUF_BIN", "/usr/local/bin/ffuf")
DISCOVERY_WORDLIST = Path(os.getenv("PENTRIX_DISCOVERY_WORDLIST", str(Path(__file__).resolve().parents[1] / "resources" / "content-discovery.txt")))
DISCOVERY_ENABLED = os.getenv("PENTRIX_DISCOVERY", "1") == "1"
DISCOVERY_MAX_HOSTS = int(os.getenv("PENTRIX_DISCOVERY_MAX_HOSTS", "25"))          # live hosts kept for the report
DISCOVERY_MAX_PROBE = int(os.getenv("PENTRIX_DISCOVERY_MAX_PROBE", "300"))         # subdomains handed to httpx
DISCOVERY_MAX_PATHS = int(os.getenv("PENTRIX_DISCOVERY_MAX_PATHS", "40"))
DISCOVERY_RATE_LIMIT = int(os.getenv("PENTRIX_DISCOVERY_RATE_LIMIT", "12"))        # requests / second (httpx, ffuf)
SUBFINDER_MAX_SECONDS = int(os.getenv("PENTRIX_SUBFINDER_MAX_SECONDS", "120"))
HTTPX_MAX_SECONDS = int(os.getenv("PENTRIX_HTTPX_MAX_SECONDS", "120"))
FFUF_MAX_SECONDS = int(os.getenv("PENTRIX_FFUF_MAX_SECONDS", "150"))
# Extra nuclei targets (discovered hosts + interesting paths) get a lighter template set and whatever
# time is left of the deep budget.
NUCLEI_EXTRA_MAX_TARGETS = int(os.getenv("PENTRIX_NUCLEI_EXTRA_MAX_TARGETS", "8"))
NUCLEI_EXTRA_SUBDIRS = [s for s in os.getenv(
    "PENTRIX_NUCLEI_EXTRA_SUBDIRS", "http/exposures,http/takeovers,http/misconfiguration").split(",") if s.strip()]
NUCLEI_EXTRA_SEVERITY = os.getenv("PENTRIX_NUCLEI_EXTRA_SEVERITY", "medium,high,critical")
NUCLEI_EXTRA_MAX_SECONDS = int(os.getenv("PENTRIX_NUCLEI_EXTRA_MAX_SECONDS", "480"))
NUCLEI_TECH_MAX_SECONDS = int(os.getenv("PENTRIX_NUCLEI_TECH_MAX_SECONDS", "150"))
DEEP_TOTAL_BUDGET = int(os.getenv("PENTRIX_DEEP_TOTAL_BUDGET", "1800"))            # whole deep scan, seconds (soft)
DEEP_VERIFY_REQUESTS = int(os.getenv("PENTRIX_DEEP_VERIFY_REQUESTS", "160"))
# CVE correlation
CVE_CACHE_DIR = Path(os.getenv("PENTRIX_CVE_CACHE", str(DATA_DIR / "cve-cache")))
NVD_API_URL = os.getenv("PENTRIX_NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
NVD_API_KEY = os.getenv("PENTRIX_NVD_API_KEY", "").strip()
NVD_CACHE_TTL_DAYS = float(os.getenv("PENTRIX_NVD_CACHE_TTL_DAYS", "7"))
NVD_MAX_LOOKUPS = int(os.getenv("PENTRIX_NVD_MAX_LOOKUPS", "12"))
KEV_URL = os.getenv("PENTRIX_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
CVE_MAX_PER_PRODUCT = int(os.getenv("PENTRIX_CVE_MAX_PER_PRODUCT", "8"))
CVE_MAX_TOTAL = int(os.getenv("PENTRIX_CVE_MAX_TOTAL", "30"))
CHECK_ATTACK_CLASS["discovery"] = "recon"
CHECK_ATTACK_CLASS["tech_cve"] = "components"
CHECK_ATTACK_CLASS["aggressive"] = "exploitation"

# ---------------------------------------------------------------- aggressive mode (active exploitation)
# A SEPARATE third mode. Same ownership gate as deep (owner instance OR live DNS-verified non-demo).
# Sends real, non-destructive exploitation payloads (GET/POST). Destructive methods/patterns stay blocked.
AGGRESSIVE_ENABLED = os.getenv("PENTRIX_AGGRESSIVE", "1") == "1"
AGGRESSIVE_MAX_REQUESTS = int(os.getenv("PENTRIX_AGGRESSIVE_MAX_REQUESTS", "1200"))

# ---------------------------------------------------------------- katana crawler (deep/aggressive)
# ProjectDiscovery katana. Runs under the SAME ownership gate as nuclei/discovery (deep OR aggressive
# mode AND owner instance OR live DNS-verified non-demo). Crawl-only (GET), no form auto-submit, no
# headless browser. Bounded by depth + crawl-time + a hard wall-clock cap so it cannot blow the
# 1 GB / time budget. Discovered in-scope URLs seed BOTH the discovery agent (probed + classified as
# paths) and the aggressive-mode target harvester (merged into recon links).
KATANA_BIN = os.getenv("PENTRIX_KATANA_BIN", "/usr/local/bin/katana")
KATANA_ENABLED = os.getenv("PENTRIX_KATANA", "1") == "1"
KATANA_MAX_DEPTH = int(os.getenv("PENTRIX_KATANA_MAX_DEPTH", "2"))             # crawl depth
KATANA_CRAWL_SECONDS = int(os.getenv("PENTRIX_KATANA_CRAWL_SECONDS", "90"))    # katana -ct (per-target crawl duration)
KATANA_MAX_SECONDS = int(os.getenv("PENTRIX_KATANA_MAX_SECONDS", "150"))       # hard wall-clock cap (run_bounded)
KATANA_RATE_LIMIT = int(os.getenv("PENTRIX_KATANA_RATE_LIMIT", "12"))          # requests / second
KATANA_CONCURRENCY = int(os.getenv("PENTRIX_KATANA_CONCURRENCY", "8"))
KATANA_TIMEOUT = int(os.getenv("PENTRIX_KATANA_TIMEOUT", "8"))                 # per-request timeout
KATANA_MAX_URLS = int(os.getenv("PENTRIX_KATANA_MAX_URLS", "500"))            # in-scope URLs kept
KATANA_JS_CRAWL = os.getenv("PENTRIX_KATANA_JS_CRAWL", "1") == "1"             # parse endpoints out of JS files (GET only)
KATANA_MAX_RESPONSE_BYTES = int(os.getenv("PENTRIX_KATANA_MAX_RESPONSE_BYTES", str(3 * 1024 * 1024)))
KATANA_PROBE_MAX = int(os.getenv("PENTRIX_KATANA_PROBE_MAX", "120"))           # crawled URLs httpx-probed for the discovery report
CHECK_ATTACK_CLASS["katana"] = "recon"

# ---------------------------------------------------------------- nmap perimeter scan (deep/aggressive)
# ProjectDiscovery-independent. Runs under the SAME ownership gate as nuclei/discovery (deep OR
# aggressive mode AND owner-instance OR live DNS-verified non-demo). RECON only: a bounded nmap
# TCP-connect (-sT, no root needed) + service/version detection (-sV) against the authorized target
# host(s) only. NO exploit/brute/dos NSE scripts, no UDP flood. Scope-guarded, time-capped.
NMAP_BIN = os.getenv("PENTRIX_NMAP_BIN", "/usr/bin/nmap")
NMAP_ENABLED = os.getenv("PENTRIX_NMAP", "1") == "1"
NMAP_TOP_PORTS = int(os.getenv("PENTRIX_NMAP_TOP_PORTS", "200"))        # --top-ports
NMAP_TIMING = int(os.getenv("PENTRIX_NMAP_TIMING", "4"))               # -T3/-T4 (3 or 4 only)
NMAP_MAX_SECONDS = int(os.getenv("PENTRIX_NMAP_MAX_SECONDS", "180"))   # hard wall-clock cap (run_bounded)
NMAP_HOST_TIMEOUT = int(os.getenv("PENTRIX_NMAP_HOST_TIMEOUT", "110")) # --host-timeout per host
NMAP_MAX_HOSTS = int(os.getenv("PENTRIX_NMAP_MAX_HOSTS", "3"))         # primary + in-scope discovered hosts
NMAP_VERSION_INTENSITY = int(os.getenv("PENTRIX_NMAP_VERSION_INTENSITY", "5"))  # 0..9 (lower = lighter)
NMAP_DEFAULT_SCRIPTS = os.getenv("PENTRIX_NMAP_DEFAULT_SCRIPTS", "0") == "1"    # add -sC (safe default scripts) if 1
NMAP_CONNECT_TIMEOUT = float(os.getenv("PENTRIX_NMAP_CONNECT_TIMEOUT", "6"))    # verification TCP re-connect timeout
CHECK_ATTACK_CLASS["nmap"] = "perimeter"

# ---------------------------------------------------------------- sqlmap (AGGRESSIVE mode only)
# Advanced SQL-injection confirmation. Runs ONLY in aggressive mode, under the SAME ownership gate
# as the other aggressive features (owner-instance OR live DNS-verified non-demo). Fed the injectable
# targets the aggressive harvester already found (no re-crawl). NON-DESTRUCTIVE: proves injection +
# reads minimal evidence (current user/db, DBMS banner) only - NO --dump of data, NO --os-shell /
# --os-pwn / --file-write / --sql-shell writes. Moderate level/risk, low threads, hard time caps.
SQLMAP_BIN = os.getenv("PENTRIX_SQLMAP_BIN", "/usr/bin/sqlmap")
SQLMAP_ENABLED = os.getenv("PENTRIX_SQLMAP", "1") == "1"
# Techniques: B=boolean E=error U=union S=stacked T=time-based. Default BEU = fast + non-destructive
# (NO stacked queries - they can run multiple statements - and NO slow time-based by default).
SQLMAP_TECHNIQUE = os.getenv("PENTRIX_SQLMAP_TECHNIQUE", "BEU")
SQLMAP_LEVEL = int(os.getenv("PENTRIX_SQLMAP_LEVEL", "2"))        # 1..5
SQLMAP_RISK = int(os.getenv("PENTRIX_SQLMAP_RISK", "2"))          # 1..3 (<=2: no OR-based / heavy payloads)
SQLMAP_THREADS = int(os.getenv("PENTRIX_SQLMAP_THREADS", "2"))
SQLMAP_TIME_SEC = int(os.getenv("PENTRIX_SQLMAP_TIME_SEC", "5"))
SQLMAP_TIMEOUT = int(os.getenv("PENTRIX_SQLMAP_TIMEOUT", "15"))
SQLMAP_MAX_SECONDS = int(os.getenv("PENTRIX_SQLMAP_MAX_SECONDS", "150"))     # per-target hard wall-clock cap
SQLMAP_TOTAL_SECONDS = int(os.getenv("PENTRIX_SQLMAP_TOTAL_SECONDS", "360")) # overall budget across targets
SQLMAP_REPLAY_SECONDS = int(os.getenv("PENTRIX_SQLMAP_REPLAY_SECONDS", "90"))
SQLMAP_MAX_TARGETS = int(os.getenv("PENTRIX_SQLMAP_MAX_TARGETS", "3"))
SQLMAP_MAX_PARAMS = int(os.getenv("PENTRIX_SQLMAP_MAX_PARAMS", "3"))
# Test hook only: allow sqlmap against private/loopback hosts (default OFF = production-safe).
SQLMAP_ALLOW_PRIVATE = os.getenv("PENTRIX_SQLMAP_ALLOW_PRIVATE", "0") == "1"

# ---------------------------------------------------------------- Authenticated scanning (CHUNK 4)
AUTH_ENABLED = os.getenv("PENTRIX_AUTH_ENABLED", "1") == "1"            # master toggle for session auth
AUTH_ALLOW_FORM_LOGIN = os.getenv("PENTRIX_AUTH_ALLOW_FORM_LOGIN", "1") == "1"  # allow POST form login
AUTH_MAX_HEADERS = int(os.getenv("PENTRIX_AUTH_MAX_HEADERS", "20"))     # cap on custom headers accepted
AUTH_ALLOW_PRIVATE = os.getenv("PENTRIX_AUTH_ALLOW_PRIVATE", "0") == "1"  # test hook: allow loopback login URLs

# ---------------------------------------------------------------- AI / bilingual executive summary (CHUNK 5)
# Optional OpenAI-compatible key for AI-written summaries. Leave BLANK to use the offline template tier.
# (Documented blank, like PENTRIX_NVD_API_KEY - do not hardcode a key here; set it in /opt/pentrix/.env.)
PENTRIX_OPENAI_API_KEY = os.getenv("PENTRIX_OPENAI_API_KEY", "").strip()
# AI summary tier activates when EITHER OPENAI_API_KEY or PENTRIX_OPENAI_API_KEY is set.
SUMMARY_API_KEY = (PENTRIX_OPENAI_API_KEY or OPENAI_API_KEY).strip()
SUMMARY_ENABLED = os.getenv("PENTRIX_SUMMARY_ENABLED", "1") == "1"          # master toggle
SUMMARY_MODEL = os.getenv("PENTRIX_SUMMARY_MODEL", OPENAI_MODEL).strip()    # defaults to OPENAI_MODEL
SUMMARY_MAX_TOKENS = int(os.getenv("PENTRIX_SUMMARY_MAX_TOKENS", "2000"))  # EN+AR JSON; 900 truncated on Gemini    # bound on model output
SUMMARY_TIMEOUT = int(os.getenv("PENTRIX_SUMMARY_TIMEOUT", "30"))          # seconds, hard API timeout
SUMMARY_LANG_DEFAULT = os.getenv("PENTRIX_SUMMARY_LANG_DEFAULT", "en").strip().lower()  # en | ar
SUMMARY_TOP_FINDINGS = int(os.getenv("PENTRIX_SUMMARY_TOP_FINDINGS", "8"))  # how many top findings to ground on
CHECK_ATTACK_CLASS["sqlmap"] = "sqli"

# ---------------------------------------------------------------- Phase 1: AI verification + safe PoC
AI_VERIFY_ENABLED = os.getenv("PENTRIX_AI_VERIFY_ENABLED", "1") == "1"   # additive; needs an LLM key to do anything
AI_VERIFY_MAX = int(os.getenv("PENTRIX_AI_VERIFY_MAX", "8"))              # max finding groups sent per scan (token bound)

# ---------------------------------------------------------------- Phase 2: AI remediation guidance
AI_REMEDIATION_ENABLED = os.getenv("PENTRIX_AI_REMEDIATION_ENABLED", "1") == "1"   # additive; needs an LLM key
AI_REMEDIATION_MAX = int(os.getenv("PENTRIX_AI_REMEDIATION_MAX", "8"))            # max finding groups per scan

# ---------------------------------------------------------------- Hackathon: seeded demo lab (owner-only preset)
# Intentionally vulnerable local app (pentrix-lab.service, firewalled: reachable only from this VPS).
# It is NOT a public demo target: scanning it still needs owner mode (the normal ownership gate applies).
DEMO_LAB_ENABLED = os.getenv("PENTRIX_DEMO_LAB_ENABLED", "1") == "1"
DEMO_LAB_URL = os.getenv("PENTRIX_DEMO_LAB_URL", "http://127.0.0.1:8088/").strip()
DEMO_LAB_MODE = os.getenv("PENTRIX_DEMO_LAB_MODE", "light").strip().lower()


def _netloc_key(url: str) -> str:
    from urllib.parse import urlparse
    p = urlparse(url if "://" in url else "http://" + url)
    if not p.hostname:
        return ""
    port = p.port or (443 if p.scheme == "https" else 80)
    return f"{p.hostname.lower()}:{port}"


# Exact host:port pairs of local labs that may be scanned even though they are loopback/private.
# This is the ONLY exception to the internal-address guard, and it is port-exact (127.0.0.1:8088 does not
# open 127.0.0.1:22). Lab hosts are never treated as demo targets, so the normal ownership gate still applies
# (in practice: owner mode only). External engines (nmap, sqlmap, discovery) keep refusing internal hosts.
LAB_TARGETS = {k for k in (_netloc_key(x.strip()) for x in os.getenv("PENTRIX_LAB_TARGETS", "").split(",") if x.strip()) if k}
# Hardened twin of the demo lab (same pages, everything fixed) for the before/after demo.
DEMO_LAB_FIXED_URL = os.getenv("PENTRIX_DEMO_LAB_FIXED_URL", "http://127.0.0.1:8089/").strip()
# Vulnerable lab used by the public live demo (defaults to the demo-lab preset). Lets the live demo use the
# benchmark lab while the console's owner-only demo-lab preset keeps pointing at another lab.
LIVE_DEMO_URL = os.getenv("PENTRIX_LIVE_DEMO_URL", "").strip() or DEMO_LAB_URL
# Public live demo: anyone may start a Light scan of the two lab URLs above (never any other target).
LIVE_DEMO_ENABLED = os.getenv("PENTRIX_LIVE_DEMO", "1") == "1"
LIVE_DEMO_COOLDOWN = int(os.getenv("PENTRIX_LIVE_DEMO_COOLDOWN", "20"))   # seconds between starts per client IP
# Global caps on NEW live demo scans (joining a running one is free). Bounds server load and LLM spend.
LIVE_DEMO_MAX_PER_HOUR = int(os.getenv("PENTRIX_LIVE_DEMO_MAX_PER_HOUR", "20"))
LIVE_DEMO_MAX_PER_DAY = int(os.getenv("PENTRIX_LIVE_DEMO_MAX_PER_DAY", "120"))
LIVE_DEMO_CLIENT_ID = "live-demo"   # tag for public demo scans; hidden from scan history lists
if DEMO_LAB_ENABLED and DEMO_LAB_URL:
    LAB_TARGETS.add(_netloc_key(DEMO_LAB_URL))
    if DEMO_LAB_FIXED_URL:
        LAB_TARGETS.add(_netloc_key(DEMO_LAB_FIXED_URL))
    if LIVE_DEMO_URL:
        LAB_TARGETS.add(_netloc_key(LIVE_DEMO_URL))
LAB_TARGETS.discard("")

# ---------------------------------------------------------------- Phase 3: autonomous AI agent (plans the SCAN stage)
# Toggle on top of a base mode (light/deep/aggressive). Read-only actions only; never widens the base mode.
AGENT_ENABLED = os.getenv("PENTRIX_AGENT_ENABLED", "1") == "1"
AGENT_MAX_ITERATIONS = max(1, min(10, int(os.getenv("PENTRIX_AGENT_MAX_ITERATIONS", "5"))))   # planning rounds
AGENT_MAX_AI_CALLS = max(1, min(12, int(os.getenv("PENTRIX_AGENT_MAX_AI_CALLS", "6"))))       # LLM calls (cost cap)
AGENT_MAX_SECONDS = max(20, min(600, int(os.getenv("PENTRIX_AGENT_MAX_SECONDS", "180"))))     # planning wall time
AGENT_MAX_EXTRA_PATHS = max(0, min(60, int(os.getenv("PENTRIX_AGENT_MAX_EXTRA_PATHS", "24"))))  # extra GET paths
AGENT_MAX_EXTRA_URLS = max(0, min(30, int(os.getenv("PENTRIX_AGENT_MAX_EXTRA_URLS", "10"))))    # extra param URLs
AGENT_EXTRA_REQUESTS = max(0, min(120, int(os.getenv("PENTRIX_AGENT_EXTRA_REQUESTS", "40"))))  # added to the scan budget
