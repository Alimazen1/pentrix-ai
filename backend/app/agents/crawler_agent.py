"""
PENTRIX AI - KatanaAgent (deep / aggressive mode: deep URL & endpoint crawling)

Runs ONLY after the ownership gate passed (owner instance or live DNS-verified domain) in deep or
aggressive mode - the orchestrator enforces that before constructing this agent.

ProjectDiscovery `katana` crawls the authorized target for reachable URLs / endpoints that the
passive subdomain enumeration (subfinder) and the lightweight ReconAgent miss - API routes exposed
in SPA bundles, links behind several hops, endpoints referenced from JavaScript, robots.txt /
sitemap.xml entries, etc.

Safety:
  * Crawl-only. GET navigation only; NO automatic form submission (katana's -aff is never passed),
    so no state-changing action is triggered.
  * No headless browser (-headless is never passed) - keeps memory small on the 1 GB box.
  * Scope is doubly enforced: katana's own field-scope (-fs rdn) AND a Python in-scope filter that
    drops anything outside the proven scope base (owner: registrable domain; DNS-verified user: the
    verified host and its subdomains only).
  * Bounded by crawl depth, a crawl-duration limit (-ct) and a hard wall-clock cap (run_bounded),
    rate-limited, and the kill switch is polled - it cannot blow the time or memory budget.

Discovered in-scope URLs seed BOTH the DiscoveryAgent (probed + classified as paths) and the
aggressive-mode target harvester (merged into recon links so API/SPA endpoints get injected).
"""
from __future__ import annotations

import os
import tempfile
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from ..core.config import (
    KATANA_BIN, KATANA_CONCURRENCY, KATANA_CRAWL_SECONDS, KATANA_JS_CRAWL, KATANA_MAX_DEPTH,
    KATANA_MAX_RESPONSE_BYTES, KATANA_MAX_SECONDS, KATANA_MAX_URLS, KATANA_RATE_LIMIT, KATANA_TIMEOUT,
    USER_AGENT,
)
from ..core.proc import run_bounded
from .discovery_agent import in_scope

LogFn = Callable[[str, str], None]
StopFn = Callable[[], bool]

# Static assets that are not interesting as injection targets or findings on their own.
_STATIC_EXT = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm",
               ".mp3", ".avi", ".mov", ".pdf")


def is_static_asset(url: str) -> bool:
    """A static file with no query string - noise for injection / findings."""
    p = urlparse(url)
    if p.query:
        return False
    return p.path.lower().rsplit("/", 1)[-1].endswith(_STATIC_EXT)


class KatanaAgent:
    name = "KatanaAgent"

    def __init__(self, log: Optional[LogFn] = None, should_stop: Optional[StopFn] = None):
        self.log = log or (lambda m, l="info": None)
        self.should_stop = should_stop or (lambda: False)

    @staticmethod
    def available() -> bool:
        return bool(os.path.isfile(KATANA_BIN) and os.access(KATANA_BIN, os.X_OK))

    async def run(self, seed_url: str, base: Optional[str], headers: Optional[List[str]] = None) -> Dict[str, Any]:
        """Crawl seed_url; return {ran, tool, urls (in-scope, deduped), raw, kept, with_params}."""
        result: Dict[str, Any] = {"ran": False, "tool": self.available(), "urls": [], "raw": 0,
                                  "kept": 0, "with_params": 0}
        if not result["tool"]:
            self.log(f"Crawler: katana binary not found at {KATANA_BIN}; deep crawl skipped.", "warn")
            return result
        primary_host = (urlparse(seed_url).hostname or "").lower()
        with tempfile.TemporaryDirectory(prefix="pentrix-katana-") as tmp:
            out = os.path.join(tmp, "katana.txt")
            args = [
                KATANA_BIN, "-u", seed_url,
                "-d", str(KATANA_MAX_DEPTH),
                "-ct", str(KATANA_CRAWL_SECONDS),
                "-c", str(KATANA_CONCURRENCY),
                "-rl", str(KATANA_RATE_LIMIT),
                "-timeout", str(KATANA_TIMEOUT),
                "-fs", "rdn",                 # field scope: stay on the root domain name
                "-kf", "all",                 # parse robots.txt + sitemap.xml
                "-mrs", str(KATANA_MAX_RESPONSE_BYTES),
                "-H", f"User-Agent: {USER_AGENT}",
                "-silent", "-nc", "-duc", "-o", out,
            ]
            for _h in (headers or []):
                args += ["-H", _h]
            if KATANA_JS_CRAWL:
                args.append("-jc")           # extract endpoints from JS files (GET fetch only)
            self.log(f"Crawler: katana crawling {seed_url} (depth {KATANA_MAX_DEPTH}, "
                     f"<={KATANA_CRAWL_SECONDS}s crawl, {KATANA_RATE_LIMIT} req/s, same-scope, crawl-only)", "info")
            rc, to, st, tail = await run_bounded(args, KATANA_MAX_SECONDS, self.should_stop, self.log, "katana")
            result["ran"] = True
            urls: List[str] = []
            raw = 0
            try:
                with open(out, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        u = line.strip()
                        if not u or not u.lower().startswith(("http://", "https://")):
                            continue
                        raw += 1
                        h = (urlparse(u).hostname or "").lower()
                        in_sc = (h == primary_host) or (bool(base) and in_scope(h, base))
                        if in_sc:
                            urls.append(u.split("#")[0])
            except FileNotFoundError:
                if rc not in (0, None):
                    self.log(f"katana exited {rc}: {' | '.join(tail[-2:])[:300]}", "warn")
            # dedupe, keep order, cap
            seen = set()
            deduped: List[str] = []
            for u in urls:
                k = u.rstrip("/")
                if k in seen:
                    continue
                seen.add(k)
                deduped.append(u)
            deduped = deduped[:KATANA_MAX_URLS]
            result["raw"] = raw
            result["urls"] = deduped
            result["kept"] = len(deduped)
            result["with_params"] = sum(1 for u in deduped if "?" in u)
            self.log(f"Crawler: katana found {raw} URL(s), {len(deduped)} in-scope kept "
                     f"({result['with_params']} with query params)"
                     + (" [time cap hit]" if to else ""), "success")
        return result
