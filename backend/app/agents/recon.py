"""
PENTRIX AI - ReconAgent (AUDIT stage)
Safe, light reconnaissance: host, redirects, visible technologies, primary links, forms.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from ..core.net import Fetched, SafeFetcher

LogFn = Callable[[str, str], None]


class ReconAgent:
    """Passive / light recon - no attacks, only public information gathering."""

    name = "ReconAgent"

    def __init__(self, fetcher: SafeFetcher, log: Optional[LogFn] = None):
        self.fetcher = fetcher
        self.log = log or (lambda msg, level="info": None)

    @staticmethod
    def _parse_cookies(f: Fetched) -> List[Dict[str, Any]]:
        cookies: List[Dict[str, Any]] = []
        for sc in f.set_cookies:
            low = sc.lower()
            name = sc.split("=", 1)[0].strip() if "=" in sc else "cookie"
            cookies.append(
                {
                    "name": name,
                    "secure": "secure" in low,
                    "httponly": "httponly" in low,
                    "samesite": (
                        "lax" if "samesite=lax" in low else
                        ("strict" if "samesite=strict" in low else
                         ("none" if "samesite=none" in low else None))
                    ),
                }
            )
        return cookies

    def _fill_from_response(self, result: Dict[str, Any], f: Fetched) -> None:
        parsed_final = urlparse(f.url)
        result["status_code"] = f.status
        result["final_url"] = f.url
        result["scheme"] = parsed_final.scheme
        result["host"] = parsed_final.hostname
        result["headers"] = dict(f.headers)
        result["server"] = f.headers.get("server")
        result["powered_by"] = f.headers.get("x-powered-by")
        result["cookies"] = self._parse_cookies(f)
        result["set_cookies_raw"] = list(f.set_cookies)
        result["response_size"] = f.size
        result["response_sha256"] = f.body_sha256

        body = f.text[:200_000]
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if title_m:
            result["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:200]

        gen_m = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']{1,120})", body, re.I) or \
            re.search(r"<meta[^>]+content=[\"']([^\"']{1,120})[\"'][^>]*name=[\"']generator[\"']", body, re.I)
        result["generator"] = gen_m.group(1).strip() if gen_m else None
        techs = []
        if result["server"]:
            techs.append(f"Server: {result['server']}")
        if result["powered_by"]:
            techs.append(f"X-Powered-By: {result['powered_by']}")
        if result["generator"]:
            techs.append(f"Generator: {result['generator']}")
        low = body.lower()
        if "wp-content" in low or "wordpress" in low:
            techs.append("WordPress (hint)")
        if "react" in low:
            techs.append("React (hint)")
        if "jquery" in low:
            techs.append("jQuery (hint)")
        if "jsessionid" in low or "javax.servlet" in low or ".jsp" in low:
            techs.append("Java/JSP (hint)")
        result["technologies"] = techs

        host = parsed_final.hostname or ""
        hrefs = re.findall(r'href=["\']([^"\']+)["\']', body, re.I)
        links = []
        for h in hrefs:
            full = urljoin(f.url, h)
            p = urlparse(full)
            if p.scheme in ("http", "https") and p.hostname == host:
                links.append(full.split("#")[0])
        seen = set()
        uniq = []
        for link in links:
            if link not in seen:
                seen.add(link)
                uniq.append(link)
        result["links"] = uniq[:60]

        forms = re.findall(r"<form[^>]*>.*?</form>", body, re.I | re.S)
        result["forms"] = [
            {
                "action": (re.search(r'action=["\']([^"\']*)["\']', fm, re.I) or [None, ""])[1],
                "method": ((re.search(r'method=["\']([^"\']*)["\']', fm, re.I) or [None, "get"])[1] or "get").lower(),
            }
            for fm in forms[:10]
        ]

    async def run(self, target_url: str) -> Dict[str, Any]:
        self.log("Audit started: mapping the attack surface...", "info")
        parsed = urlparse(target_url)
        if not parsed.scheme:
            target_url = "http://" + target_url
            parsed = urlparse(target_url)

        result: Dict[str, Any] = {
            "target": target_url,
            "host": parsed.hostname,
            "scheme": parsed.scheme,
            "final_url": target_url,
            "status_code": None,
            "headers": {},
            "server": None,
            "powered_by": None,
            "cookies": [],
            "technologies": [],
            "links": [],
            "forms": [],
            "robots_txt": None,
            "security_txt": None,
            "title": None,
            "https_available": False,
            "http_to_https_redirect": False,
            "tls_verify_disabled": True,
        }

        resp = await self.fetcher.get(target_url)

        # Automatic HTTPS upgrade when HTTP is empty/failing (common behind some proxies)
        if parsed.scheme == "http" and parsed.hostname:
            weak = resp is None or resp.status >= 500 or resp.size == 0
            if weak:
                https_url = f"https://{parsed.hostname}{parsed.path or '/'}"
                if parsed.query:
                    https_url += f"?{parsed.query}"
                self.log("Weak HTTP response - trying HTTPS...", "warn")
                resp2 = await self.fetcher.get(https_url)
                if resp2 is not None and resp2.status < 500 and resp2.size > 0:
                    resp = resp2
                    result["https_available"] = True

        if resp is None:
            self.log("Target unreachable", "error")
            result["error"] = "unreachable"
            return result

        self._fill_from_response(result, resp)
        self.log(f"Target reachable: HTTP {resp.status} - {result['final_url']}", "success")

        root = f"{urlparse(result['final_url']).scheme}://{urlparse(result['final_url']).netloc}/"
        r = await self.fetcher.get(urljoin(root, "robots.txt"))
        if r is not None and r.status == 200 and "user-agent" in r.text.lower():
            result["robots_txt"] = r.text[:4000]
            self.log("robots.txt found", "info")

        r = await self.fetcher.get(urljoin(root, ".well-known/security.txt"))
        if r is not None and r.status == 200 and len(r.text) < 10000 and "contact" in r.text.lower():
            result["security_txt"] = r.text[:4000]
            self.log("security.txt found", "info")

        if result["scheme"] == "http" and parsed.hostname:
            r = await self.fetcher.get(f"https://{parsed.hostname}/")
            if r is not None and r.status < 500:
                result["https_available"] = True
                self.log("HTTPS is available on the target", "info")
            else:
                self.log("HTTPS unavailable or connection failed", "warn")

        if result.get("target", "").startswith("http://") and str(result.get("final_url", "")).startswith("https://"):
            result["http_to_https_redirect"] = True

        self.log("Audit complete", "success")
        return result
