"""
PENTRIX AI - network safety layer.

* Scope guard   : only the authorized target host (and its www/non-www twin) is reachable;
                  local / private / link-local addresses are always refused.
* Safe fetcher  : GET-only, rate-limited, request-budgeted, redirects followed manually so
                  every hop is scope-checked. Command-guard inspected before every send.
                  Cooperative kill-switch checked between requests.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import httpx

from .cancel import ScanStopped, check as cancel_check
from .command_guard import CommandGuard
from .config import LAB_TARGETS, MAX_REDIRECTS, RATE_LIMIT_DELAY, SCAN_TIMEOUT, USER_AGENT, _netloc_key

LogFn = Callable[[str, str], None]

BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "0.0.0.0", "::", "::1"}
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet")

# Transparent proxies remap public DNS to 198.18.0.0/15 — allow that range.
_PROXY_OK = (ipaddress.ip_network("198.18.0.0/15"),)


class ScopeError(Exception):
    """Raised when a URL falls outside the authorized scope."""


def _ip_is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified:
        return False
    for net in _PROXY_OK:
        if addr in net:
            return True
    return bool(addr.is_global)


def is_internal_host(host: str) -> bool:
    host = (host or "").strip().lower().strip("[]")
    if not host:
        return True
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return not _ip_is_public(host)


def is_lab_target(url: str) -> bool:
    """True only for an explicitly configured local lab (exact host:port, see config.LAB_TARGETS)."""
    try:
        return bool(LAB_TARGETS) and _netloc_key(url) in LAB_TARGETS
    except ValueError:
        return False


def _strip_www(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


class ScopeGuard:
    def __init__(self, target_url: str):
        host = (urlparse(target_url).hostname or "").lower()
        if not host:
            raise ScopeError("Invalid target URL")
        self.lab_netloc = _netloc_key(target_url) if is_lab_target(target_url) else None
        if is_internal_host(host) and not self.lab_netloc:
            raise ScopeError("Local/internal addresses cannot be scanned")
        self.host = host
        self.allowed: Set[str] = {host, _strip_www(host), "www." + _strip_www(host)}
        self._dns_cache: Dict[str, bool] = {}

    async def _dns_public(self, host: str) -> bool:
        if host in self._dns_cache:
            return self._dns_cache[host]
        try:
            loop = asyncio.get_running_loop()
            infos = await loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None))
            ips = {i[4][0] for i in infos}
            ok = bool(ips) and all(_ip_is_public(ip) for ip in ips)
        except Exception:
            ok = True
        self._dns_cache[host] = ok
        return ok

    async def allow_host(self, host: str, base: str) -> bool:
        """Deep-mode asset discovery: admit a discovered subdomain of the (ownership-gated) scope base."""
        h = (host or "").lower().strip(".")
        if not base or not (h == base or h.endswith("." + base)) or is_internal_host(h):
            return False
        if not await self._dns_public(h):
            return False
        self.allowed.add(h)
        return True

    async def check(self, url: str) -> None:
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            raise ScopeError(f"Scheme not allowed: {p.scheme!r}")
        host = (p.hostname or "").lower()
        if self.lab_netloc and _netloc_key(url) == self.lab_netloc:
            return  # the configured lab itself (port-exact); nothing else on that host is reachable
        if is_internal_host(host):
            raise ScopeError(f"Internal host refused: {host}")
        if host not in self.allowed:
            raise ScopeError(f"Out of scope: {host}")
        if not await self._dns_public(host):
            raise ScopeError(f"Host resolves to a non-public address: {host}")


@dataclass
class Fetched:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    text: str
    set_cookies: List[str] = field(default_factory=list)
    response: Optional[httpx.Response] = None
    hops: List[str] = field(default_factory=list)
    size_override: Optional[int] = None
    sha_override: Optional[str] = None

    @property
    def size(self) -> int:
        return self.size_override if self.size_override is not None else len(self.body)

    @property
    def body_sha256(self) -> str:
        return self.sha_override or hashlib.sha256(self.body).hexdigest()


class SafeFetcher:
    """GET-only, scope-guarded, rate-limited, command-checked fetcher with a hard request budget."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        guard: ScopeGuard,
        *,
        max_requests: int,
        log: Optional[LogFn] = None,
        label: str = "fetch",
        scan_id: Optional[str] = None,
        command_guard: Optional[CommandGuard] = None,
        auth: Optional[object] = None,
    ):
        self.client = client
        self.guard = guard
        self.max_requests = max_requests
        self.log = log or (lambda msg, level="info": None)
        self.label = label
        self.scan_id = scan_id
        self.command_guard = command_guard or CommandGuard(scan_id=scan_id)
        self.auth = auth
        self.request_count = 0
        self.last_error: Optional[str] = None  # scope | budget | network | guard | stopped | None
        self.probed_urls: List[str] = []

    @property
    def exhausted(self) -> bool:
        return self.request_count >= self.max_requests

    def _cancel(self) -> None:
        if self.scan_id:
            cancel_check(self.scan_id)

    async def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> Optional[Fetched]:
        self.last_error = None
        self._cancel()
        hdrs = {"User-Agent": USER_AGENT}
        hdrs.update(headers or {})
        current = url
        hops: List[str] = []
        cookies: List[str] = []
        last: Optional[httpx.Response] = None
        for _ in range(MAX_REDIRECTS + 1):
            self._cancel()
            # Command guard — inspect before every hop
            verdict = self.command_guard.inspect(method="GET", url=current, headers=hdrs)
            if not verdict.allowed:
                self.last_error = "guard"
                self.log(f"[{self.label}] command guard blocked: {verdict.reason}", "warn")
                return None
            try:
                await self.guard.check(current)
            except ScopeError as e:
                self.last_error = "scope"
                if not hops:
                    self.log(f"[{self.label}] request refused by scope guard: {e}", "warn")
                    return None
                self.log(f"[{self.label}] redirect not followed (scope guard): {e}", "info")
                return None if last is None else self._wrap(last, hops, cookies)
            # scope confirmed for `current`; merge the authenticated session (in-scope only)
            if self.auth is not None and getattr(self.auth, "active", lambda: False)():
                for _hk, _hv in self.auth.as_dict().items():
                    hdrs.setdefault(_hk, _hv)
            if self.exhausted:
                self.last_error = "budget"
                self.log(f"[{self.label}] request budget reached ({self.max_requests})", "warn")
                return None
            self.request_count += 1
            self.client.cookies.clear()
            try:
                last = await self.client.get(
                    current, headers=hdrs, timeout=SCAN_TIMEOUT, follow_redirects=False
                )
            except ScanStopped:
                self.last_error = "stopped"
                raise
            except Exception as e:
                self.last_error = "network"
                self.log(f"[{self.label}] request failed: {current} - {e}", "warn")
                await asyncio.sleep(RATE_LIMIT_DELAY)
                return None
            await asyncio.sleep(RATE_LIMIT_DELAY)
            self.probed_urls.append(str(last.url) if last is not None else current)
            if hasattr(last.headers, "get_list"):
                cookies.extend(last.headers.get_list("set-cookie") or [])
            loc = last.headers.get("location")
            if last.status_code in (301, 302, 303, 307, 308) and loc:
                hops.append(current)
                current = urljoin(str(last.url), loc)
                continue
            return self._wrap(last, hops, cookies)
        return None if last is None else self._wrap(last, hops, cookies)

    @staticmethod
    def _wrap(resp: httpx.Response, hops: List[str], cookies: List[str]) -> Fetched:
        body = resp.content or b""
        try:
            text = resp.text
        except Exception:
            text = body.decode("utf-8", "replace")
        return Fetched(
            url=str(resp.url),
            status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            body=body,
            text=text,
            set_cookies=cookies,
            response=resp,
            hops=hops,
        )
