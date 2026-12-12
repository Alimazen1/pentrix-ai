"""
PENTRIX AI - PortScanAgent (deep / aggressive mode: perimeter port & service scan)

Runs ONLY after the ownership gate passed (owner instance or live DNS-verified domain) in deep or
aggressive mode - the orchestrator enforces that before constructing this agent.

RECON ONLY. A bounded `nmap` TCP-connect scan (-sT, which needs no root, so it runs fine as the
unprivileged `pentrix` service user) with service/version detection (-sV) against the authorized
target host(s) only:
  * --top-ports N, -T3/-T4 timing, --host-timeout per host, a hard wall-clock cap (run_bounded).
  * NO exploit / brute-force / DoS NSE scripts (no --script vuln|brute|dos). Default: no scripts at
    all; -sC (nmap's "safe"/"default" category) only if PENTRIX_NMAP_DEFAULT_SCRIPTS=1.
  * No UDP scan, no SYN flood, no OS fingerprint (needs root). --open keeps output to open ports.
  * Scope-guarded: only the primary target host and in-scope hosts already admitted to the scan
    scope are scanned; internal / non-public hosts are dropped. Never scans arbitrary hosts.

Open ports/services become info/low findings; a risky exposed service (database, RDP, telnet, VNC,
SMB, etc.) is medium. Every finding carries a deterministic TCP-connect re-check for the gate.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from ..core.config import (
    NMAP_BIN, NMAP_CONNECT_TIMEOUT, NMAP_DEFAULT_SCRIPTS, NMAP_HOST_TIMEOUT, NMAP_MAX_HOSTS,
    NMAP_MAX_SECONDS, NMAP_TIMING, NMAP_TOP_PORTS, NMAP_VERSION_INTENSITY,
)
from ..core.net import is_internal_host
from ..core.proc import run_bounded
from .probes import sha256_text

LogFn = Callable[[str, str], None]
StopFn = Callable[[], bool]

SEV_VECTORS = {
    "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",   # 5.3
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",      # 3.7
    "info": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",     # 0.0
}

# Services/ports that should normally NOT be exposed to the internet -> medium.
RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 135: "MSRPC", 139: "NetBIOS", 445: "SMB", 512: "rexec", 513: "rlogin",
    514: "rsh", 1433: "Microsoft SQL Server", 1521: "Oracle DB", 2049: "NFS", 2375: "Docker API",
    2376: "Docker API (TLS)", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    5984: "CouchDB", 6379: "Redis", 6443: "Kubernetes API", 7001: "WebLogic", 8086: "InfluxDB",
    9042: "Cassandra", 9200: "Elasticsearch", 9300: "Elasticsearch", 11211: "Memcached",
    15672: "RabbitMQ mgmt", 27017: "MongoDB", 27018: "MongoDB", 50070: "Hadoop",
}
RISKY_SERVICE_HINTS = ("telnet", "ftp", "microsoft-ds", "netbios", "ms-wbt-server", "rdp", "vnc",
                       "mysql", "ms-sql", "postgres", "mongod", "redis", "memcache", "elastic",
                       "couchdb", "cassandra", "rpcbind", "nfs", "docker", "ldap", "rlogin", "rsh")


class PortScanAgent:
    name = "PortScanAgent"

    def __init__(self, log: Optional[LogFn] = None, should_stop: Optional[StopFn] = None):
        self.log = log or (lambda m, l="info": None)
        self.should_stop = should_stop or (lambda: False)

    @staticmethod
    def available() -> bool:
        return bool((os.path.isfile(NMAP_BIN) and os.access(NMAP_BIN, os.X_OK)) or shutil.which("nmap"))

    def _bin(self) -> str:
        return NMAP_BIN if os.path.isfile(NMAP_BIN) else (shutil.which("nmap") or NMAP_BIN)

    async def run(self, target_url: str, hosts: Optional[List[str]] = None) -> Dict[str, Any]:
        """Scan the authorized host(s). hosts: extra in-scope hostnames already admitted to scope."""
        result: Dict[str, Any] = {"ran": False, "tool": self.available(), "hosts": [], "open_count": 0}
        if not result["tool"]:
            self.log("Port scan: nmap not found; perimeter scan skipped.", "warn")
            return result
        primary = (urlparse(target_url).hostname or "").lower()
        targets: List[str] = []
        for h in [primary] + list(hosts or []):
            h = (h or "").lower().strip(".")
            if not h or h in targets or is_internal_host(h):
                continue
            targets.append(h)
            if len(targets) >= NMAP_MAX_HOSTS:
                break
        if not targets:
            self.log("Port scan: no scannable in-scope host; skipped.", "info")
            return result
        timing = 4 if NMAP_TIMING not in (3, 4) else NMAP_TIMING
        with tempfile.TemporaryDirectory(prefix="pentrix-nmap-") as tmp:
            xml = os.path.join(tmp, "nmap.xml")
            args = [self._bin(), "-sT", "-sV", "-Pn", "-n", f"-T{timing}",
                    "--top-ports", str(NMAP_TOP_PORTS), "--open",
                    "--version-intensity", str(max(0, min(9, NMAP_VERSION_INTENSITY))),
                    "--host-timeout", f"{NMAP_HOST_TIMEOUT}s", "--max-retries", "2",
                    "-oX", xml]
            if NMAP_DEFAULT_SCRIPTS:
                args.append("-sC")       # nmap "default"/"safe" category only - never vuln/brute/dos
            args += targets
            self.log(f"Port scan: nmap -sT -sV (top {NMAP_TOP_PORTS} TCP ports, -T{timing}, no exploit scripts) "
                     f"on {len(targets)} in-scope host(s): {', '.join(targets)}", "info")
            rc, to, st, tail = await run_bounded(args, NMAP_MAX_SECONDS, self.should_stop, self.log, "nmap")
            result["ran"] = True
            hosts_out = self._parse_xml(xml)
            result["hosts"] = hosts_out
            result["open_count"] = sum(len(h["ports"]) for h in hosts_out)
            self.log(f"Port scan: {result['open_count']} open port(s) across {len(hosts_out)} host(s)"
                     + (" [time cap hit]" if to else ""), "success")
        return result

    @staticmethod
    def _parse_xml(path: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            root = ET.parse(path).getroot()
        except Exception:
            return out
        for host in root.findall("host"):
            st = host.find("status")
            if st is not None and st.get("state") == "down":
                continue
            addr = ""
            for a in host.findall("address"):
                if a.get("addrtype") in ("ipv4", "ipv6"):
                    addr = a.get("addr") or ""
                    break
            name = ""
            hn = host.find("hostnames/hostname")
            if hn is not None:
                name = hn.get("name") or ""
            name = name or addr
            ports: List[Dict[str, Any]] = []
            for p in host.findall("ports/port"):
                state = p.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = p.find("service")
                ports.append({
                    "port": int(p.get("portid") or 0),
                    "proto": p.get("protocol") or "tcp",
                    "service": (svc.get("name") if svc is not None else "") or "",
                    "product": (svc.get("product") if svc is not None else "") or "",
                    "version": (svc.get("version") if svc is not None else "") or "",
                    "extrainfo": (svc.get("extrainfo") if svc is not None else "") or "",
                })
            if ports:
                out.append({"host": name, "ip": addr, "ports": sorted(ports, key=lambda x: x["port"])})
        return out

    async def replay(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Deterministic verification: TCP-connect to the host:port again (non-destructive)."""
        now = datetime.now(timezone.utc).isoformat()
        probe = finding.get("probe") or {}
        host = (probe.get("host") or "").lower()
        port = int(probe.get("port") or 0)
        base = {"executed": False, "matched": False, "status": None, "size": None, "body_sha256": None,
                "evidence_sha256": None, "excerpt": "", "final_url": f"{host}:{port}", "replayed_at": now,
                "shared_request": False, "hash_match": False, "reason": "no host/port to re-check"}
        if not host or not port or is_internal_host(host):
            return base
        matched = False
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout=NMAP_CONNECT_TIMEOUT)
            matched = True
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except Exception:
                pass
        except Exception:
            matched = False
        return {**base, "executed": True, "matched": matched,
                "evidence_sha256": sha256_text(f"tcp_open:{host}:{port}") if matched else None,
                "hash_match": matched,
                "excerpt": f"TCP connect {host}:{port} -> {'open' if matched else 'closed/filtered'}",
                "reason": "TCP-connect re-check against the live target"}


def classify_port(port: int, service: str) -> str:
    svc = (service or "").lower()
    if port in RISKY_PORTS or any(h in svc for h in RISKY_SERVICE_HINTS):
        return "medium"
    if port in (22,) or svc == "ssh":
        return "low"
    return "info"


def to_findings(scan: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for h in scan.get("hosts") or []:
        host = h["host"]
        ip = h.get("ip") or ""
        for p in h["ports"]:
            port = p["port"]
            proto = p["proto"]
            svc = p["service"]
            ver = " ".join(x for x in (p.get("product"), p.get("version")) if x).strip()
            sev = classify_port(port, svc)
            label = RISKY_PORTS.get(port) or (svc or "unknown service")
            banner = f"{svc or 'unknown'}{(' ' + ver) if ver else ''}{(' (' + p['extrainfo'] + ')') if p.get('extrainfo') else ''}"
            if sev == "medium":
                desc = (f"Port {port}/{proto} on {host} is open and exposes {label} ({banner}). Sensitive "
                        f"services like this should not be reachable from the public internet - they are a "
                        f"frequent entry point (weak/default credentials, known CVEs, data exposure). Restrict "
                        f"access to a VPN / allow-list, or move it behind the application tier.")
                rem = (f"Firewall {port}/{proto} so it is not internet-facing; require authentication and patch "
                       f"the service; if it must be public, restrict by source IP and monitor it.")
                cwe = "CWE-668"
            else:
                desc = (f"Port {port}/{proto} on {host} is open, running {banner}. Reported for perimeter "
                        f"inventory: confirm the service is intended to be public, patched, and monitored.")
                rem = ("Confirm the port needs to be internet-facing; close it or restrict access if not, and "
                       "keep the service patched.")
                cwe = "CWE-200"
            evid = f"nmap -sT -sV: {host}" + (f" ({ip})" if ip else "") + f" {port}/{proto} open - {banner}"
            out.append({
                "title": f"Open port {port}/{proto}: {label}",
                "severity": sev, "category": "Perimeter · Port scan", "cwe": cwe,
                "description": desc, "evidence": evid, "remediation": rem,
                "url": f"{host}:{port}", "check_id": f"nmap.port.{sev}", "check_type": "nmap",
                "cvss_vector_hint": SEV_VECTORS.get(sev, SEV_VECTORS["info"]),
                "probe": {"method": "TCP", "host": host, "port": port,
                          "assertion": {"type": "tcp_open", "port": port}, "candidate": None},
                "original": {"status": None, "size": None, "body_sha256": None,
                             "evidence_sha256": sha256_text(f"tcp_open:{host}:{port}")},
                "nmap": {"host": host, "ip": ip, "port": port, "proto": proto, "service": svc,
                         "product": p.get("product"), "version": p.get("version"), "state": "open"},
            })
    return out
