"""
PENTRIX AI - NucleiAgent (deep-mode SCAN + VERIFICATION replay)

Runs ProjectDiscovery nuclei templates against a target that has ALREADY passed the
ownership gate (owner instance or live DNS-verified domain). Never used for demo targets or
unverified users - the orchestrator enforces that before this agent is constructed.

Safety posture (mirrors core/command_guard.py):
  * curated template folders only (exposures, misconfiguration, vulnerabilities, cves,
    takeovers, ssl) - no osint/token-spray (third-party), no default-logins/bruteforce,
  * excluded tags: intrusive, dos, fuzz, bruteforce, file-upload, oast ...,
  * guard parity: templates that send DELETE/PUT/PATCH/TRACE/CONNECT (and by default POST)
    or contain a destructive pattern from GUARD_BLOCKED_PATTERNS are excluded up-front,
  * interactsh/OAST disabled (-ni), host-only redirects, rate-limited, hard time cap.

Every nuclei JSONL result becomes a normal PENTRIX finding (check_type="nuclei"), carrying
the template's CVSS vector when present so analyzer.triage() keeps scoring consistent.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from ..core.config import (
    GUARD_BLOCKED_PATTERNS, NUCLEI_ALLOW_POST, NUCLEI_BIN, NUCLEI_CONCURRENCY, NUCLEI_EXCLUDE_TAGS,
    NUCLEI_HOME, NUCLEI_MAX_FINDINGS, NUCLEI_MAX_SECONDS, NUCLEI_RATE_LIMIT, NUCLEI_REQUEST_TIMEOUT,
    NUCLEI_SEVERITY, NUCLEI_TEMPLATE_SUBDIRS, NUCLEI_TEMPLATES_DIR, USER_AGENT, DATA_DIR,
    NUCLEI_EXTRA_SUBDIRS,
)
from ..core.cvss import parse_vector, score_vector
from .probes import sha256_text

LogFn = Callable[[str, str], None]
ProgressFn = Callable[[int, Dict[str, Any]], None]
StopFn = Callable[[], bool]

GUARD_EXCLUDE_FILE = DATA_DIR / "nuclei-guard-exclude.txt"
GUARD_EXCLUDE_META = DATA_DIR / "nuclei-guard-exclude.meta.json"

# Representative CVSS v3.1 vectors when a template carries no (v3) classification.
SEVERITY_VECTORS = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",   # 9.8
    "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",       # 7.5
    "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",     # 5.3
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",        # 3.7
    "info": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",       # 0.0
}
CATEGORY_BY_DIR = {
    "cves": "Known CVE", "vulnerabilities": "Vulnerability", "misconfiguration": "Misconfiguration",
    "exposures": "Exposure", "takeovers": "Subdomain takeover", "ssl": "TLS/SSL",
}
GENERIC_FIX = ("Review the affected component, apply the vendor patch or hardening guidance referenced by "
               "the template, and re-scan to confirm the issue is closed.")

_BAD_METHODS = "DELETE|PUT|PATCH|TRACE|CONNECT" + ("" if NUCLEI_ALLOW_POST else "|POST")
_METHOD_RX = re.compile(rf"^\s*-?\s*method:\s*['\"]?({_BAD_METHODS})\b", re.I | re.M)
_RAW_RX = re.compile(rf"^\s*-?\s*\|?\s*({_BAD_METHODS})\s+\S+\s+HTTP/", re.I | re.M)
_GUARD_RX = [re.compile(p, re.I) for p in GUARD_BLOCKED_PATTERNS]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def available() -> Tuple[bool, str]:
    if not (os.path.isfile(NUCLEI_BIN) and os.access(NUCLEI_BIN, os.X_OK)) and not shutil.which("nuclei"):
        return False, f"nuclei binary not found at {NUCLEI_BIN}"
    if not NUCLEI_TEMPLATES_DIR.is_dir() or not any(NUCLEI_TEMPLATES_DIR.glob("http")):
        return False, f"nuclei templates missing in {NUCLEI_TEMPLATES_DIR} (run the update timer)"
    return True, "ok"


def _bin() -> str:
    return NUCLEI_BIN if os.path.isfile(NUCLEI_BIN) else (shutil.which("nuclei") or NUCLEI_BIN)


def _env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TZ")}
    env["HOME"] = str(NUCLEI_HOME)
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    return env


TECH_SUBDIRS = ["http/technologies"]


def _guard_subdirs() -> List[str]:
    return list(dict.fromkeys(list(NUCLEI_TEMPLATE_SUBDIRS) + TECH_SUBDIRS + list(NUCLEI_EXTRA_SUBDIRS)))


def _template_dirs(subdirs: Optional[List[str]] = None) -> List[str]:
    out = []
    for sub in (subdirs if subdirs is not None else NUCLEI_TEMPLATE_SUBDIRS):
        p = NUCLEI_TEMPLATES_DIR / sub.strip().strip("/")
        if p.exists():
            out.append(str(p))
    return out


def templates_version() -> str:
    try:
        cfg = json.loads((NUCLEI_HOME / ".config/nuclei/.templates-config.json").read_text())
        return cfg.get("nuclei-templates-version") or "unknown"
    except Exception:
        return "unknown"


def build_guard_excludes(log: Optional[LogFn] = None) -> Tuple[Path, int, int]:
    """Write the list of templates that violate the command-guard policy. Cached per template version."""
    log = log or (lambda m, l="info": None)
    stamp_src = NUCLEI_TEMPLATES_DIR / "templates-checksum.txt"
    stamp = f"{stamp_src.stat().st_mtime if stamp_src.exists() else 0}|{NUCLEI_ALLOW_POST}|{','.join(_guard_subdirs())}"
    try:
        meta = json.loads(GUARD_EXCLUDE_META.read_text())
        if meta.get("stamp") == stamp and GUARD_EXCLUDE_FILE.exists():
            return GUARD_EXCLUDE_FILE, int(meta.get("excluded", 0)), int(meta.get("total", 0))
    except Exception:
        pass
    excluded: List[str] = []
    total = 0
    for d in _template_dirs(_guard_subdirs()):
        for path in Path(d).rglob("*.yaml"):
            total += 1
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            body = text.split("\nhttp:", 1)[-1] if "\nhttp:" in text else text
            if _METHOD_RX.search(body) or _RAW_RX.search(body) or any(rx.search(body) for rx in _GUARD_RX):
                excluded.append(str(path))
    GUARD_EXCLUDE_FILE.write_text("\n".join(excluded) + "\n", encoding="utf-8")
    GUARD_EXCLUDE_META.write_text(json.dumps({"stamp": stamp, "excluded": len(excluded), "total": total,
                                              "built_at": _now()}))
    log(f"Nuclei guard list rebuilt: {len(excluded)} of {total} templates excluded (write methods / destructive patterns).", "info")
    return GUARD_EXCLUDE_FILE, len(excluded), total


def _first(v: Any) -> Optional[str]:
    if isinstance(v, list):
        return str(v[0]) if v else None
    return str(v) if v not in (None, "") else None


def _valid_v3(vector: Optional[str]) -> Optional[str]:
    if not vector or not str(vector).upper().startswith("CVSS:3"):
        return None
    try:
        m = parse_vector(vector)
        score_vector(vector)
        return "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"))
    except Exception:
        return None


def result_key(r: Dict[str, Any]) -> Tuple[str, str, str]:
    return (str(r.get("template-id") or ""), str(r.get("matched-at") or ""), str(r.get("matcher-name") or ""))


def to_finding(r: Dict[str, Any]) -> Dict[str, Any]:
    info = r.get("info") or {}
    cls = info.get("classification") or {}
    tid = str(r.get("template-id") or "unknown")
    sev = str(info.get("severity") or "info").lower()
    if sev not in SEVERITY_VECTORS:
        sev = "info"
    vector = _valid_v3(cls.get("cvss-metrics")) or SEVERITY_VECTORS[sev]
    cwe = _first(cls.get("cwe-id"))
    cwe = cwe.upper() if cwe else None
    cves = [c.upper() for c in (cls.get("cve-id") or []) if c] if isinstance(cls.get("cve-id"), list) else (
        [str(cls.get("cve-id")).upper()] if cls.get("cve-id") else [])
    tpath = str(r.get("template-path") or r.get("template") or "")
    parts = tpath.replace("\\", "/").split("/")
    sub = next((p for p in parts if p in CATEGORY_BY_DIR), "")
    category = f"Nuclei · {CATEGORY_BY_DIR.get(sub, 'Template')}"
    matched = str(r.get("matched-at") or r.get("url") or r.get("host") or "")
    matcher = str(r.get("matcher-name") or "")
    extracted = r.get("extracted-results") or []
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]
    desc = (info.get("description") or info.get("name") or tid).strip()
    if cves:
        desc = f"{desc}\n\nCVE: {', '.join(cves)}"
    if refs:
        desc += "\n\nReferences:\n" + "\n".join(f"- {u}" for u in refs[:5])
    ev_lines = [f"nuclei template '{tid}' matched at {matched}"]
    if matcher:
        ev_lines.append(f"matcher: {matcher}")
    if extracted:
        ev_lines.append("extracted: " + ", ".join(map(str, extracted[:5]))[:400])
    req = str(r.get("request") or "")
    if req:
        ev_lines.append("request: " + req.splitlines()[0][:300])
    resp = str(r.get("response") or "")
    if resp:
        ev_lines.append("response: " + resp.splitlines()[0][:200])
    artifact = f"nuclei:{tid}|{matched}|{matcher}|{json.dumps(extracted[:5], sort_keys=True)}"
    method = "GET"
    if req:
        m = re.match(r"^([A-Z]+)\s", req)
        if m:
            method = m.group(1)
    title = str(info.get("name") or tid)
    return {
        "title": title, "severity": sev, "category": category, "cwe": cwe,
        "description": desc, "evidence": "\n".join(ev_lines), "remediation": (info.get("remediation") or GENERIC_FIX).strip(),
        "url": matched, "check_id": f"nuclei.{tid}", "check_type": "nuclei",
        "cvss_vector_hint": vector,
        "nuclei": {"template_id": tid, "template_path": tpath, "matcher": matcher, "type": r.get("type"),
                   "cve": cves, "tags": info.get("tags"), "severity": sev,
                   "cvss_score_template": cls.get("cvss-score"), "references": refs[:10]},
        "probe": {"method": method, "url": matched, "headers": {},
                  "assertion": {"type": "nuclei_template", "template_id": tid, "matcher": matcher},
                  "candidate": None},
        "original": {"status": None, "size": len(resp) if resp else None,
                     "body_sha256": hashlib.sha256(resp.encode("utf-8", "replace")).hexdigest() if resp else None,
                     "evidence_sha256": sha256_text(artifact)},
        "_nuclei_key": list(result_key(r)),
    }


class NucleiAgent:
    name = "NucleiAgent"

    def __init__(self, log: Optional[LogFn] = None, progress: Optional[ProgressFn] = None,
                 should_stop: Optional[StopFn] = None, extra_headers: Optional[Dict[str, str]] = None):
        self.log = log or (lambda msg, level="info": None)
        self.progress = progress or (lambda pct, stats: None)
        self.should_stop = should_stop or (lambda: False)
        self.stats: Dict[str, Any] = {}
        self.ran = False
        self.timed_out = False
        self.stopped = False
        self.extra_headers = extra_headers or {}

    def _base_args(self, out_file: str) -> List[str]:
        return [
            _bin(), "-duc", "-ni", "-nc", "-silent", "-stats", "-sj", "-si", "10",
            "-jsonl", "-o", out_file,
            "-rl", str(NUCLEI_RATE_LIMIT), "-c", str(NUCLEI_CONCURRENCY), "-bs", "10",
            "-timeout", str(NUCLEI_REQUEST_TIMEOUT), "-retries", "1", "-mhe", "30", "-fhr",
            "-H", f"User-Agent: {USER_AGENT}",
        ] + [a for k, v in (self.extra_headers or {}).items() for a in ("-H", f"{k}: {v}")]

    async def _exec(self, args: List[str], out_file: str, hard_cap: int) -> List[Dict[str, Any]]:
        from ..core.auth import redact_args
        _logargs = redact_args(args[1:])
        self.log("nuclei: " + " ".join(a if " " not in a else repr(a) for a in _logargs)[:900], "info")
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=_env(),
            cwd=str(NUCLEI_HOME), start_new_session=True,
        )
        started = time.monotonic()
        err_tail: List[str] = []

        def _maybe_stats(line: bytes) -> bool:
            try:
                d = json.loads(line)
            except Exception:
                return False
            if isinstance(d, dict) and "percent" in d and "template-id" not in d:
                self.stats = d
                try:
                    self.progress(int(d.get("percent") or 0), d)
                except Exception:
                    pass
                return True
            return False

        async def _drain_err():  # nuclei writes -stats -sj JSON lines to stderr
            assert proc.stderr
            async for line in proc.stderr:
                if _maybe_stats(line):
                    continue
                err_tail.append(line.decode("utf-8", "replace").rstrip())
                del err_tail[:-15]

        async def _read_out():
            assert proc.stdout
            async for line in proc.stdout:
                _maybe_stats(line)

        readers = [asyncio.create_task(_drain_err()), asyncio.create_task(_read_out())]
        try:
            while proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass
                if proc.returncode is not None:
                    break
                if self.should_stop():
                    self.stopped = True
                    self.log("nuclei: stop requested - terminating engine.", "warn")
                    break
                if time.monotonic() - started > hard_cap:
                    self.timed_out = True
                    self.log(f"nuclei: hard time cap {hard_cap}s reached - terminating; partial results kept.", "warn")
                    break
        finally:
            if proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=10)
                except Exception:
                    try:
                        proc.kill()
                        await proc.wait()
                    except Exception:
                        pass
            for t in readers:
                t.cancel()
        if proc.returncode not in (0, None) and not (self.timed_out or self.stopped):
            self.log(f"nuclei exited with code {proc.returncode}: {' | '.join(err_tail[-3:])[:400]}", "warn")
        results: List[Dict[str, Any]] = []
        try:
            with open(out_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        results.append(json.loads(line))
                    except Exception:
                        continue
        except FileNotFoundError:
            pass
        return results

    async def run(self, target_url: str, hard_cap: Optional[int] = None) -> List[Dict[str, Any]]:
        """Run the curated, guard-filtered template set. Returns PENTRIX finding dicts (untriaged)."""
        NUCLEI_HOME.mkdir(parents=True, exist_ok=True)
        ok, why = available()
        if not ok:
            self.log(f"Deep mode: nuclei unavailable - {why}. Skipping template scan.", "warn")
            return []
        try:
            excl_file, n_excl, n_total = await asyncio.to_thread(build_guard_excludes, self.log)
        except Exception as e:
            self.log(f"Deep mode: could not build the nuclei guard list ({e}); refusing to run nuclei.", "error")
            return []
        dirs = _template_dirs()
        self.log(
            f"Deep mode: nuclei templates {templates_version()} · {n_total} candidate templates in "
            f"{len(dirs)} folders, {n_excl} excluded by the command guard, severities={NUCLEI_SEVERITY}, "
            f"excluded tags={NUCLEI_EXCLUDE_TAGS}, rate={NUCLEI_RATE_LIMIT} req/s, cap={int(hard_cap or NUCLEI_MAX_SECONDS)}s.",
            "info",
        )
        with tempfile.TemporaryDirectory(prefix="pentrix-nuclei-") as tmp:
            out_file = os.path.join(tmp, "results.jsonl")
            args = self._base_args(out_file) + ["-u", target_url]
            for d in dirs:
                args += ["-t", d]
            args += ["-et", str(excl_file), "-etags", NUCLEI_EXCLUDE_TAGS, "-severity", NUCLEI_SEVERITY]
            try:
                raw = await self._exec(args, out_file, int(hard_cap or NUCLEI_MAX_SECONDS))
            except FileNotFoundError:
                self.log("Deep mode: nuclei binary could not be executed.", "error")
                return []
            except Exception as e:
                self.log(f"Deep mode: nuclei failed ({e}). Continuing without template findings.", "error")
                return []
        self.ran = True
        findings: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str, str]] = set()
        for r in raw:
            k = result_key(r)
            if k in seen:
                continue
            seen.add(k)
            try:
                findings.append(to_finding(r))
            except Exception as e:
                self.log(f"nuclei: could not parse a result ({e})", "warn")
            if len(findings) >= NUCLEI_MAX_FINDINGS:
                self.log(f"nuclei: finding cap {NUCLEI_MAX_FINDINGS} reached; remaining results dropped.", "warn")
                break
        st = self.stats or {}
        self.log(
            f"Deep mode: nuclei finished - {len(findings)} findings · requests={st.get('requests', '?')} "
            f"errors={st.get('errors', '?')} duration={st.get('duration', '?')}.",
            "success",
        )
        return findings

    async def run_custom(self, targets: List[str], subdirs: List[str], severity: Optional[str], hard_cap: int,
                         label: str = "nuclei") -> List[Dict[str, Any]]:
        """Run a template subset (e.g. http/technologies, or the lighter extra-target set) against
        a list of already scope-checked targets. Returns RAW nuclei results. Same guard list,
        excluded tags, rate limit and no-OAST posture as the main run."""
        if not targets or hard_cap <= 10:
            return []
        ok, why = available()
        if not ok:
            self.log(f"{label}: nuclei unavailable - {why}.", "warn")
            return []
        try:
            excl_file, _, _ = await asyncio.to_thread(build_guard_excludes, self.log)
        except Exception as e:
            self.log(f"{label}: guard list unavailable ({e}); refusing to run.", "error")
            return []
        dirs = _template_dirs(subdirs)
        if not dirs:
            return []
        with tempfile.TemporaryDirectory(prefix="pentrix-nuclei-x-") as tmp:
            out_file = os.path.join(tmp, "results.jsonl")
            lst = os.path.join(tmp, "targets.txt")
            with open(lst, "w") as fh:
                fh.write("\n".join(targets) + "\n")
            args = self._base_args(out_file) + ["-l", lst]
            for d in dirs:
                args += ["-t", d]
            args += ["-et", str(excl_file), "-etags", NUCLEI_EXCLUDE_TAGS]
            if severity:
                args += ["-severity", severity]
            try:
                return await self._exec(args, out_file, hard_cap)
            except Exception as e:
                self.log(f"{label}: nuclei failed ({e}).", "warn")
                return []

    async def replay(self, target_url: Any, findings: Iterable[Dict[str, Any]]) -> Set[Tuple[str, str, str]]:
        """Verification gate for nuclei findings: re-execute ONLY the matched templates and
        return the set of (template-id, matched-at, matcher) keys that reproduced."""
        ids = sorted({(f.get("nuclei") or {}).get("template_id") for f in findings if f.get("nuclei")} - {None})
        if not ids or not available()[0]:
            return set()
        excl_file, _, _ = await asyncio.to_thread(build_guard_excludes, self.log)
        with tempfile.TemporaryDirectory(prefix="pentrix-nuclei-v-") as tmp:
            out_file = os.path.join(tmp, "replay.jsonl")
            targets = [target_url] if isinstance(target_url, str) else list(dict.fromkeys(target_url))
            lst = os.path.join(tmp, "targets.txt")
            with open(lst, "w") as fh:
                fh.write("\n".join(targets) + "\n")
            args = self._base_args(out_file) + ["-l", lst, "-id", ",".join(ids)]
            for d in _template_dirs(_guard_subdirs()):
                args += ["-t", d]
            args += ["-et", str(excl_file), "-etags", NUCLEI_EXCLUDE_TAGS]
            try:
                raw = await self._exec(args, out_file, min(600, NUCLEI_MAX_SECONDS))
            except Exception as e:
                self.log(f"nuclei replay failed: {e}", "warn")
                return set()
        return {result_key(r) for r in raw}


_INJECTION_CWES = {"CWE-79", "CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-74", "CWE-917", "CWE-1336", "CWE-611", "CWE-943"}
_ACCESS_CWES = {"CWE-22", "CWE-23", "CWE-284", "CWE-285", "CWE-639", "CWE-200", "CWE-552", "CWE-538", "CWE-601"}
_AUTH_CWES = {"CWE-287", "CWE-306", "CWE-798", "CWE-521", "CWE-307", "CWE-384"}


def owasp_for(f: Dict[str, Any]) -> str:
    cat = f.get("category") or ""
    cwe = (f.get("cwe") or "").upper()
    if cwe == "CWE-918":
        return "A10:2021 – Server-Side Request Forgery"
    if cwe in _INJECTION_CWES:
        return "A03:2021 – Injection"
    if cwe in _AUTH_CWES:
        return "A07:2021 – Identification and Authentication Failures"
    if cwe in _ACCESS_CWES:
        return "A01:2021 – Broken Access Control"
    if "TLS" in cat or cwe in {"CWE-326", "CWE-327", "CWE-295", "CWE-319"}:
        return "A02:2021 – Cryptographic Failures"
    if "CVE" in cat:
        return "A06:2021 – Vulnerable and Outdated Components"
    return "A05:2021 – Security Misconfiguration"
