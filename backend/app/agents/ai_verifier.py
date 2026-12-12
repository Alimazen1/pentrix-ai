"""
PENTRIX AI - AIVerifierAgent  (Phase 1: AI second-opinion verification + safe PoC generation)

Strictly ADDITIVE on top of the live-replay verification gate:
  * runs ONLY on CONFIRMED + important findings (pdf_report.filter_confirmed_important - the single
    source of truth; version-only CVEs, recon noise and trivial public files are skipped),
  * duplicates (same title, many assets) are grouped so one representative is sent per group,
  * every LLM call goes through core.llm (purpose="verify" / "poc") -> no key, no credit, 401/402/429,
    timeouts, garbage replies simply leave the finding exactly as it was, with ai_status="unavailable",
  * it never changes the replay verdict, severity or CVSS - the AI opinion is an annotation,
  * PoCs are DEMONSTRATION-ONLY: a deterministic safety filter rejects anything that writes, deletes,
    uploads, chains shell commands, leaves the finding's host, or carries destructive / exfiltration /
    DoS payloads. Rejected PoCs are dropped (status "rejected_unsafe"), never shown.
  * only redacted, non-secret facts are sent: no credentials, cookies, auth headers or session tokens.

Per-finding output (stored in case_file["ai"] and surfaced at the top level of the finding):
  ai_verification = {is_true_positive, confidence (0..1), confidence_label, reasoning_en, reasoning_ar, model}
  poc             = {label, steps_en[], steps_ar[], curl, expected_en, expected_ar, safety, model}
  ai_status       = "ok" | "unavailable" | "rejected_unsafe" ; ai_reason = llm reason / filter reason
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus, urlparse

from ..core import llm
from .pdf_report import filter_confirmed_important, _group_key

LogFn = Callable[[str, str], None]

POC_BATCH = 6  # max true-positive groups per PoC call (token / reliability bound)
POC_LABEL_EN = "Authorized testing only - demonstration PoC, non-destructive"
POC_LABEL_AR = "للاختبار المصرّح به فقط - إثبات مفهوم توضيحي غير مدمّر"

_SECRET_PATTERNS = [
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)([^\s;,'\"]+=)?[^\s;,'\"]+"), r"\1[redacted]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic|token)?\s*[^\s'\",]+"), r"\1[redacted]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"(?i)((?:session|sess|token|jwt|api[_-]?key|password|passwd|pwd|secret)[\w-]*\s*[=:]\s*)[^\s&;,'\"]{3,}"), r"\1[redacted]"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"), "[redacted-jwt]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"), "[redacted]"),
]


def _redact(text: Any, limit: int = 400) -> str:
    t = "" if text is None else str(text)
    for rx, rep in _SECRET_PATTERNS:
        t = rx.sub(rep, t)
    return t[:limit]


# ------------------------------------------------------------------ PoC safety filter
_FORBIDDEN_CURL_FLAGS = {
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json", "-F", "--form",
    "--form-string", "-T", "--upload-file", "-O", "--remote-name", "--remote-name-all", "-K", "--config",
    "-u", "--user", "-b", "--cookie", "-c", "--cookie-jar", "--proxy", "-x", "--socks5", "--unix-socket",
    "-Z", "--parallel", "--retry", "--rate", "--limit-rate", "-:", "--next", "--libcurl", "-K",
}
_ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
_SUBST = re.compile(r"`|\$\(|\$\{|[\n\r]")
_DANGEROUS_PAYLOAD = re.compile(
    r"(?i)\b(drop|truncate|delete\s+from|insert\s+into|update\s+\w+\s+set|alter\s+table|create\s+table|"
    r"grant|revoke|shutdown|xp_cmdshell|sp_configure|into\s+(out|dump)file|load_file|"
    r"sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep|dbms_lock|"
    r"rm\s+-|mkfs|wget\s|nc\s+-|netcat|/etc/shadow|\.ssh/|"
    r"document\.cookie|localstorage|fetch\s*\(|xmlhttprequest|navigator\.sendbeacon|new\s+image)\b"
    r"|union[\s/*+%20]+(all[\s/*+%20]+)?select.*\b(password|passwd|pwd|credit|ssn|token|secret)\b"
)


def _poc_safe(curl: str, finding_url: str) -> Tuple[bool, str]:
    """Deterministic guard for AI-written PoC commands. Returns (ok, reason)."""
    c = (curl or "").strip()
    if not c:
        return True, "no command"
    if len(c) > 1200:
        return False, "command too long"
    c = c.replace("\\\n", " ")
    if _SUBST.search(c):
        return False, "command substitution / multi-line not allowed"
    if _DANGEROUS_PAYLOAD.search(c) or _DANGEROUS_PAYLOAD.search(unquote_plus(unquote_plus(c))):
        return False, "destructive, DoS or exfiltration payload"
    try:
        lx = shlex.shlex(c, posix=True, punctuation_chars=True)
        lx.whitespace_split = True
        toks = list(lx)
        argv = shlex.split(c)
    except ValueError:
        return False, "unparseable command"
    if any(t and set(t) <= set("|;&<>()") for t in toks):   # UNQUOTED operators only
        return False, "shell chaining / redirection not allowed"
    if not argv or argv[0] != "curl":
        return False, "only a single curl command is allowed"
    method = "GET"
    urls: List[str] = []
    i = 1
    while i < len(argv):
        a = argv[i]
        flag = a.split("=", 1)[0]
        if flag in _FORBIDDEN_CURL_FLAGS:
            return False, f"flag {flag} not allowed"
        if flag in ("-X", "--request"):
            val = a.split("=", 1)[1] if "=" in a else (argv[i + 1] if i + 1 < len(argv) else "")
            method = val.upper()
            i += 1 if "=" in a else 2
            continue
        if a.startswith("-X") and len(a) > 2:
            method = a[2:].upper()
        elif flag in ("-o", "--output"):
            val = a.split("=", 1)[1] if "=" in a else (argv[i + 1] if i + 1 < len(argv) else "")
            if val != "/dev/null":
                return False, "writing files is not allowed"
            i += 1 if "=" in a else 2
            continue
        elif flag in ("-H", "--header", "-A", "--user-agent", "-e", "--referer", "-w", "--write-out",
                      "--max-time", "-m", "--connect-timeout", "--url"):
            if flag == "--url":
                urls.append(a.split("=", 1)[1] if "=" in a else (argv[i + 1] if i + 1 < len(argv) else ""))
            elif flag in ("-H", "--header"):
                hv = (a.split("=", 1)[1] if "=" in a else (argv[i + 1] if i + 1 < len(argv) else "")).lower()
                if hv.startswith(("cookie", "authorization", "x-api-key", "proxy-authorization")):
                    return False, "credential headers not allowed"
            i += 1 if "=" in a else 2
            continue
        elif not a.startswith("-"):
            urls.append(a)
        i += 1
    if method not in _ALLOWED_METHODS:
        return False, f"method {method} not allowed (read-only GET/HEAD/OPTIONS)"
    if not urls:
        return False, "no target URL"
    want = (urlparse(finding_url or "").hostname or "").lower()
    for u in urls:
        p = urlparse(u)
        if p.scheme not in ("http", "https"):
            return False, "only http(s) URLs allowed"
        if want and (p.hostname or "").lower() != want:
            return False, "PoC leaves the finding's host (out of scope)"
    return True, "passed safety filter (read-only, single in-scope request)"


def _conf(v: Any) -> Tuple[float, str]:
    try:
        if isinstance(v, str) and v.strip().lower() in ("high", "medium", "low"):
            x = {"high": 0.9, "medium": 0.6, "low": 0.3}[v.strip().lower()]
        else:
            x = float(v)
            if x > 1:
                x = x / 100.0
    except (TypeError, ValueError):
        x = 0.5
    x = max(0.0, min(1.0, x))
    return round(x, 2), ("high" if x >= 0.8 else "medium" if x >= 0.5 else "low")


def _strs(v: Any, n: int = 8, limit: int = 400) -> List[str]:
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list):
        return []
    return [str(x).strip()[:limit] for x in v if str(x).strip()][:n]


class AIVerifierAgent:
    name = "AIVerifierAgent"

    def __init__(self, log: Optional[LogFn] = None, max_items: int = 8):
        self.log = log or (lambda msg, level="info": None)
        self.max_items = max_items
        self.usage = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    # ------------------------------------------------------------- selection
    def select(self, findings: List[Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any], List[Dict[str, Any]]]]:
        """[(ref, representative, members)] for confirmed-important findings, one per title group."""
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for f in filter_confirmed_important(findings):
            groups.setdefault(_group_key(f.get("title") or "") + "|" + str(f.get("check_id") or ""), []).append(f)
        out = []
        for i, (_, members) in enumerate(list(groups.items())[: self.max_items], 1):
            out.append((f"F{i}", members[0], members))
        return out

    @staticmethod
    def _facts(ref: str, f: Dict[str, Any], members: List[Dict[str, Any]]) -> Dict[str, Any]:
        cf = f.get("case_file") or {}
        probe = cf.get("probe") or {}
        replay = cf.get("replay") or {}
        return {
            "id": ref,
            "title": _redact(f.get("title"), 200),
            "severity": f.get("severity"), "cvss": f.get("cvss_score"), "cwe": f.get("cwe"),
            "check_type": f.get("check_type") or cf.get("check_type"), "check_id": f.get("check_id") or cf.get("check_id"),
            "url": _redact(f.get("url"), 300),
            "other_assets": len(members) - 1,
            "description": _redact(f.get("description"), 400),
            "evidence": _redact(f.get("evidence"), 400),
            "probe": {"method": probe.get("method", "GET"), "url": _redact(probe.get("url"), 300),
                      "assertion": _redact(probe.get("assertion"), 300)},
            "live_replay": {"executed": replay.get("executed"), "matched": replay.get("matched"),
                            "status": replay.get("status"), "excerpt": _redact(replay.get("excerpt"), 300)},
            "gate_verdict": (cf.get("gate") or {}).get("verdict") or f.get("verdict"),
        }

    def _track(self, res: llm.LLMResult) -> None:
        self.usage["calls"] += 1
        for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
            try:
                self.usage[k] += int((res.usage or {}).get(k) or 0)
            except (TypeError, ValueError):
                pass

    # ------------------------------------------------------------- LLM calls
    async def _verify(self, facts: List[Dict[str, Any]]) -> llm.LLMResult:
        system = (
            "You are a senior penetration tester doing quality control on automated scanner findings. "
            "Each finding was ALREADY reproduced by a live re-execution of the probe. Using ONLY the data given, "
            "judge whether it is a genuine security issue (true positive) or a scanner false positive / "
            "non-issue, and explain briefly why. "
            "Verdict rule: judge CORRECTNESS, not severity. A finding that is technically valid/correct but "
            "low severity or defense-in-depth (e.g. a missing security header such as X-Frame-Options or "
            "Content-Security-Policy) is a TRUE POSITIVE (is_true_positive=true); low severity belongs in the "
            "severity, never a reason to discard the finding. Reserve is_true_positive=false only for findings that "
            "are actually wrong, spurious, or not an issue in context (e.g. a planted tutorial/demo page that is "
            "not sensitive data). Never invent data. Reply with JSON only: "
            "{\"results\":[{\"id\":\"F1\",\"is_true_positive\":true,\"confidence\":0.0-1.0,"
            "\"reasoning_en\":\"<=3 sentences\",\"reasoning_ar\":\"the same reasoning in professional Arabic\"}]} "
            "with one entry per input id."
        )
        res = await llm.chat_json(
            [{"role": "system", "content": system},
             {"role": "user", "content": "Findings:\n" + json.dumps(facts, ensure_ascii=False)}],
            purpose="verify", max_tokens=1800, validate=lambda d: isinstance(d, dict) and isinstance(d.get("results"), list),
        )
        self._track(res)
        return res

    async def _poc(self, facts: List[Dict[str, Any]]) -> llm.LLMResult:
        system = (
            "You write SAFE, NON-DESTRUCTIVE proof-of-concept demonstrations for an AUTHORIZED penetration test "
            "report. For each finding give the minimal steps a tester runs to SHOW the issue exists - observation "
            "only. Hard rules: a single read-only `curl` command (GET/HEAD/OPTIONS only) against the finding's own "
            "URL/host; no request bodies, uploads, file writes, cookies or credentials; no shell pipes or chaining; "
            "no destructive, data-modifying, exfiltration, brute-force or denial-of-service payloads (no DROP/DELETE/"
            "UPDATE/INSERT, no sleep/benchmark, no cookie theft, no data dumping). For reflected XSS use a harmless "
            "marker such as <b>pentrix-poc</b> or alert(1). For SQL injection only show an error/boolean "
            "difference. If no safe command exists, leave curl empty and describe manual observation steps. "
            "Reply with JSON only: {\"results\":[{\"id\":\"F1\",\"steps_en\":[\"...\"],\"steps_ar\":[\"...\"],"
            "\"curl\":\"curl -sk -i 'https://...'\",\"expected_en\":\"what the tester should observe\","
            "\"expected_ar\":\"the same in Arabic\"}]}."
        )
        res = await llm.chat_json(
            [{"role": "system", "content": system},
             {"role": "user", "content": "Confirmed true-positive findings:\n" + json.dumps(facts, ensure_ascii=False)}],
            purpose="poc", max_tokens=2400, validate=lambda d: isinstance(d, dict) and isinstance(d.get("results"), list),
        )
        self._track(res)
        return res

    # ------------------------------------------------------------- entry point
    async def run(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Annotate findings in place. Never raises. Returns a summary block for the scan."""
        summary: Dict[str, Any] = {"eligible": 0, "groups": 0, "verified_tp": 0, "false_positive": 0,
                                   "poc_generated": 0, "poc_rejected": 0, "ai_status": "unavailable",
                                   "ai_reason": "no_key", "model": None, "usage": self.usage}
        try:
            sel = self.select(findings)
            summary["groups"] = len(sel)
            summary["eligible"] = sum(len(m) for _, _, m in sel)
            if not sel:
                summary.update(ai_status="skipped", ai_reason="no_confirmed_important_findings")
                return summary
            if not llm.llm_configured():
                for _, _, members in sel:
                    for f in members:
                        self._apply(f, None, None, "unavailable", "no_key")
                summary.update(llm.ai_fields(None))
                return summary
            facts = [self._facts(ref, rep, members) for ref, rep, members in sel]
            self.log(f"AI verification: second opinion on {len(sel)} confirmed finding group(s) "
                     f"({summary['eligible']} findings)...", "info")
            vres = await self._verify(facts)
            summary["model"] = vres.model or None
            if not vres.ok:
                self.log(f"AI verification unavailable ({vres.reason}); findings kept as confirmed by live replay.", "warn")
                for _, _, members in sel:
                    for f in members:
                        self._apply(f, None, None, "unavailable", vres.reason)
                summary.update(llm.ai_fields(vres))
                return summary
            verdicts = {str(r.get("id")): r for r in vres.data["results"] if isinstance(r, dict)}
            tp_refs = []
            ver_by_ref: Dict[str, Dict[str, Any]] = {}
            for ref, rep, members in sel:
                r = verdicts.get(ref)
                if not r:
                    continue
                conf, label = _conf(r.get("confidence"))
                tp = bool(r.get("is_true_positive"))
                ver_by_ref[ref] = {
                    "is_true_positive": tp, "confidence": conf, "confidence_label": label,
                    "reasoning_en": str(r.get("reasoning_en") or "").strip()[:800],
                    "reasoning_ar": str(r.get("reasoning_ar") or "").strip()[:800],
                    "model": vres.model, "representative_url": rep.get("url"),
                }
                if tp:
                    tp_refs.append(ref)
                    summary["verified_tp"] += 1
                else:
                    summary["false_positive"] += 1

            if not ver_by_ref:
                for _, _, members in sel:
                    for f in members:
                        self._apply(f, None, None, "unavailable", "bad_response")
                summary.update(ai_status="unavailable", ai_reason="bad_response")
                return summary
            poc_by_ref: Dict[str, Any] = {}
            poc_reason = "ok"
            if tp_refs:
                self.log(f"AI PoC: generating demonstration-only PoCs for {len(tp_refs)} true-positive group(s)...", "info")
                # Batched (<= POC_BATCH groups per call) so one oversized / failed reply never loses every PoC.
                tp_facts = [x for x in facts if x["id"] in tp_refs]
                batches = [tp_facts[i:i + POC_BATCH] for i in range(0, len(tp_facts), POC_BATCH)]
                failed = 0
                for chunk in batches:
                    pres = await self._poc(chunk)
                    if pres.ok:
                        for r in pres.data["results"]:
                            if isinstance(r, dict) and str(r.get("id")) in tp_refs:
                                poc_by_ref[str(r.get("id"))] = r
                    else:
                        failed += 1
                        poc_reason = pres.reason
                if failed == len(batches):
                    self.log(f"AI PoC unavailable ({poc_reason}); verification kept, no PoC attached.", "warn")
                elif failed:
                    self.log(f"AI PoC: {failed}/{len(batches)} batch(es) unavailable ({poc_reason}); other PoCs kept.", "warn")

            for ref, rep, members in sel:
                ver = ver_by_ref.get(ref)
                poc, status, reason = None, ("ok" if ver else "unavailable"), ("ok" if ver else "bad_response")
                raw = poc_by_ref.get(ref)
                if ver and ver["is_true_positive"]:
                    if raw:
                        curl = str(raw.get("curl") or "").strip()
                        ok, why = _poc_safe(curl, rep.get("url") or "")
                        if ok:
                            poc = {
                                "label": POC_LABEL_EN, "label_ar": POC_LABEL_AR,
                                "steps_en": _strs(raw.get("steps_en")), "steps_ar": _strs(raw.get("steps_ar")),
                                "curl": curl, "expected_en": str(raw.get("expected_en") or "").strip()[:600],
                                "expected_ar": str(raw.get("expected_ar") or "").strip()[:600],
                                "safety": why, "model": vres.model, "representative_url": rep.get("url"),
                            }
                            summary["poc_generated"] += 1
                        else:
                            status, reason = "rejected_unsafe", why
                            summary["poc_rejected"] += 1
                            self.log(f"AI PoC for '{rep.get('title')}' rejected by the safety filter: {why}", "warn")
                    elif poc_reason != "ok":
                        reason = f"poc_{poc_reason}"
                for f in members:
                    self._apply(f, ver, poc, status, reason)
            summary.update(ai_status="ok", ai_reason="ok")
            self.log(f"AI verification done: {summary['verified_tp']} true positive, {summary['false_positive']} "
                     f"likely false positive, {summary['poc_generated']} PoC(s) "
                     f"({self.usage['total_tokens']} tokens, {self.usage['calls']} call(s)).", "success")
            return summary
        except Exception as e:  # noqa: BLE001 - AI must never break a scan
            self.log(f"AI verification skipped ({type(e).__name__}); findings unchanged.", "warn")
            summary.update(ai_status="unavailable", ai_reason="error")
            return summary

    @staticmethod
    def _apply(f: Dict[str, Any], ver: Optional[Dict[str, Any]], poc: Optional[Dict[str, Any]],
               status: str, reason: str) -> None:
        block = {"ai_verification": ver, "poc": poc, "ai_status": status, "ai_reason": reason}
        f.update(block)
        cf = f.get("case_file")
        if isinstance(cf, dict):
            cf["ai"] = block
