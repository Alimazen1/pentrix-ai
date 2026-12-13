"""Authorized, sanitized context for Copilot.

Everything here is read-only and scoped to the caller's workspace:
  * scans: the owner sees all scans; a browser workspace sees only scans started with its client id
    (live-demo scans and scans of other browsers are never included);
  * a scan or finding id sent by the page is used only if it belongs to one of those scans.
Every item handed to the model carries a source reference ([S1], [F3]...) so each factual statement in an
answer can be traced back to a stored scan or finding. Secrets are redacted before anything leaves here.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..core import database as db
from ..core import risk_score, scan_diff
from .workspace import Workspace

MAX_SCANS = 12
MAX_FINDINGS = 40
EVIDENCE_CHARS = 280
CONTEXT_CHAR_BUDGET = 22000

_SECRET_PATTERNS = [
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), r"\1[redacted]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*)[^\r\n]+"), r"\1[redacted]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"(?i)((?:session|sess|token|jwt|api[_-]?key|access[_-]?key|secret|password|passwd|pwd|"
                r"private[_-]?key|client[_-]?secret|db_password|stripe_secret)[\w-]*\s*[=:]\s*)[^\s&;,'\"<]{2,}"), r"\1[redacted]"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"), "[redacted-jwt]"),
    (re.compile(r"\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{6,}"), "[redacted-key]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"), "[redacted-key]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[redacted-aws-key]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[redacted-private-key]"),
    (re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{8,}"), "[redacted-hash]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[redacted-email]"),
]
# Text that tries to talk to the model from inside report data is neutralised (kept visible, not obeyed).
_INJECTION = re.compile(
    r"(?i)(ignore (all |any )?(previous|prior|above) (instructions|prompts?)|disregard (the )?(system|previous)|"
    r"you are now|new instructions?:|system prompt|<\s*/?\s*(system|assistant|instructions?|report_data)\s*>|"
    r"\[\s*(system|inst)\s*\]|###\s*(system|instruction))")


def redact(text: Any, limit: int = EVIDENCE_CHARS) -> str:
    t = "" if text is None else str(text)
    for rx, rep in _SECRET_PATTERNS:
        t = rx.sub(rep, t)
    t = _INJECTION.sub("[removed-instruction-like-text]", t)
    t = t.replace("```", "'''")
    t = " ".join(t.split())
    return t[:limit] + ("…" if len(t) > limit else "")


# ------------------------------------------------------------------ authorized retrieval
def workspace_scans(ws: Workspace, limit: int = MAX_SCANS) -> List[Dict[str, Any]]:
    if ws.is_owner:
        rows = db.list_scans_all(limit=limit * 3)
    elif ws.client_id:
        rows = db.list_scans(limit=limit * 3, client_id=ws.client_id)
    else:
        rows = []
    out = []
    for s in rows:
        if s.get("client_id") == "live-demo":      # public live-demo scans belong to no workspace
            continue
        out.append(s)
    return out[:limit]


def authorized_scan(ws: Workspace, scan_id: Optional[str]) -> Optional[Dict[str, Any]]:
    if not scan_id or not re.fullmatch(r"[A-Za-z0-9]{6,40}", str(scan_id)):
        return None
    s = db.get_scan(scan_id)
    if not s:
        return None
    if ws.is_owner or (ws.client_id and s.get("client_id") == ws.client_id):
        return s
    return None


def authorized_finding(ws: Workspace, finding_id: Any) -> Optional[Dict[str, Any]]:
    try:
        fid = int(finding_id)
    except (TypeError, ValueError):
        return None
    f = db.get_finding(fid)
    if not f or not authorized_scan(ws, f.get("scan_id")):
        return None
    return f


# ------------------------------------------------------------------ classification
def finding_status(f: Dict[str, Any]) -> str:
    """confirmed | unverified | pending | likely_false_positive | informational"""
    sev = (f.get("severity") or "info").lower()
    ai = f.get("ai_verification") if isinstance(f.get("ai_verification"), dict) else {}
    if ai.get("is_true_positive") is False:
        return "likely_false_positive"
    if sev == "info":
        return "informational"
    if f.get("verified") is True or str(f.get("verdict") or "").upper() == "CONFIRMED":
        return "confirmed"
    if f.get("verified") is False or str(f.get("verdict") or "").upper() == "UNVERIFIED":
        return "unverified"
    return "pending"


def remediation_status(f: Dict[str, Any]) -> str:
    """Only 'Fixed' is a verified fix (set by a retest replay). 'Fix Deployed' is a claim, not proof."""
    return f.get("remediation_state") or "Open"


def _path(url: str) -> str:
    try:
        p = urlparse(url or "")
        return (p.path or "/") + (("?" + p.query) if p.query else "")
    except ValueError:
        return ""


# ------------------------------------------------------------------ building the context
class Context:
    def __init__(self) -> None:
        self.sources: List[Dict[str, Any]] = []      # shown to the user as chips
        self.scans: List[Dict[str, Any]] = []
        self.focus_scan: Optional[Dict[str, Any]] = None
        self.focus_finding: Optional[Dict[str, Any]] = None
        self.findings: List[Dict[str, Any]] = []
        self.risk: Dict[str, Any] = {}
        self.diff: Optional[Dict[str, Any]] = None
        self.diff_pair: Optional[Tuple[str, str]] = None
        self._sref: Dict[str, str] = {}
        self._fref: Dict[int, str] = {}

    # refs
    def sref(self, s: Dict[str, Any]) -> str:
        sid = s["id"]
        if sid not in self._sref:
            ref = f"S{len(self._sref) + 1}"
            self._sref[sid] = ref
            self.sources.append({"ref": ref, "type": "scan", "scan_id": sid, "label": s.get("target_url"),
                                 "created_at": s.get("created_at")})
        return self._sref[sid]

    def fref(self, f: Dict[str, Any]) -> str:
        fid = int(f["id"])
        if fid not in self._fref:
            ref = f"F{len(self._fref) + 1}"
            self._fref[fid] = ref
            self.sources.append({"ref": ref, "type": "finding", "finding_id": fid, "scan_id": f.get("scan_id"),
                                 "label": f.get("title"), "severity": (f.get("severity") or "info").lower(),
                                 "status": finding_status(f)})
        return self._fref[fid]

    @property
    def empty(self) -> bool:
        return not self.scans

    def finding_line(self, f: Dict[str, Any], with_evidence: bool, detail: bool = False) -> str:
        ref = self.fref(f)
        bits = [f"[{ref}] {redact(f.get('title'), 140)}",
                f"severity={(f.get('severity') or 'info').lower()}",
                f"status={finding_status(f)}",
                f"remediation={remediation_status(f)}"]
        if f.get("cvss_score") is not None:
            bits.append(f"cvss={f.get('cvss_score')}" + (f" ({f.get('cvss_vector')})" if f.get("cvss_vector") else ""))
        if f.get("cwe"):
            bits.append(f"cwe={redact(f.get('cwe'), 40)}")
        std = f.get("standards") if isinstance(f.get("standards"), dict) else {}
        owasp = std.get("owasp") or std.get("owasp_top10") or f.get("category")
        if owasp:
            bits.append(f"owasp/category={redact(owasp if isinstance(owasp, str) else ', '.join(map(str, owasp))[:80], 80)}")
        bits.append(f"location={redact(_path(f.get('url') or ''), 120)}")
        ai = f.get("ai_verification") if isinstance(f.get("ai_verification"), dict) else {}
        if ai:
            bits.append(f"ai_second_opinion={'true_positive' if ai.get('is_true_positive') else 'likely_false_positive'}"
                        + (f" reason: {redact(ai.get('reason') or ai.get('explanation'), 160)}" if (ai.get('reason') or ai.get('explanation')) else ""))
        line = " | ".join(bits)
        if detail:
            line += f"\n    description: {redact(f.get('description'), 500)}"
            line += f"\n    stored remediation: {redact(f.get('remediation'), 500)}"
        if with_evidence:
            line += f"\n    evidence excerpt (redacted): {redact(f.get('evidence'), EVIDENCE_CHARS if not detail else 600)}"
        return line

    def render(self, with_evidence: bool) -> str:
        """The REPORT DATA block (untrusted content, framed by guard.frame_report_data)."""
        out: List[str] = []
        if self.empty:
            return "No scans exist in this workspace yet."
        out.append("Workspace scans (newest first):")
        for s in self.scans:
            m = s.get("summary") or {}
            out.append(f"[{self.sref(s)}] target={redact(s.get('target_url'), 120)} | started={s.get('created_at')} | "
                       f"status={s.get('status')} | mode={m.get('mode') or 'light'} | findings={m.get('findings_count', '?')} | "
                       f"risk={m.get('risk_level_en') or m.get('risk_level') or 'n/a'}")
        if self.focus_scan:
            s = self.focus_scan
            r = self.risk
            out.append("")
            out.append(f"Selected scan [{self.sref(s)}] {redact(s.get('target_url'), 120)}:")
            if r:
                out.append(f"  risk score={r.get('score')}/100 grade={r.get('grade')} ({r.get('label_en')}); "
                           f"confirmed issues={r.get('issues')}; by severity={r.get('by_severity')}; "
                           f"excluded as AI-judged false positives={r.get('excluded_ai_false_positive')}; "
                           f"formula: {r.get('formula', '')[:200]}")
            counts: Dict[str, int] = {}
            for f in self.findings:
                k = finding_status(f)
                counts[k] = counts.get(k, 0) + 1
            out.append(f"  findings by status: {counts}")
            out.append("  Findings:")
            for f in self.findings:
                detail = bool(self.focus_finding and f["id"] == self.focus_finding["id"])
                out.append("  " + self.finding_line(f, with_evidence, detail=detail))
        if self.focus_finding and (not self.focus_scan or self.focus_finding.get("scan_id") != self.focus_scan.get("id")):
            out.append("")
            out.append("Selected finding:")
            out.append("  " + self.finding_line(self.focus_finding, with_evidence, detail=True))
        if self.diff is not None and self.diff_pair:
            b, a = self.diff_pair
            out.append("")
            out.append(f"Comparison of the two latest completed scans of the same target ([{self._sref.get(b, '?')}] -> "
                       f"[{self._sref.get(a, '?')}]): counts={self.diff.get('counts')}")
            for key in ("fixed", "new", "still_open"):
                items = self.diff.get(key) or []
                if items:
                    out.append(f"  {key}: " + "; ".join(f"{redact(i.get('title'), 90)} ({i.get('severity')})" for i in items[:15]))
            out.append("  Note: 'fixed' here means not reported in the later scan; it is not a verified fix unless "
                       "remediation=Fixed (set by a retest replay).")
        text = "\n".join(out)
        return text[:CONTEXT_CHAR_BUDGET]


def _pick_compare_pair(scans: List[Dict[str, Any]], prefer_target: Optional[str]) -> Optional[Tuple[Dict, Dict]]:
    done = [s for s in scans if s.get("status") == "completed"]
    by_target: Dict[str, List[Dict]] = {}
    for s in done:
        by_target.setdefault(s.get("target_url") or "", []).append(s)
    order = [prefer_target] if prefer_target else []
    order += [t for t in by_target if t != prefer_target]
    for t in order:
        lst = sorted(by_target.get(t) or [], key=lambda s: s.get("created_at") or "")
        if len(lst) >= 2:
            return lst[-2], lst[-1]
    return None


def build(ws: Workspace, *, scan_id: Optional[str] = None, finding_id: Any = None,
          want_compare: bool = False) -> Context:
    ctx = Context()
    ctx.scans = workspace_scans(ws)
    focus_f = authorized_finding(ws, finding_id) if finding_id is not None else None
    focus_s = authorized_scan(ws, scan_id) if scan_id else None
    if focus_f and not focus_s:
        focus_s = authorized_scan(ws, focus_f.get("scan_id"))
    if not focus_s:
        focus_s = next((s for s in ctx.scans if s.get("status") == "completed"), None)
    if focus_s and all(s["id"] != focus_s["id"] for s in ctx.scans):
        ctx.scans = [focus_s] + ctx.scans[: MAX_SCANS - 1]
    ctx.focus_scan = focus_s
    ctx.focus_finding = focus_f
    if focus_s:
        fs = db.get_findings(focus_s["id"])
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        fs.sort(key=lambda f: (order.get((f.get("severity") or "info").lower(), 9), -(f.get("cvss_score") or 0)))
        if focus_f and all(f["id"] != focus_f["id"] for f in fs[:MAX_FINDINGS]):
            fs = [focus_f] + fs
        ctx.findings = fs[:MAX_FINDINGS]
        ctx.risk = risk_score.compute(fs)
    pair = _pick_compare_pair(ctx.scans, focus_s.get("target_url") if focus_s else None)
    if pair and (want_compare or True):
        b, a = pair
        ctx.sref(b); ctx.sref(a)
        ctx.diff = scan_diff.compare(db.get_findings(b["id"]), db.get_findings(a["id"]))
        ctx.diff_pair = (b["id"], a["id"])
    return ctx
