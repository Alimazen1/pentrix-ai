"""
PENTRIX AI - AIRemediationAgent  (Phase 2: AI auto-fix / remediation guidance)

Strictly ADDITIVE, mirroring Phase 1 (ai_verifier):
  * same eligibility: pdf_report.filter_confirmed_important + title grouping (AIVerifierAgent.select),
    capped by PENTRIX_AI_REMEDIATION_MAX; groups the Phase-1 AI already judged a likely false positive
    are skipped (no tokens spent fixing a non-issue),
  * ONE batched call per scan through core.llm.chat_json(purpose="remediation") -> no key / no credit /
    401/402/429 / timeout / bad JSON just leave the finding as-is (ai_remediation_status="unavailable"),
  * never touches verdict, severity, CVSS or the existing static ``remediation`` / ``ready_fix`` fields
    (those stay the fallback); the AI guidance lives in a separate ``ai_remediation`` object,
  * only redacted facts are sent (same redaction as Phase 1: no cookies, auth headers, tokens, JWTs).

Per-finding output (case_file["ai_remediation"], surfaced at the top level):
  ai_remediation = {label, label_ar, root_cause_en, root_cause_ar, steps_en[], steps_ar[],
                    example: {kind, title, code}, references[], effort, priority, model}
  ai_remediation_status = "ok" | "unavailable" | "skipped" ; ai_remediation_reason = llm reason / why
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional

from ..core import llm
from .ai_verifier import AIVerifierAgent, _redact, _strs

LogFn = Callable[[str, str], None]

LABEL_EN = "AI-generated remediation - review before applying"
LABEL_AR = "معالجة مولّدة بالذكاء الاصطناعي - راجِعها قبل التطبيق"
_EFFORT = {"low", "medium", "high"}
_PRIORITY = {"p1", "p2", "p3", "p4"}
_REF_OK = re.compile(r"^(CWE-\d+|OWASP|A\d{2}:20\d\d|https?://[^\s]+|RFC ?\d+|NIST|CIS|ASVS|MDN)", re.I)
_CODE_SECRET = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*['\"]?(?!<|\$|\{|your|changeme|example|placeholder|\*)[A-Za-z0-9_\-]{6,}")


def _norm_effort(v: Any) -> str:
    s = str(v or "").strip().lower()
    return s if s in _EFFORT else "medium"


def _norm_priority(v: Any, severity: str) -> str:
    s = str(v or "").strip().lower().replace(" ", "")
    if s in _PRIORITY:
        return s.upper()
    return {"critical": "P1", "high": "P1", "medium": "P2", "low": "P3"}.get((severity or "").lower(), "P4")


def _example(v: Any) -> Optional[Dict[str, str]]:
    if isinstance(v, str):
        v = {"code": v}
    if not isinstance(v, dict):
        return None
    code = str(v.get("code") or "").strip()
    if not code:
        return None
    code = _CODE_SECRET.sub(lambda m: m.group(1) + "=<redacted>", code)[:1500]
    return {"kind": str(v.get("kind") or v.get("language") or "config").strip()[:30],
            "title": str(v.get("title") or "").strip()[:120], "code": code}


REM_BATCH = 6  # max finding groups per remediation call


class AIRemediationAgent:
    name = "AIRemediationAgent"

    def __init__(self, log: Optional[LogFn] = None, max_items: int = 8):
        self.log = log or (lambda msg, level="info": None)
        self.max_items = max_items
        self.usage = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    def _facts(self, ref: str, rep: Dict[str, Any], members: List[Dict[str, Any]],
               recon: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        base = AIVerifierAgent._facts(ref, rep, members)
        base.pop("live_replay", None)
        base["existing_static_fix"] = _redact(rep.get("remediation"), 300)
        if recon:
            base["stack"] = {k: _redact(recon.get(k), 120) for k in ("server", "powered_by") if recon.get(k)}
            if recon.get("technologies"):
                base["stack"]["technologies"] = [_redact(t, 60) for t in (recon.get("technologies") or [])[:8]]
        return base

    async def _call(self, facts: List[Dict[str, Any]]) -> llm.LLMResult:
        system = (
            "You are a senior application-security engineer writing REMEDIATION guidance for an authorized "
            "penetration-test report. For each finding explain how to fix THIS specific issue on THIS stack "
            "(use the evidence, URL, check type and detected server/technologies) - not generic boilerplate. "
            "Give: the root cause; numbered fix steps; ONE concrete example (the exact header / server config "
            "directive / cookie flag / code snippet, e.g. an nginx/Apache/Tomcat/Java/JSP directive, a "
            "parameterized query for SQLi, context-aware output encoding for XSS); references (CWE id, OWASP "
            "Top 10 / ASVS / cheat-sheet names or official URLs only); effort (low|medium|high) and priority "
            "(P1 fix now .. P4 backlog). Never include real secrets or exploit payloads. Arabic fields must be "
            "professional, fluent Arabic security writing (keep code, header names and identifiers in English). "
            "Reply with JSON only: {\"results\":[{\"id\":\"F1\",\"root_cause_en\":\"...\",\"root_cause_ar\":\"...\","
            "\"steps_en\":[\"...\"],\"steps_ar\":[\"...\"],\"example\":{\"kind\":\"nginx|apache|tomcat|java|"
            "html|http-header|...\",\"title\":\"...\",\"code\":\"...\"},\"references\":[\"CWE-79\",\"OWASP A03:2021\"],"
            "\"effort\":\"low\",\"priority\":\"P2\"}]} with one entry per input id."
        )
        res = await llm.chat_json(
            [{"role": "system", "content": system},
             {"role": "user", "content": "Confirmed findings:\n" + json.dumps(facts, ensure_ascii=False)}],
            purpose="remediation", max_tokens=6000,
            validate=lambda d: isinstance(d, dict) and isinstance(d.get("results"), list),
        )
        self.usage["calls"] += 1
        for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
            try:
                self.usage[k] += int((res.usage or {}).get(k) or 0)
            except (TypeError, ValueError):
                pass
        return res

    async def run(self, findings: List[Dict[str, Any]], recon: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Annotate findings in place. Never raises. Returns the scan-level summary block."""
        summary: Dict[str, Any] = {"eligible": 0, "groups": 0, "generated": 0, "skipped_false_positive": 0,
                                   "ai_status": "unavailable", "ai_reason": "no_key", "model": None,
                                   "usage": self.usage}
        try:
            sel = AIVerifierAgent(max_items=self.max_items).select(findings)
            todo = []
            for ref, rep, members in sel:
                ver = rep.get("ai_verification") or {}
                if ver and ver.get("is_true_positive") is False:
                    summary["skipped_false_positive"] += 1
                    for f in members:
                        self._apply(f, None, "skipped", "ai_false_positive")
                    continue
                todo.append((ref, rep, members))
            summary["groups"] = len(todo)
            summary["eligible"] = sum(len(m) for _, _, m in todo)
            if not todo:
                summary.update(ai_status="skipped", ai_reason="no_confirmed_important_findings")
                return summary
            if not llm.llm_configured():
                for _, _, members in todo:
                    for f in members:
                        self._apply(f, None, "unavailable", "no_key")
                summary.update(llm.ai_fields(None))
                return summary
            self.log(f"AI remediation: fix guidance for {len(todo)} confirmed finding group(s)...", "info")
            # Batched (<= REM_BATCH groups per call): long bilingual output for 12 groups in one reply is the
            # most common cause of truncated / 5xx answers; a failed batch keeps the static fix for its groups only.
            all_facts = [self._facts(ref, rep, members, recon) for ref, rep, members in todo]
            by_ref: Dict[str, Any] = {}
            res = None
            ok_res = None
            for i in range(0, len(all_facts), REM_BATCH):
                r_b = await self._call(all_facts[i:i + REM_BATCH])
                res = r_b
                if r_b.ok:
                    ok_res = r_b
                    for r in r_b.data["results"]:
                        if isinstance(r, dict):
                            by_ref[str(r.get("id"))] = r
            if ok_res is not None:
                res = ok_res
            summary["model"] = res.model or None
            if not res.ok:
                self.log(f"AI remediation unavailable ({res.reason}); static remediation kept.", "warn")
                for _, _, members in todo:
                    for f in members:
                        self._apply(f, None, "unavailable", res.reason)
                summary.update(llm.ai_fields(res))
                return summary
            for ref, rep, members in todo:
                r = by_ref.get(ref)
                rem = None
                if r:
                    rem = {
                        "label": LABEL_EN, "label_ar": LABEL_AR,
                        "root_cause_en": str(r.get("root_cause_en") or "").strip()[:800],
                        "root_cause_ar": str(r.get("root_cause_ar") or "").strip()[:800],
                        "steps_en": _strs(r.get("steps_en"), 8, 500), "steps_ar": _strs(r.get("steps_ar"), 8, 500),
                        "example": _example(r.get("example")),
                        "references": [x for x in _strs(r.get("references"), 6, 160) if _REF_OK.match(x)],
                        "effort": _norm_effort(r.get("effort")),
                        "priority": _norm_priority(r.get("priority"), rep.get("severity") or ""),
                        "model": res.model,
                    }
                    if not (rem["root_cause_en"] or rem["steps_en"]):
                        rem = None
                for f in members:
                    self._apply(f, rem, "ok" if rem else "unavailable", "ok" if rem else "bad_response")
                if rem:
                    summary["generated"] += 1
            summary.update(ai_status="ok" if summary["generated"] else "unavailable",
                           ai_reason="ok" if summary["generated"] else "bad_response")
            self.log(f"AI remediation done: {summary['generated']}/{len(todo)} group(s) "
                     f"({self.usage['total_tokens']} tokens, {self.usage['calls']} call).", "success")
            return summary
        except Exception as e:  # noqa: BLE001 - AI must never break a scan
            self.log(f"AI remediation skipped ({type(e).__name__}); static remediation kept.", "warn")
            summary.update(ai_status="unavailable", ai_reason="error")
            return summary

    @staticmethod
    def _apply(f: Dict[str, Any], rem: Optional[Dict[str, Any]], status: str, reason: str) -> None:
        block = {"ai_remediation": rem, "ai_remediation_status": status, "ai_remediation_reason": reason}
        f.update(block)
        cf = f.get("case_file")
        if isinstance(cf, dict):
            cf["ai_remediation"] = block
