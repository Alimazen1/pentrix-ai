"""
PENTRIX AI - AnalyzerAgent (ANALYSIS + REPORT summary)
 * triage(): derives CVSS v3.1 score/vector per finding, normalises severity from CVSS, sorts.
 * run():    produces the risk summary - LLM when OPENAI_API_KEY is set, otherwise offline rules.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional

from ..core import llm
from ..core.cvss import cvss_for_check, score_vector

LogFn = Callable[[str, str], None]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class AnalyzerAgent:
    name = "AnalyzerAgent"

    def __init__(self, log: Optional[LogFn] = None):
        self.log = log or (lambda msg, level="info": None)

    # ---------------------------------------------------------------- triage
    def triage(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Attach CVSS v3.1 data, derive severity from the score, de-duplicate and sort."""
        seen = set()
        out = []
        for f in findings:
            key = (f.get("check_id"), f.get("title"), f.get("url"))
            if key in seen:
                continue
            seen.add(key)
            cv = None
            hint = f.get("cvss_vector_hint")
            if hint:  # engine-supplied vector (e.g. nuclei template classification)
                try:
                    sc, sv = score_vector(hint)
                    cv = {"vector": hint, "score": sc, "severity": sv}
                except Exception:
                    cv = None
            if cv is None:
                cv = cvss_for_check(f.get("check_id", ""))
            f["cvss_score"] = cv["score"]
            f["cvss_vector"] = cv["vector"]
            f["severity_initial"] = f.get("severity")
            f["severity"] = cv["severity"]  # severity is derived from CVSS
            out.append(f)
        out.sort(key=lambda f: (-(f.get("cvss_score") or 0.0), f.get("title", "")))
        self.log(f"Triage complete: {len(out)} findings scored with CVSS v3.1", "success")
        return out

    @staticmethod
    def resort(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Confirmed first, then by severity (post-demotion) and CVSS score."""
        return sorted(
            findings,
            key=lambda f: (
                0 if f.get("verified") else 1,
                SEVERITY_ORDER.get(str(f.get("severity", "info")).lower(), 9),
                -(f.get("cvss_score") or 0.0),
            ),
        )

    # --------------------------------------------------------------- summary
    async def run(
        self, target_url: str, recon: Dict[str, Any], findings: List[Dict[str, Any]],
        memory: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        self.log("Generating risk summary...", "info")
        findings_sorted = self.resort(findings)
        res: Optional[llm.LLMResult] = None
        if llm.llm_configured():
            self.log(f"Using LLM ({llm._model()}) to reason about the findings...", "info")
            try:
                res = await self._llm_analyze(target_url, recon, findings_sorted, memory)
            except Exception as e:  # defensive: AI must never fail the scan
                res = llm.LLMResult(False, "unavailable", "error", detail=type(e).__name__, purpose="analysis")
            if res.ok and isinstance(res.data, dict):
                analysis = res.data
                analysis["engine"] = "llm"
                analysis.update(llm.ai_fields(res))
                self.log("LLM analysis complete", "success")
                return {"findings": findings_sorted, "analysis": analysis}
            self.log(f"LLM unavailable ({res.reason}), falling back to the offline rule engine", "warn")
        analysis = self._rule_based_analyze(target_url, recon, findings_sorted, memory)
        analysis["engine"] = "rules"
        analysis.update(llm.ai_fields(res))
        self.log("Offline rule-based analysis complete", "success")
        return {"findings": findings_sorted, "analysis": analysis}

    def _rule_based_analyze(
        self, target_url: str, recon: Dict[str, Any], findings: List[Dict[str, Any]],
        memory: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in findings:
            sev = str(f.get("severity", "info")).lower()
            if sev in counts:
                counts[sev] += 1
        confirmed = sum(1 for f in findings if f.get("verified"))
        unverified = len(findings) - confirmed
        top_cvss = max([f.get("cvss_score") or 0.0 for f in findings], default=0.0)

        score = min(100, counts["critical"] * 25 + counts["high"] * 15 + counts["medium"] * 8
                    + counts["low"] * 3 + counts["info"] * 1)
        if score >= 70:
            risk = "Critical"
        elif score >= 45:
            risk = "High"
        elif score >= 20:
            risk = "Medium"
        else:
            risk = "Low"

        categories: Dict[str, int] = {}
        for f in findings:
            cat = f.get("category") or "Other"
            categories[cat] = categories.get(cat, 0) + 1

        narrative = [
            f"PENTRIX AI assessed {target_url}.",
            f"Findings: {len(findings)} ({confirmed} confirmed by replay, {unverified} unverified) - "
            f"Critical={counts['critical']}, High={counts['high']}, Medium={counts['medium']}, "
            f"Low={counts['low']}, Info={counts['info']}.",
            f"Overall risk: {risk} ({score}/100). Highest CVSS v3.1 base score: {top_cvss}.",
        ]
        if recon.get("server"):
            narrative.append(f"Detected server: {recon.get('server')}.")
        if memory and memory.get("scans_run"):
            narrative.append(f"Per-target memory: this host has been assessed {memory['scans_run']} time(s) before.")

        priorities = []
        for f in findings:
            if str(f.get("severity")).lower() in ("critical", "high") and f.get("verified"):
                priorities.append({
                    "title": f.get("title"),
                    "reason": f"Confirmed finding with CVSS {f.get('cvss_score')} - remediate before further exposure.",
                    "action": f.get("remediation"),
                })
        if not priorities:
            for f in findings[:3]:
                priorities.append({
                    "title": f.get("title"),
                    "reason": "Improves overall security posture and reduces attack surface.",
                    "action": f.get("remediation"),
                })

        return {
            "risk_level": risk,
            "risk_level_en": risk.lower(),
            "risk_score": score,
            "top_cvss": top_cvss,
            "severity_counts": counts,
            "categories": categories,
            "verification": {"confirmed": confirmed, "unverified": unverified},
            "summary": "\n".join(narrative),
            "executive_summary": (
                f"An automated assessment of {target_url} produced {len(findings)} findings "
                f"({confirmed} confirmed by live replay, {unverified} unverified) with an overall risk of {risk}. "
                f"The highest CVSS v3.1 base score is {top_cvss}. Address confirmed high-severity findings first, "
                f"then harden security headers and cookie settings."
            ),
            "priorities": priorities[:8],
            "recommendations": [
                "Enforce HTTPS everywhere and enable HSTS on all subdomains.",
                "Ship the baseline security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).",
                "Review exposed files and paths, and remove backups and debug endpoints from the public web root.",
                "Use strict output encoding and parameterized queries to prevent XSS and SQL injection.",
                "Restrict CORS to explicitly trusted origins.",
            ],
        }

    async def _llm_analyze(
        self, target_url: str, recon: Dict[str, Any], findings: List[Dict[str, Any]],
        memory: Optional[Dict[str, Any]],
    ) -> "llm.LLMResult":
        """OpenAI-compatible reasoning layer via the shared safe helper. Result.data = merged analysis."""
        compact = [
            {
                "title": f.get("title"), "severity": f.get("severity"), "cvss": f.get("cvss_score"),
                "verified": f.get("verified"), "cwe": f.get("cwe"),
                "description": (f.get("description") or "")[:300],
            }
            for f in findings[:30]
        ]
        prompt = {
            "role": "user",
            "content": (
                "You are a senior application-security analyst. Analyse the scan results and reply with JSON only, "
                "using the keys: executive_summary (string), priorities (list of {title, reason, action}), "
                "recommendations (list of strings). Prioritise CONFIRMED findings.\n"
                f"Target: {target_url}\n"
                f"Recon: {json.dumps({k: recon.get(k) for k in ('server','powered_by','title','technologies')})}\n"
                f"Findings: {json.dumps(compact)}"
            ),
        }
        base = self._rule_based_analyze(target_url, recon, findings, memory)

        def _validate(d: Any) -> Any:
            if not isinstance(d, dict):
                raise ValueError("not an object")
            base.update({k: v for k, v in d.items() if v is not None and k in ("executive_summary", "priorities", "recommendations")})
            return base

        return await llm.chat_json(
            [{"role": "system", "content": "Reply with valid JSON only, no markdown."}, prompt],
            purpose="analysis", validate=_validate,
        )
