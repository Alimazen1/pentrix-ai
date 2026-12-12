"""
PENTRIX AI - Project-wide Risk Score (0-100 + grade A-F).

Read-only derivation from the findings a scan already stored - nothing is invented.

Input set: CONFIRMED findings only (live-replay verification gate: verified / verdict CONFIRMED),
with findings the AI second opinion judged a *likely false positive* excluded.
Each kept finding is one "issue" (same title on several assets counts once, as in the PDF report).

Points per issue  w = its CVSS v3.1 base score (0-10); if CVSS is missing, a severity default:
                  critical 9.0, high 7.0, medium 5.0, low 3.0, info 0.0

    Worst     = max(w)                          -> base   = 10 * Worst                    (0-100)
    Others    = sum(w) - Worst                  -> volume = 20 * (1 - exp(-Others / 30))  (0-20, diminishing)
    Score     = min(100, round(base + volume))

The grade is set by the worst confirmed issue and never raised by volume:
    critical (or CVSS >= 9.0) -> F     high (CVSS >= 7.0) -> D     medium (CVSS >= 4.0) -> C
    low -> B                           none / informational only -> A
Zero confirmed issues -> score 0, grade A ("No issues found").
Also reports a "by_severity" breakdown and a "priorities" list (issues sorted highest severity first).
Never raises: malformed / empty data returns the clean zero state.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from ..agents.pdf_report import _group_key

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_DEFAULT_CVSS = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 0.0}
GRADE_LABEL = {
    "A": ("Minimal risk", "خطورة ضئيلة"),
    "B": ("Low risk", "خطورة منخفضة"),
    "C": ("Medium risk", "خطورة متوسطة"),
    "D": ("High risk", "خطورة عالية"),
    "F": ("Critical risk", "خطورة حرجة"),
}
FORMULA = ("score = min(100, 10 x worst_CVSS + 20 x (1 - e^(-sum_of_other_CVSS / 30))); "
           "confirmed issues only, AI-flagged false positives excluded; grade by worst confirmed severity")


def _confirmed(f: Dict[str, Any]) -> bool:
    return f.get("verified") is True or f.get("verified") == 1 or str(f.get("verdict") or "").upper() == "CONFIRMED"


def _ai_fp(f: Dict[str, Any]) -> bool:
    v = f.get("ai_verification")
    if not isinstance(v, dict):
        cf = f.get("case_file") if isinstance(f.get("case_file"), dict) else {}
        v = (cf.get("ai") or {}).get("ai_verification") if isinstance(cf.get("ai"), dict) else None
    return isinstance(v, dict) and v.get("is_true_positive") is False


def _sev(f: Dict[str, Any]) -> str:
    s = str(f.get("severity") or "info").lower()
    return s if s in SEV_ORDER else "info"


def _cvss(f: Dict[str, Any]) -> float:
    try:
        v = f.get("cvss_score")
        if v is not None and str(v).strip() != "":
            x = float(v)
            if 0.0 <= x <= 10.0:
                return x
    except (TypeError, ValueError):
        pass
    return SEV_DEFAULT_CVSS[_sev(f)]


def _grade(worst_sev: Optional[str], worst_cvss: float) -> str:
    if worst_sev == "critical" or worst_cvss >= 9.0:
        return "F"
    if worst_sev == "high" or worst_cvss >= 7.0:
        return "D"
    if worst_sev == "medium" or worst_cvss >= 4.0:
        return "C"
    if worst_sev == "low":
        return "B"
    return "A"


def compute(findings: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    try:
        rows = [f for f in (findings or []) if isinstance(f, dict)]
        confirmed = [f for f in rows if _confirmed(f)]
        excluded_fp = [f for f in confirmed if _ai_fp(f)]
        kept = [f for f in confirmed if not _ai_fp(f)]
        # one issue per title group; keep the worst member
        issues: Dict[str, Dict[str, Any]] = {}
        for f in kept:
            k = _group_key(f.get("title") or "")
            cur = issues.get(k)
            if cur is None or (SEV_ORDER[_sev(f)], -_cvss(f)) < (SEV_ORDER[_sev(cur)], -_cvss(cur)):
                issues[k] = f
        items = sorted(issues.values(), key=lambda f: (SEV_ORDER[_sev(f)], -_cvss(f), f.get("title") or ""))
        by_sev = {s: 0 for s in SEV_ORDER}
        for f in items:
            by_sev[_sev(f)] += 1
        weights = [_cvss(f) for f in items]
        worst = max(weights) if weights else 0.0
        others = max(0.0, sum(weights) - worst)
        base = 10.0 * worst
        volume = 20.0 * (1.0 - math.exp(-others / 30.0)) if others > 0 else 0.0
        score = int(min(100, round(base + volume)))
        worst_sev = _sev(items[0]) if items else None
        # informational-only issues: grade A, but keep the (small) numeric score
        grade = _grade(worst_sev, worst) if items else "A"
        label_en, label_ar = GRADE_LABEL[grade]
        priorities = [{
            "rank": i, "title": f.get("title") or "", "severity": _sev(f), "cvss": round(_cvss(f), 1),
            "url": f.get("url") or "",
        } for i, f in enumerate(items[:10], 1)]
        return {
            "score": score, "grade": grade, "label_en": label_en, "label_ar": label_ar,
            "worst_severity": worst_sev, "worst_cvss": round(worst, 1),
            "base_component": round(base, 1), "volume_component": round(volume, 1),
            "issues": len(items), "by_severity": by_sev,
            "confirmed_findings": len(confirmed), "excluded_ai_false_positive": len(excluded_fp),
            "total_findings": len(rows),
            "no_issues": len(items) == 0,
            "priorities": priorities,
            "formula": FORMULA,
        }
    except Exception as e:  # noqa: BLE001 - a metric must never break a page
        return {"score": 0, "grade": "A", "label_en": "Minimal risk", "label_ar": "خطورة ضئيلة", "no_issues": True,
                "by_severity": {s: 0 for s in SEV_ORDER}, "issues": 0, "priorities": [], "error": type(e).__name__,
                "formula": FORMULA}
