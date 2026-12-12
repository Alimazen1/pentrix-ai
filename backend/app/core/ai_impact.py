"""
PENTRIX AI - "Before / After AI" impact metric (hackathon headline).

Pure, read-only derivation from data PENTRIX already stores for a scan - nothing is invented:
  * raw findings            = every finding row of the scan
  * replay-confirmed        = findings the live-replay verification gate CONFIRMED
  * important (AI-eligible) = pdf_report.filter_confirmed_important (the AI layers' own input set)
  * AI reviewed             = findings carrying an ai_verification opinion
  * AI false positives      = ai_verification.is_true_positive is False (demoted by the AI second opinion)
  * AI true positives       = ai_verification.is_true_positive is True
  * safe PoCs               = findings with a stored demonstration-only PoC
  * AI remediation          = findings with ai_remediation_status == "ok"
  * actionable              = important confirmed findings minus AI false positives
Counts are given per finding and per group (same title = one issue across many assets, which is how
the AI layers batch them). Never raises: on any problem it returns a neutral, zeroed block.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..agents.pdf_report import _group_key, filter_confirmed_important


def _groups(fs: List[Dict[str, Any]]) -> int:
    return len({_group_key(f.get("title") or "") for f in fs})


def _confirmed(f: Dict[str, Any]) -> bool:
    return f.get("verified") is True or f.get("verified") == 1 or (f.get("verdict") or "").upper() == "CONFIRMED"


def compute(summary: Optional[Dict[str, Any]], findings: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    summary = summary if isinstance(summary, dict) else {}
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    try:
        confirmed = [f for f in findings if _confirmed(f)]
        important = filter_confirmed_important(findings)
        reviewed = [f for f in findings if isinstance(f.get("ai_verification"), dict)]
        fp = [f for f in reviewed if f["ai_verification"].get("is_true_positive") is False]
        tp = [f for f in reviewed if f["ai_verification"].get("is_true_positive") is True]
        pocs = [f for f in findings if isinstance(f.get("poc"), dict) and f.get("poc")]
        rem = [f for f in findings if f.get("ai_remediation_status") == "ok" and isinstance(f.get("ai_remediation"), dict)]
        fp_ids = {id(f) for f in fp}
        actionable = [f for f in important if id(f) not in fp_ids]

        av = summary.get("ai_verification") if isinstance(summary.get("ai_verification"), dict) else {}
        ar = summary.get("ai_remediation") if isinstance(summary.get("ai_remediation"), dict) else {}
        ver_status = av.get("ai_status") or ("ok" if reviewed else None)
        rem_status = ar.get("ai_status") or ("ok" if rem else None)
        ai_ran = bool(reviewed or rem) or ver_status == "ok" or rem_status == "ok"
        if ai_ran:
            state = "ok"
        elif not findings:
            state = "no_findings"
        elif not important:
            state = "nothing_eligible"
        else:
            state = "fallback"   # AI layer off / no key / no credit / error -> non-AI results only

        def blk(fs):
            return {"findings": len(fs), "groups": _groups(fs)}

        raw = len(findings)
        return {
            "state": state,
            "ai_ran": ai_ran,
            "raw": blk(findings),
            "confirmed": blk(confirmed),
            "unverified": blk([f for f in findings if not _confirmed(f)]),
            "important": blk(important),
            "ai_reviewed": blk(reviewed),
            "ai_true_positive": blk(tp),
            "ai_false_positive": blk(fp),
            "poc": blk(pocs),
            "remediation": blk(rem),
            "actionable": blk(actionable),
            "noise_reduction_pct": (round(100.0 * (raw - len(actionable)) / raw) if raw else 0),
            "ai_verification_status": ver_status,
            "ai_verification_reason": av.get("ai_reason"),
            "ai_remediation_status": rem_status,
            "ai_remediation_reason": ar.get("ai_reason"),
            "model": av.get("model") or ar.get("model"),
            "mode": summary.get("mode"),
        }
    except Exception as e:  # noqa: BLE001 - a metric must never break a page
        return {"state": "error", "ai_ran": False, "error": type(e).__name__}
