"""
PENTRIX AI - SummaryAgent (bilingual executive summary: English + Arabic)

Produces {summary_en, summary_ar, generated_by} for a finished scan.

Two tiers, auto-selected:
  * "ai":       when a key is configured (OPENAI_API_KEY or PENTRIX_OPENAI_API_KEY) and
                PENTRIX_SUMMARY_ENABLED is on. Bounded tokens + timeout; the prompt is grounded
                ONLY in the scan's actual finding metadata (counts + top findings), so the model
                cannot invent vulnerabilities. Any API error falls back to the template tier.
  * "template": deterministic, offline, no external call. Always works. Professional security
                Arabic for the user (an Arabic-speaking pentester).

SECURITY: only finding METADATA is ever sent to the model (title/severity/CWE/type/verified/CVSS
and aggregate counts). Credentials, cookies, headers, request/response bodies and secrets are
never included.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional

from ..core.config import (
    SUMMARY_ENABLED, SUMMARY_MODEL, SUMMARY_MAX_TOKENS, SUMMARY_TIMEOUT, SUMMARY_LANG_DEFAULT,
    SUMMARY_TOP_FINDINGS,
)
from ..core import llm

LogFn = Callable[[str, str], None]

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلوماتية"}
RISK_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة",
           "informational": "معلوماتية", "info": "معلوماتية", "minimal": "ضئيلة"}

# Category -> (EN remediation, AR remediation). Keyed on substrings of check_type / check_id / category.
REMED = [
    ("header",      "Ship the baseline security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).",
                    "فعّلوا ترويسات الأمان الأساسية (CSP وX-Frame-Options وX-Content-Type-Options وReferrer-Policy)."),
    ("transport",   "Enforce HTTPS everywhere and enable HSTS across all subdomains.",
                    "افرضوا HTTPS على كل الصفحات مع تفعيل HSTS على جميع النطاقات الفرعية."),
    ("cookie",      "Set secure cookie attributes (Secure, HttpOnly, SameSite).",
                    "اضبطوا خصائص الكوكيز الآمنة (Secure وHttpOnly وSameSite)."),
    ("sqlmap",      "Use parameterized queries / prepared statements to eliminate SQL injection.",
                    "استخدموا الاستعلامات المُعاملة (prepared statements) للقضاء على حقن SQL."),
    ("sqli",        "Use parameterized queries / prepared statements to eliminate SQL injection.",
                    "استخدموا الاستعلامات المُعاملة (prepared statements) للقضاء على حقن SQL."),
    ("xss",         "Apply strict output encoding and input validation to prevent XSS.",
                    "طبّقوا ترميز المخرجات والتحقق الصارم من المدخلات لمنع هجمات XSS."),
    ("cors",        "Restrict CORS to an explicit allow-list of trusted origins.",
                    "قيّدوا سياسة CORS على قائمة محددة من المصادر الموثوقة فقط."),
    ("path",        "Remove exposed files, backups and debug endpoints from the public web root.",
                    "أزيلوا الملفات والمسارات المكشوفة والنسخ الاحتياطية ونقاط التصحيح من جذر الويب العام."),
    ("disclosure",  "Reduce information disclosure in headers, banners and error messages.",
                    "قلّلوا من كشف المعلومات في الترويسات ولافتات الخوادم ورسائل الأخطاء."),
    ("inject",      "Validate and sanitise all user-controlled input server-side.",
                    "تحقّقوا من جميع المدخلات التي يتحكم بها المستخدم ونقّوها على جهة الخادم."),
    ("nuclei",      "Patch the flagged components and remove exposed services identified by the template engine.",
                    "رقّعوا المكونات المُبلّغ عنها وأزيلوا الخدمات المكشوفة التي حدّدها محرك القوالب."),
    ("cve",         "Upgrade outdated components to patched versions to close known CVEs.",
                    "رقّوا المكونات القديمة إلى إصدارات مُصحّحة لإغلاق الثغرات المعروفة (CVE)."),
]
GENERIC_EN = "Harden the overall security posture and reduce the exposed attack surface."
GENERIC_AR = "عزّزوا الوضع الأمني العام وقلّصوا مساحة الهجوم المكشوفة."


class SummaryAgent:
    name = "SummaryAgent"

    def __init__(self, log: Optional[LogFn] = None):
        self.log = log or (lambda msg, level="info": None)

    # ----------------------------------------------------------------- grounded facts
    def _facts(self, target_url: str, findings: List[Dict[str, Any]], analysis: Dict[str, Any]) -> Dict[str, Any]:
        counts = analysis.get("severity_counts") or {}
        confirmed = sum(1 for f in findings if f.get("verified"))
        type_counts: Dict[str, int] = {}
        for f in findings:
            t = str(f.get("check_type") or "builtin")
            type_counts[t] = type_counts.get(t, 0) + 1
        ordered = sorted(
            findings,
            key=lambda f: (0 if f.get("verified") else 1,
                           SEV_ORDER.get(str(f.get("severity", "info")).lower(), 9),
                           -(f.get("cvss_score") or 0.0)),
        )
        top = [{
            "title": f.get("title"),
            "severity": str(f.get("severity", "info")).lower(),
            "cwe": f.get("cwe"),
            "cvss": f.get("cvss_score"),
            "verified": bool(f.get("verified")),
            "type": f.get("check_type") or "builtin",
        } for f in ordered[:SUMMARY_TOP_FINDINGS]]
        return {
            "target": target_url,
            "total_findings": len(findings),
            "confirmed": confirmed,
            "unverified": len(findings) - confirmed,
            "risk_level": analysis.get("risk_level"),
            "risk_score": analysis.get("risk_score"),
            "top_cvss": analysis.get("top_cvss"),
            "severity_counts": {k: int(counts.get(k, 0)) for k in SEV_ORDER},
            "type_counts": type_counts,
            "top_findings": top,
        }

    def _remediation(self, findings: List[Dict[str, Any]], max_items: int = 4) -> List[Dict[str, str]]:
        """Pick prioritized remediation lines (EN+AR) relevant to the categories present."""
        blob = " ".join(
            " ".join(str(f.get(k, "")) for k in ("check_type", "check_id", "category", "title")).lower()
            for f in findings
        )
        picked: List[Dict[str, str]] = []
        seen = set()
        for key, en, ar in REMED:
            if key in blob and en not in seen:
                picked.append({"en": en, "ar": ar}); seen.add(en)
            if len(picked) >= max_items:
                break
        if not picked:
            picked.append({"en": GENERIC_EN, "ar": GENERIC_AR})
        return picked

    # ----------------------------------------------------------------- template tier
    def _template(self, facts: Dict[str, Any], findings: List[Dict[str, Any]]) -> Dict[str, str]:
        c = facts["severity_counts"]
        risk = str(facts.get("risk_level") or "Informational")
        risk_ar = RISK_AR.get(risk.lower(), risk)
        remed = self._remediation(findings)

        # ---- English
        en = [
            f"Automated security assessment of {facts['target']} completed with {facts['total_findings']} "
            f"finding(s): {facts['confirmed']} confirmed by live replay and {facts['unverified']} unverified. "
            f"Overall risk is {risk} (risk score {facts['risk_score']}/100; highest CVSS v3.1 base score "
            f"{facts['top_cvss']}).",
            f"Severity breakdown: {c['critical']} critical, {c['high']} high, {c['medium']} medium, "
            f"{c['low']} low, {c['info']} informational.",
        ]
        tops = [f for f in facts["top_findings"] if f["severity"] in ("critical", "high")] or facts["top_findings"][:3]
        if tops:
            items = "; ".join(
                f"{t['title']} ({t['severity']}{', ' + t['cwe'] if t.get('cwe') else ''}"
                f"{', confirmed' if t['verified'] else ''})" for t in tops[:3]
            )
            en.append(f"Most important issues: {items}.")
        en.append("Prioritized remediation: " + " ".join(f"{i+1}) {r['en']}" for i, r in enumerate(remed)))

        # ---- Arabic (professional security Arabic)
        ar = [
            f"اكتمل التقييم الأمني الآلي للهدف {facts['target']} وأسفر عن {facts['total_findings']} "
            f"نتيجة: {facts['confirmed']} مؤكدة عبر إعادة التنفيذ الحي و{facts['unverified']} غير مؤكدة. "
            f"مستوى الخطورة العام {risk_ar} (درجة الخطورة {facts['risk_score']}/100؛ وأعلى درجة CVSS v3.1 "
            f"هي {facts['top_cvss']}).",
            f"توزيع الخطورة: {c['critical']} حرجة، و{c['high']} عالية، و{c['medium']} متوسطة، "
            f"و{c['low']} منخفضة، و{c['info']} معلوماتية.",
        ]
        if tops:
            items_ar = "؛ ".join(
                f"{t['title']} (الخطورة {SEV_AR.get(t['severity'], t['severity'])}"
                f"{'، ' + t['cwe'] if t.get('cwe') else ''}{'، مؤكدة' if t['verified'] else ''})"
                for t in tops[:3]
            )
            ar.append(f"أهم الثغرات: {items_ar}.")
        ar.append("خطوات المعالجة حسب الأولوية: " + " ".join(f"{i+1}) {r['ar']}" for i, r in enumerate(remed)))

        return {"summary_en": "\n\n".join(en), "summary_ar": "\n\n".join(ar), "generated_by": "template"}

    # ----------------------------------------------------------------- AI tier
    async def _ai(self, facts: Dict[str, Any]) -> "llm.LLMResult":
        """Best-effort AI summary through the shared safe helper. Never raises."""
        system = (
            "You are a senior application-security analyst writing an executive summary for a penetration "
            "test report. Use ONLY the structured scan data provided - never invent vulnerabilities, hosts, "
            "CVEs or numbers that are not in the data. Cover: overall posture, the top risks by severity, "
            "any confirmed exploits, and a short prioritized remediation list. Be concise (3-5 short "
            "paragraphs). Reply with valid JSON only, no markdown, using exactly the keys "
            "\"summary_en\" (professional English) and \"summary_ar\" (professional, fluent, RTL Arabic "
            "security writing - a faithful counterpart of the English, not a word-for-word gloss)."
        )
        user = "Scan data (the only ground truth):\n" + json.dumps(facts, ensure_ascii=False)

        def _validate(d: Any) -> Any:
            if not isinstance(d, dict):
                raise ValueError("not an object")
            en = str(d.get("summary_en") or "").strip()
            ar = str(d.get("summary_ar") or "").strip()
            if not en or not ar:
                raise ValueError("incomplete bilingual summary")
            return {"summary_en": en, "summary_ar": ar}

        return await llm.chat_json(
            [{"role": "system", "content": system}, {"role": "user", "content": user}],
            purpose="summary", model=SUMMARY_MODEL or None, max_tokens=SUMMARY_MAX_TOKENS,
            timeout=SUMMARY_TIMEOUT, validate=_validate,
        )

    # ----------------------------------------------------------------- entry point
    async def run(self, target_url: str, findings: List[Dict[str, Any]],
                  analysis: Dict[str, Any]) -> Dict[str, str]:
        facts = self._facts(target_url, findings, analysis)
        res: Optional["llm.LLMResult"] = None
        if SUMMARY_ENABLED and llm.llm_configured():
            self.log(f"Generating bilingual executive summary with the model ({llm._model(SUMMARY_MODEL or None)})...", "info")
            try:
                res = await self._ai(facts)
            except Exception as e:  # defensive: the helper never raises, but nothing may break the scan
                res = llm.LLMResult(False, "unavailable", "error", detail=type(e).__name__, purpose="summary")
            if res.ok and isinstance(res.data, dict):
                self.log("AI bilingual summary (EN + AR) generated.", "success")
                return {**res.data, "generated_by": "ai", **llm.ai_fields(res)}
            self.log(f"AI summary unavailable ({res.reason}); using the offline template tier.", "warn")
        elif SUMMARY_ENABLED is False:
            res = llm.LLMResult(False, "unavailable", "disabled", purpose="summary")
        out = self._template(facts, findings)
        out.update(llm.ai_fields(res))
        self.log("Template bilingual summary (EN + AR) generated.", "success")
        return out
