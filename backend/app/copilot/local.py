"""Local report-summary mode: deterministic templates over the authorized context, used when no AI key is
configured (or AI is unavailable). Every answer starts with a label saying it is NOT AI, and every fact
comes straight from stored scan data with its source reference."""
from __future__ import annotations

import re
from typing import Dict, List

from .context import Context, finding_status, remediation_status

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

T = {
    "label": {"en": "> **Local report summary** — built from your stored scan data with fixed templates. This is not an AI answer.",
              "ar": "> **ملخّص محلي للتقرير** — مبني من بيانات فحوصك المحفوظة بقوالب ثابتة. هذه ليست إجابة ذكاء اصطناعي."},
    "no_data": {"en": "There are no scans in this workspace yet, so there is nothing to summarize. Start a scan from **New scan**; when it finishes I can summarize it, prioritize fixes and compare it with later scans.",
                "ar": "لا توجد فحوص في مساحة العمل هذه بعد، فلا يوجد ما ألخّصه. ابدأ فحصاً من **فحص جديد**، وبعد انتهائه أستطيع تلخيصه وترتيب أولويات الإصلاح ومقارنته بالفحوص اللاحقة."},
    "no_compare": {"en": "A comparison needs two completed scans of the same target, and this workspace does not have them yet. Run the same target again after fixing issues, then ask again.",
                   "ar": "المقارنة تحتاج فحصين مكتملين للهدف نفسه، وهذا غير متوفر في مساحة العمل بعد. افحص الهدف نفسه مرة أخرى بعد الإصلاح، ثم اسأل مجدداً."},
    "no_finding": {"en": "No finding is selected. Open a finding and use **Ask Copilot**, or ask about the whole report.",
                   "ar": "لم تُحدَّد ثغرة. افتح ثغرة واستخدم **اسأل Copilot**، أو اسأل عن التقرير كاملاً."},
    "help": {"en": "In local mode I can answer these from your stored data:\n\n- Summarize my latest report\n- What should I fix first?\n- Explain my critical findings\n- Compare my last two reports\n- Which issues remain unresolved?\n- Explain my security score\n- Generate an executive summary\n- Explain this finding (from a finding's **Ask Copilot** button)\n\nFree-form questions need the AI mode, which the instance owner can enable by configuring an AI provider key.",
             "ar": "في الوضع المحلي أستطيع الإجابة عن هذه الأسئلة من بياناتك المحفوظة:\n\n- لخّص آخر تقرير\n- ماذا أصلح أولاً؟\n- اشرح الثغرات الحرجة\n- قارن آخر تقريرين\n- ما المشكلات التي لم تُحل بعد؟\n- اشرح درجة الأمان\n- أنشئ ملخّصاً تنفيذياً\n- اشرح هذه الثغرة (من زر **اسأل Copilot** في الثغرة)\n\nالأسئلة الحرة تحتاج وضع الذكاء الاصطناعي، ويستطيع مالك النسخة تفعيله بإضافة مفتاح مزوّد ذكاء اصطناعي."},
}

STATUS_LABEL = {
    "confirmed": {"en": "Confirmed by live replay", "ar": "مؤكَّدة بإعادة التجربة الحية"},
    "unverified": {"en": "Unverified", "ar": "غير مؤكَّدة"},
    "pending": {"en": "Not verified yet", "ar": "لم يُتحقق منها بعد"},
    "likely_false_positive": {"en": "Likely false positive (AI second opinion)", "ar": "إنذار كاذب محتمل (رأي ثانٍ من الذكاء الاصطناعي)"},
    "informational": {"en": "Informational", "ar": "معلوماتية"},
}
SEV_LABEL = {"critical": {"en": "Critical", "ar": "حرجة"}, "high": {"en": "High", "ar": "عالية"},
             "medium": {"en": "Medium", "ar": "متوسطة"}, "low": {"en": "Low", "ar": "منخفضة"}, "info": {"en": "Info", "ar": "معلومة"}}

INTENTS = [
    ("compare", r"compar|change|chang|trend|over time|differ|before|after|improv|قارن|مقارن|تغيّر|تغير|تطوّر|تطور|الفرق|تحسن"),
    ("executive", r"executive|management|manager|board|تنفيذي|للإدارة|للمدير"),
    ("score", r"score|grade|rating|درجة|تقييم|نقاط"),
    ("critical", r"critical|حرج"),
    ("unresolved", r"unresolved|remain|still open|open issues|not fixed|لم تُحل|لم تحل|ما زال|مازال|مفتوحة|المتبقية"),
    ("roadmap", r"roadmap|plan|خطة|خارطة"),
    ("fix_first", r"fix first|priorit|what should i fix|first|أولوية|أولويات|أصلح أولا|أصلح أولاً|ابدأ"),
    ("explain_finding", r"this (finding|vulnerab|issue)|explain (the )?(selected|this)|هذه الثغرة|اشرح الثغرة|هذه المشكلة"),
    ("summary", r"summar|overview|posture|report|status|ملخص|لخّص|لخص|تقرير|وضع"),
]


def detect_intent(question: str, has_focus_finding: bool) -> str:
    q = (question or "").lower()
    for name, rx in INTENTS:
        if re.search(rx, q):
            return name
    if has_focus_finding and len(q) < 80:
        return "explain_finding"
    return "help"


def _sev(f) -> str:
    return (f.get("severity") or "info").lower()


def _line(ctx: Context, f, lang: str) -> str:
    ref = ctx.fref(f)
    cv = f" · CVSS {f.get('cvss_score')}" if f.get("cvss_score") is not None else ""
    st = STATUS_LABEL[finding_status(f)][lang]
    return f"- **{f.get('title')}** — {SEV_LABEL.get(_sev(f), SEV_LABEL['info'])[lang]}{cv} · {st} [{ref}]"


def _real(ctx: Context) -> List[dict]:
    return [f for f in ctx.findings if finding_status(f) in ("confirmed", "pending", "unverified")]


def answer(ctx: Context, question: str, lang: str) -> str:
    lang = "ar" if lang == "ar" else "en"
    out: List[str] = [T["label"][lang], ""]
    if ctx.empty or not ctx.focus_scan:
        out.append(T["no_data"][lang])
        return "\n".join(out)
    intent = detect_intent(question, bool(ctx.focus_finding))
    s = ctx.focus_scan
    sref = ctx.sref(s)
    r = ctx.risk or {}
    fs = ctx.findings
    confirmed = [f for f in fs if finding_status(f) == "confirmed"]
    ar = lang == "ar"

    def head(en, a):
        out.append(f"### {a if ar else en}")

    if intent == "help":
        out.append(T["help"][lang]); return "\n".join(out)

    if intent == "explain_finding":
        f = ctx.focus_finding
        if not f:
            out.append(T["no_finding"][lang]); return "\n".join(out)
        ref = ctx.fref(f)
        head("Summary", "الملخّص"); out.append(f"**{f.get('title')}** [{ref}] — {f.get('url') or ''}")
        head("Severity", "الخطورة")
        out.append(f"{SEV_LABEL.get(_sev(f), SEV_LABEL['info'])[lang]}" + (f" · CVSS {f.get('cvss_score')}" if f.get('cvss_score') is not None else "")
                   + (f" · `{f.get('cvss_vector')}`" if f.get("cvss_vector") else "") + (f" · {f.get('cwe')}" if f.get("cwe") else ""))
        head("Verification status", "حالة التحقق"); out.append(STATUS_LABEL[finding_status(f)][lang]
                                                              + f" · {'الإصلاح' if ar else 'Remediation'}: {remediation_status(f)}")
        if f.get("description"):
            head("What the scanner recorded", "ما سجّله الفحص"); out.append(str(f.get("description"))[:700])
        if f.get("remediation"):
            head("Recommended remediation (stored)", "الإصلاح الموصى به (المحفوظ)"); out.append(str(f.get("remediation"))[:900])
        out.append("")
        out.append("_" + ("هذه المعلومات منقولة من سجل الثغرة كما هو. للحصول على شرح مفصّل وأمثلة كود آمن، يلزم وضع الذكاء الاصطناعي."
                          if ar else "This is the finding's stored record. A tailored explanation with secure-code examples needs the AI mode.") + "_")
        return "\n".join(out)

    if intent == "compare":
        if not ctx.diff:
            out.append(T["no_compare"][lang]); return "\n".join(out)
        n = ctx.diff.get("counts") or {}
        b, a = ctx.diff_pair
        head("Comparison", "المقارنة")
        out.append((f"بين [{ctx._sref.get(b)}] و[{ctx._sref.get(a)}]: " if ar else f"Between [{ctx._sref.get(b)}] and [{ctx._sref.get(a)}]: ")
                   + (f"{n.get('fixed', 0)} لم تعد تظهر، {n.get('new', 0)} جديدة، {n.get('still_open', 0)} ما زالت مفتوحة."
                      if ar else f"{n.get('fixed', 0)} no longer reported, {n.get('new', 0)} new, {n.get('still_open', 0)} still open."))
        for key, en, a_ in (("new", "New", "جديدة"), ("still_open", "Still open", "ما زالت مفتوحة"), ("fixed", "No longer reported", "لم تعد تظهر")):
            items = ctx.diff.get(key) or []
            if items:
                head(en, a_)
                out += [f"- {i.get('title')} ({SEV_LABEL.get(i.get('severity') or 'info', SEV_LABEL['info'])[lang]})" for i in items[:12]]
        out.append("")
        out.append("_" + ("«لم تعد تظهر» لا تعني إصلاحاً مؤكَّداً؛ الإصلاح المؤكَّد هو ما تحوّلت حالته إلى Fixed بعد إعادة الاختبار."
                          if ar else "“No longer reported” is not a verified fix; a verified fix is one whose remediation state became Fixed after a retest.") + "_")
        return "\n".join(out)

    if intent == "score":
        head("Security score", "درجة الأمان")
        out.append((f"الفحص [{sref}]: الدرجة **{r.get('score', 0)}/100** والتقدير **{r.get('grade', 'A')}** ({r.get('label_ar', '')})."
                    if ar else f"Scan [{sref}]: score **{r.get('score', 0)}/100**, grade **{r.get('grade', 'A')}** ({r.get('label_en', '')})."))
        out.append("")
        out.append(("كيف تُحسب: من الثغرات المؤكَّدة فقط، مع استبعاد ما حكم عليه الذكاء الاصطناعي بأنه إنذار كاذب محتمل. "
                    f"أسوأ ثغرة تحدد الأساس ({r.get('base_component', 0)})، وعدد الثغرات الأخرى يضيف حتى 20 نقطة ({r.get('volume_component', 0)}). "
                    "والتقدير تحدده أسوأ ثغرة مؤكَّدة ولا يتحسّن بقلة العدد.")
                   if ar else
                   ("How it is calculated: confirmed findings only, excluding those the AI second opinion judged likely false positives. "
                    f"The worst issue sets the base ({r.get('base_component', 0)}), and the other issues add up to 20 points ({r.get('volume_component', 0)}). "
                    "The grade is set by the worst confirmed issue and is never raised by volume."))
        bs = r.get("by_severity") or {}
        out.append(f"\n{'الثغرات المؤكَّدة حسب الخطورة' if ar else 'Confirmed issues by severity'}: "
                   + " · ".join(f"{SEV_LABEL[k][lang]} {bs.get(k, 0)}" for k in ("critical", "high", "medium", "low") if k in SEV_LABEL))
        return "\n".join(out)

    if intent in ("fix_first", "roadmap", "critical", "unresolved"):
        pool = sorted(_real(ctx), key=lambda f: (SEV_ORDER.get(_sev(f), 9), -(f.get("cvss_score") or 0)))
        if intent == "critical":
            pool = [f for f in pool if _sev(f) in ("critical", "high")]
            head("Critical and high findings", "الثغرات الحرجة والعالية")
            if not pool:
                out.append("لا توجد ثغرات حرجة أو عالية في هذا الفحص." if ar else "There are no critical or high findings in this scan.")
        elif intent == "unresolved":
            pool = [f for f in pool if remediation_status(f) != "Fixed"]
            head("Unresolved findings", "الثغرات غير المحلولة")
            out.append(("لا تُعدّ الثغرة محلولة إلا إذا أصبحت حالتها Fixed بعد إعادة اختبار حية. «تم نشر الإصلاح» ادعاء لم يُتحقق منه."
                        if ar else "A finding counts as resolved only when its state is Fixed after a live retest. “Fix Deployed” is an unverified claim."))
        else:
            head("Fix in this order" if intent == "fix_first" else "Remediation roadmap", "رتّب الإصلاح هكذا" if intent == "fix_first" else "خطة الإصلاح")
        if intent == "roadmap":
            buckets = [("Now", "الآن", ("critical", "high")), ("Next", "بعد ذلك", ("medium",)), ("Later", "لاحقاً", ("low",))]
            for en, a_, sevs in buckets:
                items = [f for f in pool if _sev(f) in sevs]
                if items:
                    out.append(f"\n**{a_ if ar else en}**")
                    out += [_line(ctx, f, lang) for f in items[:10]]
        else:
            out += [_line(ctx, f, lang) for f in pool[:12]]
        if pool and intent != "critical":
            out.append("")
            out.append(("الترتيب حسب الخطورة ثم درجة CVSS، كما هي مسجّلة. لا يأخذ الوضع المحلي أهمية الأصل التجاري في الحسبان."
                        if ar else "Ordered by severity, then CVSS, as stored. Local mode does not account for business importance of each asset."))
        return "\n".join(out)

    # summary / executive
    exe = intent == "executive"
    head("Executive summary" if exe else "Report summary", "الملخّص التنفيذي" if exe else "ملخّص التقرير")
    m = s.get("summary") or {}
    out.append((f"الهدف `{s.get('target_url')}` [{sref}]، فحص {m.get('mode') or 'light'} بتاريخ {str(s.get('created_at'))[:10]}."
                if ar else f"Target `{s.get('target_url')}` [{sref}], {m.get('mode') or 'light'} scan on {str(s.get('created_at'))[:10]}."))
    out.append((f"درجة الخطورة {r.get('score', 0)}/100، التقدير {r.get('grade', 'A')} ({r.get('label_ar', '')}). "
                f"{len(confirmed)} ثغرة مؤكَّدة من أصل {len(fs)} نتيجة." if ar else
                f"Risk score {r.get('score', 0)}/100, grade {r.get('grade', 'A')} ({r.get('label_en', '')}). "
                f"{len(confirmed)} confirmed out of {len(fs)} findings."))
    counts: Dict[str, int] = {}
    for f in fs:
        counts[finding_status(f)] = counts.get(finding_status(f), 0) + 1
    out.append("")
    out += [f"- {STATUS_LABEL[k][lang]}: {v}" for k, v in counts.items()]
    top = sorted(confirmed, key=lambda f: (SEV_ORDER.get(_sev(f), 9), -(f.get("cvss_score") or 0)))[:5]
    if top:
        head("Most important confirmed issues", "أهم الثغرات المؤكَّدة")
        out += [_line(ctx, f, lang) for f in top]
    if exe:
        head("Recommended next steps", "الخطوات التالية الموصى بها")
        out += (["- أصلح الثغرات الحرجة والعالية أولاً.", "- أعد فحص الهدف بعد الإصلاح لتأكيد النتيجة.", "- راجع الثغرات غير المؤكَّدة يدوياً."]
                if ar else ["- Fix critical and high issues first.", "- Re-scan the target after fixing to confirm the result.", "- Review unverified findings manually."])
    return "\n".join(out)
