"""
PENTRIX AI — Professional bilingual (AR+EN) PDF vulnerability report.

Generates a downloadable PDF of CONFIRMED-IMPORTANT findings only, matching the
structure of the hand-curated Shatt Al-Arab University report:

  1. Cover page (product, target, scan id, mode, date) — no "built by 0xnuke"
  2. Executive summary (severity KPIs + bilingual narrative)
  3. Scope & methodology
  4. Per-finding detail (grouped), bilingual labels
  5. Prioritized remediation plan

Arabic shaping: Amiri TTF + arabic-reshaper + python-bidi (RTL).
PDF engine: fpdf2 (pure Python, modest memory — suitable for a 1 GB VPS).
"""
from __future__ import annotations

import re
from collections import OrderedDict, Counter
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from fpdf import FPDF

import arabic_reshaper
from bidi.algorithm import get_display

# ---------------------------------------------------------------------------
# Confirmed-important filter (documented, single source of truth)
# ---------------------------------------------------------------------------
#
# INCLUDE a finding when ALL of the following hold:
#   1. It is CONFIRMED by live re-execution
#      (verified is True / truthy 1, or verdict == "CONFIRMED").
#   2. It is NOT a version-inference-only CVE match
#      (check_type != "tech_cve"). Those are "potential, version-based" and
#      need manual verification before treating them as exploitable — they
#      were excluded from the hand-made sa-uc.edu.iq report (e.g. jQuery CVEs).
#   3. It is NOT bulk informational recon noise:
#      severity == "info" AND check_type in {"discovery", "nmap"} are dropped
#      (hundreds of "path found" / "port open: http" rows). Meaningful info
#      findings in other check_types are kept (exposed_paths, info_disclosure,
#      security_headers, …) — matching the hand-made report.
#
# Everything else that is confirmed (cookies, missing security headers,
# exposed admin panels, FTP/SSH ports at low/medium, protected paths, XSS, …)
# is kept.
#
NOISE_INFO_TYPES = frozenset({"discovery", "nmap"})
VERSION_INFERENCE_TYPES = frozenset({"tech_cve"})
# Trivial public files that every site exposes — not "important" for the PDF.
TRIVIAL_INFO_TITLE = re.compile(
    r"Public file present:\s*(robots\.txt|sitemap\.xml|favicon\.ico)\b", re.I
)


def is_confirmed_important(finding: Dict[str, Any]) -> bool:
    """Return True if the finding belongs in the professional PDF report.

    Rules (all must hold):
      1. CONFIRMED via live re-execution (verified truthy / verdict CONFIRMED).
      2. Not a version-inference-only CVE match (check_type != tech_cve).
      3. Not bulk informational recon noise
         (severity==info AND check_type in {discovery, nmap}).
      4. Not a trivial always-public file (robots.txt / sitemap.xml / favicon).
    """
    verified = finding.get("verified")
    verdict = (finding.get("verdict") or "").upper()
    confirmed = (verified is True) or (verified == 1) or (verdict == "CONFIRMED")
    if not confirmed:
        return False

    cf = finding.get("case_file") or {}
    check_type = (finding.get("check_type") or cf.get("check_type") or "").lower()
    severity = (finding.get("severity") or "info").lower()
    title = finding.get("title") or ""

    if check_type in VERSION_INFERENCE_TYPES:
        return False
    if severity == "info" and check_type in NOISE_INFO_TYPES:
        return False
    if severity == "info" and TRIVIAL_INFO_TITLE.search(title):
        return False
    return True


def filter_confirmed_important(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Filter + stable severity ordering (critical->info), then title."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    kept = [f for f in findings if is_confirmed_important(f)]
    kept.sort(key=lambda f: (order.get((f.get("severity") or "info").lower(), 9),
                             (f.get("title") or "")))
    return kept


# ---------------------------------------------------------------------------
# Grouping (merge duplicate port/path findings into one card with many assets)
# ---------------------------------------------------------------------------
_PORT_RE = re.compile(r"^Open port (\d+)/(\w+):\s*(.*)$", re.I)


def _group_key(title: str) -> str:
    m = _PORT_RE.match(title or "")
    if m:
        # Keep service family, drop host-specific suffixes
        return f"Open port {m.group(1)}/{m.group(2)}: {m.group(3).split('(')[0].strip()}"
    return title or "Finding"


def group_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse same-title findings into one entry with a list of asset URLs."""
    groups: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for f in findings:
        key = _group_key(f.get("title") or "")
        if key not in groups:
            groups[key] = {
                "title": key,
                "severity": f.get("severity") or "info",
                "category": f.get("category"),
                "cwe": f.get("cwe"),
                "cvss_score": f.get("cvss_score"),
                "description": f.get("description") or "",
                "remediation": f.get("remediation") or "",
                "evidence": [],
                "assets": [],
                "check_type": f.get("check_type") or (f.get("case_file") or {}).get("check_type"),
            }
        g = groups[key]
        if not g.get("ai_status"):
            _ai = dict((f.get("case_file") or {}).get("ai") or {})
            _ai.update((f.get("case_file") or {}).get("ai_remediation") or {})
            for k in ("ai_verification", "poc", "ai_status", "ai_reason",
                      "ai_remediation", "ai_remediation_status", "ai_remediation_reason"):
                v = f.get(k, _ai.get(k))
                if v is not None:
                    g[k] = v
        url = f.get("url") or ""
        if url and url not in g["assets"]:
            g["assets"].append(url)
        ev = (f.get("evidence") or "").strip()
        if ev and ev not in g["evidence"]:
            g["evidence"].append(ev)
        # Prefer higher CVSS within the group
        try:
            if f.get("cvss_score") is not None and (
                g["cvss_score"] is None or float(f["cvss_score"]) > float(g["cvss_score"])
            ):
                g["cvss_score"] = f["cvss_score"]
        except (TypeError, ValueError):
            pass
    return list(groups.values())


# ---------------------------------------------------------------------------
# Arabic / bilingual helpers
# ---------------------------------------------------------------------------
_AR_RE = re.compile(r"[\u0600-\u06FF]")

SEV_AR = {
    "critical": "حرجة", "high": "عالية", "medium": "متوسطة",
    "low": "منخفضة", "info": "معلوماتية",
}
SEV_EN = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Informational",
}
SEV_COLOR = {
    "critical": (255, 45, 85), "high": (255, 107, 53), "medium": (245, 158, 11),
    "low": (59, 130, 246), "info": (100, 116, 139),
}
MODE_AR = {"light": "خفيف", "deep": "عميق", "aggressive": "هجومي"}
MODE_EN = {"light": "Light", "deep": "Deep", "aggressive": "Aggressive"}


def _shape(text: str) -> str:
    """Shape Arabic for PDF drawing; leave pure-LTR strings alone."""
    if not text:
        return ""
    if not _AR_RE.search(text):
        return text
    # Mixed strings: reshape whole, then bidi
    return get_display(arabic_reshaper.reshape(text))


def _has_ar(text: str) -> bool:
    return bool(_AR_RE.search(text or ""))


# ---------------------------------------------------------------------------
# PDF builder
# ---------------------------------------------------------------------------
FONT_DIR = Path(__file__).resolve().parents[1] / "resources" / "fonts"
FONT_REG = FONT_DIR / "Amiri-Regular.ttf"
FONT_BOLD = FONT_DIR / "Amiri-Bold.ttf"


class PentrixPDF(FPDF):
    def __init__(self):
        super().__init__(format="A4", unit="mm")
        self.set_auto_page_break(auto=True, margin=18)
        if not FONT_REG.exists() or not FONT_BOLD.exists():
            raise FileNotFoundError(f"Amiri fonts missing under {FONT_DIR}")
        self.add_font("Amiri", "", str(FONT_REG))
        self.add_font("Amiri", "B", str(FONT_BOLD))
        self._footer_scan = ""

    def footer(self):
        self.set_y(-14)
        self.set_font("Amiri", "", 8)
        self.set_text_color(100, 116, 139)
        label = f"PENTRIX AI · {_shape('تقرير سري للاستخدام الداخلي')} · {self._footer_scan}"
        self.cell(0, 6, label, align="C")


def _cell_ar(pdf: FPDF, w, h, text, align="R", **kw):
    pdf.cell(w, h, _shape(text), align=align, **kw)


def _multi_ar(pdf: FPDF, w, h, text, align="R"):
    """RTL paragraph. Wrap the *logical* text into lines first, then shape/bidi each line, so a
    multi-line Arabic paragraph reads top-to-bottom (shaping the whole paragraph and letting
    multi_cell wrap it reversed the line order)."""
    text = str(text or "")
    if not _has_ar(text):
        pdf.multi_cell(w, h, text, align=align)
        return
    avail = (w or (pdf.w - pdf.r_margin - pdf.x)) - 2 * getattr(pdf, "c_margin", 1)
    if avail <= 10:
        pdf.multi_cell(w, h, _shape(text), align=align)
        return
    for para in text.split("\n"):
        words = para.split()
        if not words:
            pdf.set_x(pdf.l_margin if not w else pdf.x)
            pdf.ln(h)
            continue
        lines, cur = [], ""
        for wd in words:
            cand = (cur + " " + wd) if cur else wd
            if cur and pdf.get_string_width(_shape(cand)) > avail:
                lines.append(cur)
                cur = wd
            else:
                cur = cand
        if cur:
            lines.append(cur)
        x0 = pdf.x
        for ln_ in lines:
            pdf.set_x(x0)
            pdf.multi_cell(w, h, _shape(ln_), align=align, new_x="LEFT", new_y="NEXT")


def _kpi_row(pdf: PentrixPDF, counts: Dict[str, int], top_cvss):
    order = ["critical", "high", "medium", "low", "info"]
    present = [s for s in order if counts.get(s)]
    if not present:
        present = ["info"]
    n = len(present) + 1  # + top CVSS
    gap = 3
    usable = pdf.w - pdf.l_margin - pdf.r_margin
    box_w = (usable - gap * (n - 1)) / n
    x0 = pdf.l_margin
    y0 = pdf.get_y()
    for i, sev in enumerate(present):
        x = x0 + i * (box_w + gap)
        pdf.set_xy(x, y0)
        pdf.set_draw_color(226, 232, 240)
        pdf.set_fill_color(248, 250, 252)
        pdf.rect(x, y0, box_w, 22, style="DF")
        r, g, b = SEV_COLOR[sev]
        pdf.set_xy(x, y0 + 3)
        pdf.set_font("Amiri", "B", 16)
        pdf.set_text_color(r, g, b)
        pdf.cell(box_w, 8, str(counts.get(sev, 0)), align="C")
        pdf.set_xy(x, y0 + 12)
        pdf.set_font("Amiri", "", 9)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(box_w, 6, _shape(f"{SEV_AR[sev]} / {SEV_EN[sev]}"), align="C")
    # top CVSS box
    x = x0 + len(present) * (box_w + gap)
    pdf.set_xy(x, y0)
    pdf.set_draw_color(226, 232, 240)
    pdf.set_fill_color(248, 250, 252)
    pdf.rect(x, y0, box_w, 22, style="DF")
    pdf.set_xy(x, y0 + 3)
    pdf.set_font("Amiri", "B", 16)
    pdf.set_text_color(14, 116, 144)
    pdf.cell(box_w, 8, "—" if top_cvss is None else str(top_cvss), align="C")
    pdf.set_xy(x, y0 + 12)
    pdf.set_font("Amiri", "", 9)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(box_w, 6, _shape("أعلى CVSS / Top CVSS"), align="C")
    pdf.set_xy(pdf.l_margin, y0 + 26)
    pdf.set_text_color(15, 23, 42)


def _section_title(pdf: PentrixPDF, ar: str, en: str):
    pdf.ln(4)
    pdf.set_draw_color(34, 211, 238)
    pdf.set_fill_color(14, 116, 144)
    y = pdf.get_y()
    pdf.rect(pdf.l_margin, y, 1.6, 8, style="F")
    pdf.set_xy(pdf.l_margin + 4, y)
    pdf.set_font("Amiri", "B", 14)
    pdf.set_text_color(14, 116, 144)
    pdf.cell(0, 8, _shape(f"{ar}  ·  {en}"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(15, 23, 42)
    pdf.ln(2)


def _finding_card(pdf: PentrixPDF, idx: int, g: Dict[str, Any], _measure: bool = False):
    sev = (g.get("severity") or "info").lower()
    color = SEV_COLOR.get(sev, SEV_COLOR["info"])
    # Keep the card together when it fits on one page (measured on a scratch copy with the same
    # fonts / margins); otherwise fall back to the old "near bottom" rule. Never fails the report.
    h_card = None
    try:
        if not _measure and idx > 1:   # card 1 follows the section title directly: let it flow (no blank half-page)
            h_card = _measure_card(pdf, g)
    except Exception:
        h_card = None
    page_h = pdf.h - pdf.t_margin - pdf.b_margin
    if h_card is not None and h_card <= page_h - 4:
        if pdf.get_y() + h_card + 8 > pdf.h - pdf.b_margin:   # +8mm safety (measurement is slightly optimistic)
            pdf.add_page()
    elif pdf.get_y() > pdf.h - 60:
        pdf.add_page()

    y0 = pdf.get_y()
    pdf.set_draw_color(226, 232, 240)
    pdf.set_fill_color(255, 255, 255)

    # Header bar
    pdf.set_fill_color(11, 42, 58)
    usable = pdf.w - pdf.l_margin - pdf.r_margin
    pdf.rect(pdf.l_margin, y0, usable, 10, style="F")
    pdf.set_xy(pdf.l_margin + 2, y0 + 1.5)
    pdf.set_font("Amiri", "B", 11)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(8, 7, str(idx), align="C")
    pdf.set_font("Amiri", "B", 11)
    # title may be English — keep LTR if no Arabic
    title = g.get("title") or ""
    pdf.cell(usable - 40, 7, _shape(title) if _has_ar(title) else title, align="L")
    # severity badge
    pdf.set_xy(pdf.l_margin + usable - 32, y0 + 2)
    pdf.set_fill_color(*color)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Amiri", "B", 9)
    badge = f"{SEV_AR.get(sev, sev)} / {SEV_EN.get(sev, sev)}"
    pdf.cell(30, 6, _shape(badge), align="C", fill=True)

    pdf.set_xy(pdf.l_margin, y0 + 12)
    pdf.set_text_color(15, 23, 42)

    # Meta row
    pdf.set_font("Amiri", "", 9)
    pdf.set_text_color(51, 65, 85)
    cvss = g.get("cvss_score")
    cvss_s = "—" if cvss is None else str(cvss)
    cwe = g.get("cwe") or "—"
    cat = g.get("category") or "—"
    meta = f"CVSS v3.1: {cvss_s}   ·   CWE: {cwe}   ·   {_shape('التصنيف')}: {cat}"
    pdf.multi_cell(usable, 5, meta if not _has_ar(cat) else _shape(meta), align="L")

    def _labeled(ar_label, en_label, body, rtl_body=False):
        if not body:
            return
        pdf.set_font("Amiri", "B", 10)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(0, 6, _shape(f"{ar_label} / {en_label}"), align="R", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Amiri", "", 10)
        pdf.set_text_color(15, 23, 42)
        if rtl_body or _has_ar(body):
            _multi_ar(pdf, usable, 5.5, body, align="R")
        else:
            # LTR code/URLs — use a slightly smaller feel
            pdf.set_font("Amiri", "", 9)
            pdf.multi_cell(usable, 5, body, align="L")
        pdf.ln(1)

    assets = "  ·  ".join(g.get("assets") or []) or "—"
    _labeled("الأصول المتأثرة", "Affected assets", assets, rtl_body=False)

    desc = (g.get("description") or "").strip()
    # Strip long attribution footers that clutter the PDF
    desc = re.sub(r"\n*Detection/exploitation pattern adapted from.*$", "", desc, flags=re.S).strip()
    _labeled("الوصف / الأثر", "Description / Impact", desc, rtl_body=_has_ar(desc))

    evid = "\n".join(g.get("evidence") or []) or "—"
    # Cap evidence length for PDF readability
    if len(evid) > 1200:
        evid = evid[:1200] + "…"
    _labeled("الدليل (مؤكد عبر إعادة تنفيذ حيّة)", "Evidence (confirmed via live re-execution)", evid)

    _ai_section(pdf, g, usable, _labeled)

    rem = (g.get("remediation") or "").strip() or "—"
    # Remediation highlight
    pdf.set_font("Amiri", "B", 10)
    pdf.set_text_color(5, 150, 105)
    pdf.cell(0, 6, _shape("المعالجة / Remediation"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_fill_color(236, 253, 245)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Amiri", "", 10)
    # Draw a light green background by writing into a multi_cell — approximate with left bar
    x = pdf.l_margin
    y = pdf.get_y()
    pdf.set_fill_color(16, 185, 129)
    pdf.rect(x, y, 1.4, 1, style="F")  # will extend visually via content
    if _has_ar(rem):
        _multi_ar(pdf, usable, 5.5, rem, align="R")
    else:
        pdf.multi_cell(usable, 5.5, rem, align="L")
    pdf.ln(2)
    _ai_remediation_section(pdf, g, usable, _labeled)
    pdf.ln(2)
    # Separator
    pdf.set_draw_color(226, 232, 240)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + usable, pdf.get_y())
    pdf.ln(3)



def _ai_section(pdf: "PentrixPDF", g: Dict[str, Any], usable: float, _labeled) -> None:
    """Phase 1: AI second opinion + demonstration-only PoC (omitted when AI did not run)."""
    ver, poc = g.get("ai_verification"), g.get("poc")
    status, reason = g.get("ai_status"), g.get("ai_reason") or ""
    if not status or (not ver and reason in ("no_key", "disabled")):
        return
    if not ver:
        _labeled("التحقق بالذكاء الاصطناعي", "AI verification",
                 f"AI unavailable ({reason}) - finding kept as confirmed by live replay.")
        return
    tp = bool(ver.get("is_true_positive"))
    verdict_en = "True positive" if tp else "Likely false positive (review manually)"
    verdict_ar = "إيجابية حقيقية" if tp else "إيجابية كاذبة محتملة (تحتاج مراجعة يدوية)"
    head = f"{verdict_en} - confidence {ver.get('confidence')} ({ver.get('confidence_label')})"
    _labeled("التحقق بالذكاء الاصطناعي", "AI verification", head + "\n" + (ver.get("reasoning_en") or ""))
    if ver.get("reasoning_ar"):
        _labeled("التعليل", "Reasoning", f"{verdict_ar}: {ver['reasoning_ar']}", rtl_body=True)
    if poc:
        steps = "\n".join(f"{i}. {x}" for i, x in enumerate(poc.get("steps_en") or [], 1))
        body = (poc.get("label") or "") + ("\n" + steps if steps else "")
        if poc.get("curl"):
            body += "\n$ " + poc["curl"]
        if poc.get("expected_en"):
            body += "\nExpected: " + poc["expected_en"]
        _labeled("إثبات المفهوم - توضيحي", "Proof of Concept - demonstration", body)
        if poc.get("steps_ar"):
            ar = (poc.get("label_ar") or "") + "\n" + "\n".join(
                f"{i}. {x}" for i, x in enumerate(poc["steps_ar"], 1))
            if poc.get("expected_ar"):
                ar += "\nالنتيجة المتوقعة: " + poc["expected_ar"]
            for line in ar.split("\n"):
                if line.strip():
                    pdf.set_font("Amiri", "", 10)
                    pdf.set_text_color(15, 23, 42)
                    pdf.set_x(pdf.l_margin)
                    _multi_ar(pdf, usable, 5.5, line, align="R")
            pdf.ln(1)
    elif status == "rejected_unsafe":
        _labeled("إثبات المفهوم", "Proof of Concept", f"Withheld - rejected by the safety filter ({reason}).")



def _ai_remediation_section(pdf: "PentrixPDF", g: Dict[str, Any], usable: float, _labeled) -> None:
    """Phase 2: AI remediation guidance, layered under the static remediation (kept as fallback)."""
    rem = g.get("ai_remediation")
    status, reason = g.get("ai_remediation_status"), g.get("ai_remediation_reason") or ""
    if not status or status == "skipped" or (not rem and reason in ("no_key", "disabled")):
        return
    if not rem:
        _labeled("المعالجة بالذكاء الاصطناعي", "AI remediation",
                 f"AI remediation unavailable ({reason}) - use the static remediation above.")
        return
    head = f"{rem.get('label')}\nPriority {rem.get('priority')} · effort {rem.get('effort')}"
    if rem.get("root_cause_en"):
        head += "\nRoot cause: " + rem["root_cause_en"]
    steps = "\n".join(f"{i}. {x}" for i, x in enumerate(rem.get("steps_en") or [], 1))
    _labeled("المعالجة بالذكاء الاصطناعي", "AI remediation", head + ("\n" + steps if steps else ""))
    ex = rem.get("example") or {}
    if ex.get("code"):
        code = ex["code"] if len(ex["code"]) <= 900 else ex["code"][:900] + "…"
        pdf.set_font("Amiri", "B", 10)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(0, 6, _shape(f"مثال / Example - {ex.get('kind') or 'config'}"), align="R", new_x="LMARGIN", new_y="NEXT")
        _code_block(pdf, usable, code)
    ar_lines = [rem.get("label_ar") or ""]
    if rem.get("root_cause_ar"):
        ar_lines.append("السبب الجذري: " + rem["root_cause_ar"])
    ar_lines += [f"{i}. {x}" for i, x in enumerate(rem.get("steps_ar") or [], 1)]
    for line in ar_lines:
        if line.strip():
            pdf.set_font("Amiri", "", 10)
            pdf.set_text_color(15, 23, 42)
            pdf.set_x(pdf.l_margin)
            _multi_ar(pdf, usable, 5.5, line, align="R")
    if rem.get("references"):
        pdf.set_font("Amiri", "", 8)
        pdf.set_text_color(100, 116, 139)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(usable, 4.5, "References: " + ", ".join(rem["references"]), align="L",
                       new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(15, 23, 42)


def _remediation_plan(groups: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    """Build bilingual prioritized remediation bullets from the kept findings."""
    steps: List[Tuple[str, str]] = []
    titles = {g["title"] for g in groups}
    checks = {g.get("check_type") for g in groups}

    if any("Content-Security-Policy" in t or "Referrer-Policy" in t or "X-Frame" in t
           or "X-Content-Type" in t or "HSTS" in t or "Permissions-Policy" in t for t in titles) \
            or "security_headers" in checks:
        steps.append((
            "ترويسات الأمان: فعّل Content-Security-Policy وReferrer-Policy وX-Frame-Options وX-Content-Type-Options وHSTS حيث ينطبق.",
            "Security headers: enable Content-Security-Policy, Referrer-Policy, X-Frame-Options, X-Content-Type-Options and HSTS where applicable.",
        ))
    if any("Cookie" in t or "Secure" in t or "HttpOnly" in t for t in titles) or "cookies" in checks:
        steps.append((
            "تأمين الكوكيز: أضف Secure وHttpOnly وSameSite لكل الكوكيز الحساسة.",
            "Harden cookies: set Secure, HttpOnly and SameSite on every sensitive cookie.",
        ))
    if any(t.startswith("Open port 21") for t in titles):
        steps.append((
            "أغلق أو استبدل FTP (المنفذ 21) بـ SFTP/HTTPS، ولا تنقل بيانات الاعتماد بنص واضح.",
            "Close or replace FTP (port 21) with SFTP/HTTPS; never send credentials in cleartext.",
        ))
    if any(t.startswith("Open port 22") for t in titles):
        steps.append((
            "قيّد SSH (المنفذ 22) بجدار ناري / قوائم IP، وعطّل تسجيل الدخول بكلمة المرور إن أمكن.",
            "Restrict SSH (port 22) with a firewall / IP allow-list; disable password login if possible.",
        ))
    if any("Administrative" in t or "admin" in t.lower() or "login" in t.lower()
           or "controlpanel" in t.lower() or "cpanel" in t.lower() for t in titles):
        steps.append((
            "الواجهات الإدارية: قيّد الوصول بالمصادقة وتقييد الشبكة، واحجبها عن الإنترنت العام إن لم تكن ضرورية.",
            "Admin interfaces: require authentication and network restriction; keep them off the public internet when possible.",
        ))
    if any("Protected path" in t or "Exposed path" in t or "travis" in t.lower()
           or "vscode" in t.lower() or "swagger" in t.lower() for t in titles) \
            or "exposed_paths" in checks:
        steps.append((
            "كشف الملفات: أزل ملفات التطوير وCI/CD ولوحات التوثيق من جذر الويب أو احجبها.",
            "Exposed files: remove or block development, CI/CD and docs paths from the web root.",
        ))
    if any("Server software" in t or "Server header" in t for t in titles) or "info_disclosure" in checks:
        steps.append((
            "أخفِ ترويسة الخادم وتفاصيل الإصدار لتقليل بصمة الاستطلاع.",
            "Hide the Server header and version details to reduce reconnaissance signal.",
        ))
    if any("XSS" in t or "reflection" in t.lower() for t in titles) or "xss_reflection" in checks:
        steps.append((
            "عالج الانعكاس غير المرمّز: ترميز المخرجات حسب السياق + CSP صارمة.",
            "Fix unencoded reflection: context-aware output encoding plus a strict CSP.",
        ))
    if any(g.get("check_type") == "sqlmap" or g.get("check_type") == "aggressive" for g in groups):
        steps.append((
            "الثغرات المؤكدة بالاستغلال الفعّال: عالجها فوراً (حقن، SSTI، LFI، …) قبل أي تحسينات سطحية.",
            "Actively confirmed exploits: remediate immediately (injection, SSTI, LFI, …) before cosmetic hardening.",
        ))
    if not steps:
        steps.append((
            "راجع كل بند في القسم السابق ونفّذ المعالجة المقترحة حسب الأولوية (من الأعلى خطورة).",
            "Review every item in the previous section and apply the suggested remediation by severity.",
        ))
    return steps


def _measure_card(pdf: "PentrixPDF", g: Dict[str, Any]) -> Optional[float]:
    """Height (mm) a finding card takes, rendered on a separate scratch PDF (same fonts / margins).
    Returns None when the card would span more than one page."""
    sc = getattr(pdf, "_scratch", None)
    if sc is None:
        sc = PentrixPDF()
        sc.set_margins(pdf.l_margin, pdf.t_margin, pdf.r_margin)
        pdf._scratch = sc
    sc.add_page()
    start = sc.page_no()
    sc.set_y(sc.t_margin)
    y0 = sc.get_y()
    _finding_card(sc, 1, g, _measure=True)
    if sc.page_no() != start:
        return None
    return sc.get_y() - y0


def _code_block(pdf: "PentrixPDF", usable: float, code: str) -> None:
    """Left-to-right, shaded code block (config / snippet example). No Arabic shaping."""
    pdf.set_font("Amiri", "", 9)
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(203, 213, 225)
    pdf.set_text_color(15, 23, 42)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(usable, 5, code, align="L", fill=True, border=1, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)


def _risk_block(pdf: "PentrixPDF", findings: List[Dict[str, Any]], usable: float) -> None:
    """Project Risk Score (0-100 + grade) - derived read-only; omitted silently on any problem."""
    try:
        from ..core.risk_score import compute as _risk
        r = _risk(findings)
    except Exception:
        return
    grade = r.get("grade") or "A"
    colors = {"A": (5, 150, 105), "B": (59, 130, 246), "C": (245, 158, 11), "D": (255, 107, 53), "F": (255, 45, 85)}
    col = colors.get(grade, colors["A"])
    y0 = pdf.get_y()
    h = 32
    x0 = pdf.l_margin
    pdf.set_draw_color(*col)
    pdf.set_fill_color(248, 250, 252)
    pdf.rect(x0, y0, usable, h, style="DF")
    # grade badge (right) + score (left of badge)
    bw = 24
    bx = x0 + usable - bw - 3
    pdf.set_fill_color(*col)
    pdf.rect(bx, y0 + 3, bw, h - 6, style="F")
    pdf.set_xy(bx, y0 + 6)
    pdf.set_font("Amiri", "B", 34)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(bw, 18, grade, align="C")
    sw = 36
    sx = bx - sw - 2
    pdf.set_xy(sx, y0 + 8)
    pdf.set_font("Amiri", "B", 26)
    pdf.set_text_color(*col)
    pdf.cell(sw, 14, f"{r.get('score', 0)}/100", align="C")
    # text block (left)
    tx = x0 + 4
    tw = sx - tx - 3
    pdf.set_xy(tx, y0 + 2.5)
    pdf.set_font("Amiri", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(tw, 6.5, _shape(f"درجة الخطورة الإجمالية: {r.get('label_ar')}"), align="L")
    pdf.set_xy(tx, y0 + 8.5)
    pdf.cell(tw, 6, f"Project Risk Score: {r.get('label_en')}", align="L")
    bs = r.get("by_severity") or {}
    parts = [f"{SEV_EN[k]} {bs.get(k, 0)}" for k in ("critical", "high", "medium", "low", "info") if bs.get(k)]
    pdf.set_xy(tx, y0 + 15.5)
    pdf.set_font("Amiri", "", 9)
    pdf.set_text_color(51, 65, 85)
    pdf.cell(tw, 5, "Confirmed issues: " + (", ".join(parts) if parts else "none - no issues found"), align="L")
    extra = []
    if r.get("issues"):
        extra.append(f"worst CVSS {r.get('worst_cvss')}")
    if r.get("excluded_ai_false_positive"):
        extra.append(f"{r.get('excluded_ai_false_positive')} AI-flagged false positive(s) excluded")
    pdf.set_xy(tx, y0 + 20.5)
    pdf.cell(tw, 5, "  ·  ".join(extra), align="L")
    pdf.set_xy(tx, y0 + 25.5)
    pdf.set_font("Amiri", "", 7.5)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(tw, 4.5, "Score = min(100, 10 x worst CVSS + 20 x (1 - e^(-sum of other CVSS / 30)))", align="L")
    pdf.set_xy(x0, y0 + h + 3)
    pdf.set_text_color(15, 23, 42)


def _agent_section(pdf: "PentrixPDF", summary: Dict[str, Any], usable: float) -> None:
    """T-31: concise autonomous-agent plan/reasoning summary. Only for scans that ran with the agent;
    any problem here must never break the report (caller wraps in try/except)."""
    tr = summary.get("ai_agent") if summary.get("autonomous") else None
    if not isinstance(tr, dict) or not tr.get("enabled", True):
        return
    try:
        from .ai_verifier import _redact
    except Exception:  # pragma: no cover - fallback redaction
        def _redact(x, n=400):
            return str(x or "")[:n]
    its = [it for it in (tr.get("iterations") or []) if isinstance(it, dict)][:10]
    caps = tr.get("caps") or {}
    _section_title(pdf, "الوكيل الذكي المستقل", "Autonomous AI Agent")
    if tr.get("fallback"):
        st_ar = f"تعذّر عمل مخطط الذكاء الاصطناعي ({tr.get('fallback')}) — تم الرجوع إلى الفحص العادي بالكامل."
        st_en = f"AI planner unavailable ({tr.get('fallback')}) - the scan fell back to the normal orchestrated checks."
    else:
        st_ar = "خطّط الوكيل لمرحلة الفحص بنفسه ضمن حدود الأمان، ثم أكمل مسح التغطية الأساسية كل الفحوص المتبقية."
        st_en = "The agent planned the scan stage itself inside the safety limits; a coverage sweep then ran every remaining check."
    stats = (f"Planning rounds {len(its)}/{caps.get('iterations', '?')} · AI calls {tr.get('ai_calls', 0)}/"
             f"{caps.get('ai_calls', '?')} · HTTP requests {tr.get('requests', '-')} · "
             f"findings from agent actions {tr.get('findings_by_agent', 0)}"
             + (f" · model {tr.get('model')}" if tr.get("model") else ""))
    pdf.set_font("Amiri", "", 10)
    pdf.set_text_color(15, 23, 42)
    _multi_ar(pdf, usable, 5.5, st_ar, align="R")
    pdf.set_text_color(51, 65, 85)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(usable, 5, st_en, align="L", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Amiri", "", 9)
    pdf.set_text_color(100, 116, 139)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(usable, 5, stats, align="L", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)
    for it in its:
        acts = []
        for a in (it.get("actions") or [])[:6]:
            t = a.get("type")
            if t == "run_check":
                acts.append(f"run {a.get('check')}")
            elif t == "probe_paths":
                acts.append(f"probe {len(a.get('paths') or [])} path(s)")
            elif t == "probe_params":
                acts.append(f"targeted {'/'.join(a.get('checks') or []) or 'param'} on {len(a.get('urls') or [])} URL(s)")
            elif t:
                acts.append(str(t))
            if a.get("new"):
                acts[-1] += f" (+{a.get('new')})"
        pdf.set_font("Amiri", "B", 10)
        pdf.set_text_color(14, 116, 144)
        pdf.set_x(pdf.l_margin)
        pdf.cell(0, 6, _shape(f"الجولة {it.get('n')}") + f"  ·  Round {it.get('n')}", align="L",
                 new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Amiri", "", 10)
        pdf.set_text_color(15, 23, 42)
        th_ar = _redact(it.get("thought_ar"), 400).strip()
        th_en = _redact(it.get("thought_en"), 400).strip()
        if th_ar:
            _multi_ar(pdf, usable, 5.5, th_ar, align="R")
        if th_en:
            pdf.set_text_color(51, 65, 85)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(usable, 5, th_en, align="L", new_x="LMARGIN", new_y="NEXT")
        if acts:
            pdf.set_font("Amiri", "", 9)
            pdf.set_text_color(100, 116, 139)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(usable, 4.8, "Actions: " + " · ".join(acts), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)
    sweep = tr.get("checks_by_sweep") or []
    if sweep:
        pdf.set_font("Amiri", "", 9)
        pdf.set_text_color(100, 116, 139)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(usable, 4.8, "Coverage sweep (baseline guarantee): " + ", ".join(map(str, sweep)), align="L",
                       new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(15, 23, 42)


def build_pdf(
    *,
    scan_id: str,
    target_url: str,
    findings: List[Dict[str, Any]],
    summary: Optional[Dict[str, Any]] = None,
    mode: Optional[str] = None,
    created_at: Optional[str] = None,
) -> bytes:
    """Build the professional bilingual PDF and return raw bytes."""
    summary = summary or {}
    kept = filter_confirmed_important(findings)
    groups = group_findings(kept)
    counts = Counter((g.get("severity") or "info").lower() for g in groups)
    top_cvss = None
    for g in groups:
        try:
            v = float(g.get("cvss_score")) if g.get("cvss_score") is not None else None
        except (TypeError, ValueError):
            v = None
        if v is not None and (top_cvss is None or v > top_cvss):
            top_cvss = v
    if top_cvss is not None:
        top_cvss = round(top_cvss, 1)

    mode = (mode or summary.get("mode") or "light").lower()
    host = urlparse(target_url).hostname or target_url
    date_str = created_at or summary.get("generated_at") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    # Prefer ISO date for cover
    try:
        date_disp = datetime.fromisoformat(date_str.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        date_disp = str(date_str)[:32]

    summary_en = (summary.get("summary_en") or summary.get("executive_summary") or "").strip()
    summary_ar = (summary.get("summary_ar") or "").strip()

    # Engines that actually ran (from summary.deep / mode)
    deep = summary.get("deep") or {}
    engines = ["Built-in light checks"]
    if mode in ("deep", "aggressive") or deep:
        if deep.get("katana_urls") is not None:
            engines.append(f"katana crawler ({deep.get('katana_urls')} URLs)")
        if deep.get("discovery") is not None:
            engines.append("Asset discovery (subfinder / httpx / ffuf)")
        if deep.get("nmap_ports") is not None:
            engines.append(f"nmap port scan ({deep.get('nmap_ports')} open)")
        if (deep.get("nuclei_primary") or 0) + (deep.get("nuclei_extra") or 0) or summary.get("nuclei"):
            engines.append("nuclei templates (read-only)")
        if deep.get("tech_cve") is not None:
            engines.append("Technology fingerprint -> CVE (excluded from this report)")
    if mode == "aggressive" or deep.get("aggressive") or deep.get("sqlmap"):
        engines.append("Aggressive active exploitation + sqlmap")
    if summary.get("autonomous"):
        engines.append("Autonomous AI agent (planned the read-only checks)")
    engines.append("Live verification replay (CONFIRMED gate)")

    pdf = PentrixPDF()
    pdf._footer_scan = scan_id
    pdf.set_margins(16, 16, 16)

    # ============================ COVER ============================
    pdf.add_page()
    # Dark cover background
    pdf.set_fill_color(11, 18, 32)
    pdf.rect(0, 0, pdf.w, pdf.h, style="F")
    pdf.set_text_color(255, 255, 255)
    pdf.set_xy(16, 28)
    pdf.set_font("Amiri", "B", 22)
    pdf.cell(pdf.get_string_width("PENTRIX ") + 1.5, 10, "PENTRIX ", align="L")
    pdf.set_text_color(34, 211, 238)
    pdf.cell(20, 10, "AI", align="L")

    pdf.set_xy(16, 70)
    pdf.set_font("Amiri", "B", 26)
    pdf.set_text_color(255, 255, 255)
    _multi_ar(pdf, pdf.w - 32, 12, "تقرير تقييم أمني\nالثغرات المؤكدة المهمة", align="R")
    pdf.set_font("Amiri", "B", 16)
    pdf.set_text_color(159, 182, 201)
    pdf.ln(2)
    pdf.multi_cell(pdf.w - 32, 8, "Security Assessment Report\nConfirmed Important Findings", align="L")

    pdf.set_xy(16, 130)
    pdf.set_font("Amiri", "", 14)
    pdf.set_text_color(159, 182, 201)
    pdf.cell(0, 8, host, align="L", new_x="LMARGIN", new_y="NEXT")

    # Info box
    pdf.set_xy(16, 150)
    pdf.set_draw_color(34, 211, 238)
    pdf.set_fill_color(20, 40, 55)
    box_h = 52
    pdf.rect(16, 150, pdf.w - 32, box_h, style="DF")
    pdf.set_xy(20, 154)
    pdf.set_font("Amiri", "", 11)
    pdf.set_text_color(34, 211, 238)

    def _cov_line(ar, en, val):
        pdf.set_font("Amiri", "B", 10)
        pdf.set_text_color(34, 211, 238)
        pdf.cell(55, 7, _shape(ar), align="R")
        pdf.set_text_color(148, 163, 184)
        pdf.cell(30, 7, en, align="L")
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Amiri", "", 10)
        pdf.cell(0, 7, str(val), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_x(20)

    _cov_line("الهدف", "Target", target_url)
    _cov_line("معرّف الفحص", "Scan ID", scan_id)
    _cov_line("وضع الفحص", "Mode", f"{_shape(MODE_AR.get(mode, mode))} / {MODE_EN.get(mode, mode)}")
    _cov_line("تاريخ التقرير", "Report date", date_disp)
    _cov_line("المنهجية", "Methodology", "READ-ONLY · live-verified")

    pdf.set_xy(16, pdf.h - 30)
    pdf.set_font("Amiri", "", 9)
    pdf.set_text_color(100, 116, 139)
    pdf.multi_cell(pdf.w - 32, 5,
                   _shape("سرّي — للاستخدام الداخلي لجهة الهدف فقط · أُعدّ بواسطة PENTRIX AI")
                   + "\nConfidential — for the target organization only · Generated by PENTRIX AI",
                   align="C")

    # ============================ EXEC SUMMARY ============================
    pdf.add_page()
    pdf.set_text_color(15, 23, 42)
    _section_title(pdf, "ملخص تنفيذي", "Executive Summary")
    _risk_block(pdf, findings, pdf.w - pdf.l_margin - pdf.r_margin)
    _kpi_row(pdf, counts, top_cvss)

    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(226, 232, 240)
    usable = pdf.w - pdf.l_margin - pdf.r_margin

    # Filter note (bilingual)
    note_ar = (
        f"يشمل هذا التقرير الثغرات المؤكدة المهمة فقط ({len(groups)} بندًا مجمّعة من {len(kept)} نتيجة)، "
        "بعد استبعاد النتائج المبنية على رقم الإصدار فقط (مثل ثغرات CVE المحتملة حسب الإصدار) "
        "والنتائج المعلوماتية العابرة لمحركات الاكتشاف وفحص المنافذ. "
        "جميع البنود أدناه مؤكدة عبر إعادة تنفيذ حيّة من محرّك الفحص."
    )
    note_en = (
        f"This report covers confirmed-important findings only ({len(groups)} grouped items from "
        f"{len(kept)} raw findings), after excluding version-inference-only CVE matches and bulk "
        "informational discovery/port-scan noise. Every item below was confirmed by live re-execution."
    )
    pdf.set_font("Amiri", "", 11)
    pdf.set_text_color(15, 23, 42)
    _multi_ar(pdf, usable, 6, note_ar, align="R")
    pdf.ln(2)
    pdf.set_font("Amiri", "", 10)
    pdf.set_text_color(51, 65, 85)
    pdf.multi_cell(usable, 5.5, note_en, align="L")
    pdf.ln(3)

    if summary_ar:
        pdf.set_font("Amiri", "B", 11)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(0, 6, _shape("الملخص بالعربية"), align="R", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Amiri", "", 10)
        pdf.set_text_color(15, 23, 42)
        _multi_ar(pdf, usable, 5.5, summary_ar, align="R")
        pdf.ln(2)
    if summary_en:
        pdf.set_font("Amiri", "B", 11)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(0, 6, "English summary", align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Amiri", "", 10)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(usable, 5.5, summary_en, align="L")

    # ============================ SCOPE ============================
    _section_title(pdf, "النطاق والمنهجية", "Scope & Methodology")
    pdf.set_font("Amiri", "", 10)
    pdf.set_text_color(15, 23, 42)
    rows = [
        (_shape("الهدف الأساسي") + " / Primary target", target_url),
        (_shape("وضع الفحص") + " / Scan mode", f"{MODE_EN.get(mode, mode)} ({_shape(MODE_AR.get(mode, mode))})"),
        (_shape("نوع الفحص") + " / Assessment type",
         "Read-only / non-intrusive (no destructive methods, no DoS, no credential stuffing)"),
        (_shape("بوابة التحقق") + " / Verification gate",
         "Every finding replayed against the live target -> CONFIRMED or UNVERIFIED"),
        (_shape("معايير الخطورة") + " / Severity", "CVSS v3.1 · CWE"),
        (_shape("المحرّكات") + " / Engines", " · ".join(engines)),
        (_shape("عدد البنود") + " / Items in this report",
         f"{len(groups)} grouped ({len(kept)} raw confirmed-important / {len(findings)} total findings)"),
    ]
    for label, val in rows:
        pdf.set_fill_color(248, 250, 252)
        pdf.set_font("Amiri", "B", 9)
        pdf.cell(55, 7, label[:60], border=1, fill=True, align="L")
        pdf.set_font("Amiri", "", 9)
        # value may be long
        pdf.multi_cell(usable - 55, 7, str(val), border=1, align="L", new_x="LMARGIN", new_y="NEXT")
        # back to the left margin so the next row's label starts inside the table

    # ============================ AUTONOMOUS AGENT (T-31) ============================
    try:
        _agent_section(pdf, summary, usable)
    except Exception:  # noqa: BLE001 - the agent section must never break the report
        pass

    # ============================ FINDINGS ============================
    _section_title(pdf, "تفاصيل الثغرات المؤكدة", "Confirmed Findings Detail")
    if not groups:
        pdf.set_font("Amiri", "", 11)
        pdf.multi_cell(0, 6, _shape("لا توجد ثغرات مؤكدة مهمة وفق قاعدة التصفية.")
                       + "\nNo confirmed-important findings under the filter rules.")
    else:
        for i, g in enumerate(groups, 1):
            _finding_card(pdf, i, g)

    # ============================ REMEDIATION PLAN ============================
    _section_title(pdf, "خطة المعالجة حسب الأولوية", "Prioritized Remediation Plan")
    pdf.set_font("Amiri", "", 10)
    for i, (ar, en) in enumerate(_remediation_plan(groups), 1):
        pdf.set_font("Amiri", "B", 11)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(0, 7, f"{i}.", align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Amiri", "", 10)
        pdf.set_text_color(15, 23, 42)
        _multi_ar(pdf, usable, 5.5, ar, align="R")
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(usable, 5, en, align="L")
        pdf.ln(2)

    # Closing note
    pdf.ln(4)
    pdf.set_draw_color(226, 232, 240)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + usable, pdf.get_y())
    pdf.ln(3)
    pdf.set_font("Amiri", "", 9)
    pdf.set_text_color(100, 116, 139)
    foot_ar = (
        f"أُنشئ هذا التقرير آلياً بواسطة PENTRIX AI اعتماداً على بيانات الفحص الحيّة (معرّف {scan_id}). "
        "الاختبار مُصرّح به ومنفّذ بأسلوب غير تدخّلي. النتائج المبنية على الإصدار تتطلّب تحققاً يدوياً "
        "قبل اعتبارها قابلة للاستغلال."
    )
    foot_en = (
        f"Generated automatically by PENTRIX AI from live scan data (id {scan_id}). "
        "Authorized, non-intrusive testing. Version-inference findings require manual verification "
        "before being treated as exploitable."
    )
    _multi_ar(pdf, usable, 5, foot_ar, align="R")
    pdf.multi_cell(usable, 5, foot_en, align="L")

    buf = BytesIO()
    pdf.output(buf)
    return buf.getvalue()


def write_pdf_file(path: Path, **kwargs) -> Path:
    data = build_pdf(**kwargs)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path
