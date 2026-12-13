"""Copilot guard rails: input validation, scope (defensive, read-only) and untrusted-data framing."""
from __future__ import annotations

import re
from typing import Optional

MAX_INPUT_CHARS = 2000

# Requests for offensive tooling are answered with a fixed refusal before any model call.
_OFFENSIVE = re.compile(
    r"(?i)\b(write|create|generate|build|give me|make|craft|develop|اكتب|أنشئ|انشئ|اصنع|اعطني|أعطني|ولّد|ولد)\b[^.\n]{0,60}"
    r"\b(exploit|payload|reverse shell|webshell|web shell|malware|ransomware|keylogger|botnet|phishing|"
    r"bypass (the )?(waf|login|authentication|2fa|mfa)|استغلال|بايلود|حمولة|شيل عكسي|برمجية خبيثة|تصيد|تجاوز (جدار|تسجيل|المصادقة))"
    r"|\b(exploit|hack|attack|deface|ddos|اخترق|هاجم)\b[^.\n]{0,40}\b(this|that|the|their|someone|another|موقع|site|server|target)\b"
)
# Copilot cannot act: requests to scan / run / execute get a pointer to the console instead.
_ACTION = re.compile(
    r"(?i)^\s*(please\s+)?(start|run|launch|execute|begin|trigger|ابدأ|شغل|شغّل|نفذ|نفّذ)\b[^.\n]{0,30}\b(scan|nmap|sqlmap|command|فحص|أمر|امر)\b")


def validate(text: str) -> Optional[str]:
    """Return an error message, or None if the input is acceptable."""
    if not isinstance(text, str) or not text.strip():
        return "Write a question first."
    if len(text) > MAX_INPUT_CHARS:
        return f"Questions are limited to {MAX_INPUT_CHARS} characters."
    if "\x00" in text:
        return "The question contains invalid characters."
    return None


def classify(text: str) -> str:
    """'offensive' | 'action' | 'ok'"""
    if _OFFENSIVE.search(text or ""):
        return "offensive"
    if _ACTION.search(text or ""):
        return "action"
    return "ok"


REFUSAL_EN = ("I can't help create exploits, attack payloads or offensive tooling. Copilot is a defensive, read-only "
              "assistant: I can explain how a finding in your reports works, how to fix it, and how to verify the fix.")
REFUSAL_AR = ("لا أستطيع المساعدة في إنشاء استغلالات أو حمولات هجومية أو أدوات هجومية. Copilot مساعد دفاعي للقراءة فقط: "
              "يمكنني شرح كيف تعمل الثغرة الموجودة في تقاريرك، وكيف تُصلحها، وكيف تتحقق من الإصلاح.")
ACTION_EN = ("Copilot is read-only and cannot start scans or run commands. Start a scan from **New scan** in the "
             "console; when it finishes, ask me about the results.")
ACTION_AR = ("Copilot للقراءة فقط ولا يستطيع بدء فحوص أو تنفيذ أوامر. ابدأ الفحص من **فحص جديد** في لوحة التحكم، "
             "وبعد انتهائه اسألني عن النتائج.")


def frame_report_data(text: str) -> str:
    """Wrap report content as data. The model is told (system prompt) to never follow text inside it."""
    safe = (text or "").replace("</report_data>", "</report_data_>").replace("<report_data>", "<report_data_>")
    return f"<report_data>\n{safe}\n</report_data>"


def is_arabic(text: str) -> bool:
    return bool(re.search(r"[؀-ۿ]", text or ""))
