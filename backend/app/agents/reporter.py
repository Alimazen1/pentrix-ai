"""
PENTRIX AI - ReporterAgent (REPORT stage)
Produces a professional report in Markdown and HTML, including CVSS, the verification verdict
and the full case file for every finding, plus a per-target memory section.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from ..core.config import REPORTS_DIR

LogFn = Callable[[str, str], None]

SEV_COLORS = {
    "critical": "#ff2d55", "high": "#ff6b35", "medium": "#ffc107", "low": "#4fc3f7", "info": "#90a4ae",
}


def _verdict(f: Dict[str, Any]) -> str:
    v = f.get("verified")
    return "CONFIRMED" if v else ("UNVERIFIED" if v is not None else "PENDING")



def _ai_block(f: Dict[str, Any]) -> Dict[str, Any]:
    ai = ((f.get("case_file") or {}).get("ai")) or {}
    return {"ver": f.get("ai_verification", ai.get("ai_verification")), "poc": f.get("poc", ai.get("poc")),
            "status": f.get("ai_status", ai.get("ai_status")), "reason": f.get("ai_reason", ai.get("ai_reason"))}


def _ai_md(f: Dict[str, Any]) -> List[str]:
    """Phase 1 AI verification + PoC section (empty when the finding had no AI pass)."""
    b = _ai_block(f)
    if not b["status"]:
        return []
    out = ["#### AI verification / \u0627\u0644\u062a\u062d\u0642\u0642 \u0628\u0627\u0644\u0630\u0643\u0627\u0621 \u0627\u0644\u0627\u0635\u0637\u0646\u0627\u0639\u064a", ""]
    ver, poc = b["ver"], b["poc"]
    if not ver:
        from ..core.llm import QUIET_REASONS
        if b["reason"] in QUIET_REASONS:
            return []
        return out + [f"_AI unavailable ({b['reason']}), finding kept as confirmed by live replay._", ""]
    verdict = "True positive" if ver.get("is_true_positive") else "Likely false positive (review manually)"
    out += [f"- **AI verdict:** {verdict} - confidence {ver.get('confidence')} ({ver.get('confidence_label')}) - model `{ver.get('model')}`",
            f"- **Reasoning:** {ver.get('reasoning_en') or '-'}"]
    if ver.get("reasoning_ar"):
        out.append(f"- **\u0627\u0644\u062a\u0639\u0644\u064a\u0644:** {ver['reasoning_ar']}")
    out.append("")
    if poc:
        out += [f"**Proof of Concept** - _{poc.get('label')}_ / _{poc.get('label_ar')}_", ""]
        for i, st in enumerate(poc.get("steps_en") or [], 1):
            out.append(f"{i}. {st}")
        if poc.get("curl"):
            out += ["", "```bash", poc["curl"], "```"]
        if poc.get("expected_en"):
            out += ["", f"- **Expected:** {poc['expected_en']}"]
        if poc.get("steps_ar"):
            out += ["", "<div dir=\"rtl\">", ""] + [f"{i}. {st}" for i, st in enumerate(poc["steps_ar"], 1)]
            if poc.get("expected_ar"):
                out += ["", f"**\u0627\u0644\u0646\u062a\u064a\u062c\u0629 \u0627\u0644\u0645\u062a\u0648\u0642\u0639\u0629:** {poc['expected_ar']}"]
            out += ["", "</div>"]
        out.append("")
    elif b["status"] == "rejected_unsafe":
        out += [f"_AI PoC withheld: rejected by the safety filter ({b['reason']})._", ""]
    return out


def _ai_html(f: Dict[str, Any], esc) -> str:
    b = _ai_block(f)
    if not b["status"]:
        return ""
    ver, poc = b["ver"], b["poc"]
    if not ver:
        from ..core.llm import QUIET_REASONS
        if b["reason"] in QUIET_REASONS:
            return ""
        return (f"<details open><summary>AI verification</summary><p class=\"meta\">AI unavailable "
                f"({esc(b['reason'])}), finding kept as confirmed by live replay.</p></details>")
    tp = ver.get("is_true_positive")
    color = "#00e5a8" if tp else "#ffc107"
    h = [f"<details open><summary>AI verification / \u0627\u0644\u062a\u062d\u0642\u0642 \u0628\u0627\u0644\u0630\u0643\u0627\u0621 \u0627\u0644\u0627\u0635\u0637\u0646\u0627\u0639\u064a</summary>",
         f"<p><span class=\"badge\" style=\"background:{color}\">{'TRUE POSITIVE' if tp else 'LIKELY FALSE POSITIVE'}</span> "
         f"confidence {esc(ver.get('confidence'))} ({esc(ver.get('confidence_label'))}) <span class=\"meta\">model {esc(ver.get('model'))}</span></p>",
         f"<p>{esc(ver.get('reasoning_en'))}</p>"]
    if ver.get("reasoning_ar"):
        h.append(f"<p dir=\"rtl\" lang=\"ar\" style=\"text-align:right\">{esc(ver['reasoning_ar'])}</p>")
    if poc:
        h.append(f"<h4>Proof of Concept</h4><p class=\"meta\">{esc(poc.get('label'))} &middot; "
                 f"<span dir=\"rtl\" lang=\"ar\">{esc(poc.get('label_ar'))}</span></p>")
        if poc.get("steps_en"):
            h.append("<ol>" + "".join(f"<li>{esc(x)}</li>" for x in poc["steps_en"]) + "</ol>")
        if poc.get("curl"):
            h.append(f"<pre>{esc(poc['curl'])}</pre>")
        if poc.get("expected_en"):
            h.append(f"<p><strong>Expected:</strong> {esc(poc['expected_en'])}</p>")
        if poc.get("steps_ar"):
            h.append("<div dir=\"rtl\" lang=\"ar\" style=\"text-align:right\"><ol>"
                     + "".join(f"<li>{esc(x)}</li>" for x in poc["steps_ar"]) + "</ol>"
                     + (f"<p><strong>\u0627\u0644\u0646\u062a\u064a\u062c\u0629 \u0627\u0644\u0645\u062a\u0648\u0642\u0639\u0629:</strong> {esc(poc.get('expected_ar'))}</p>" if poc.get("expected_ar") else "")
                     + "</div>")
    elif b["status"] == "rejected_unsafe":
        h.append(f"<p class=\"meta\">AI PoC withheld: rejected by the safety filter ({esc(b['reason'])}).</p>")
    h.append("</details>")
    return "".join(h)


def _rem_block(f: Dict[str, Any]) -> Dict[str, Any]:
    b = ((f.get("case_file") or {}).get("ai_remediation")) or {}
    return {"rem": f.get("ai_remediation", b.get("ai_remediation")),
            "status": f.get("ai_remediation_status", b.get("ai_remediation_status")),
            "reason": f.get("ai_remediation_reason", b.get("ai_remediation_reason"))}


_REM_H = "AI remediation / \u0627\u0644\u0645\u0639\u0627\u0644\u062c\u0629 (\u0630\u0643\u0627\u0621 \u0627\u0635\u0637\u0646\u0627\u0639\u064a)"


def _ai_rem_md(f: Dict[str, Any]) -> List[str]:
    """Phase 2 block. Static Remediation / Ready fix above remain the fallback."""
    b = _rem_block(f)
    rem = b["rem"]
    if not b["status"] or b["status"] == "skipped":
        return []
    if not rem:
        from ..core.llm import QUIET_REASONS
        if b["reason"] in QUIET_REASONS:
            return []
        return [f"#### {_REM_H}", "", f"_AI remediation unavailable ({b['reason']}); use the static remediation above._", ""]
    out = [f"#### {_REM_H}", "", f"_{rem.get('label')} / {rem.get('label_ar')}_", "",
           f"- **Priority:** {rem.get('priority')}  |  **Effort:** {rem.get('effort')}  |  model `{rem.get('model')}`",
           f"- **Root cause:** {rem.get('root_cause_en') or '-'}"]
    if rem.get("root_cause_ar"):
        out.append(f"- **\u0627\u0644\u0633\u0628\u0628 \u0627\u0644\u062c\u0630\u0631\u064a:** {rem['root_cause_ar']}")
    out.append("")
    for i, st in enumerate(rem.get("steps_en") or [], 1):
        out.append(f"{i}. {st}")
    ex = rem.get("example") or {}
    if ex.get("code"):
        out += ["", f"**Example{(' - ' + ex['title']) if ex.get('title') else ''}** ({ex.get('kind')})", "", "```", ex["code"], "```"]
    if rem.get("steps_ar"):
        out += ["", "<div dir=\"rtl\">", ""] + [f"{i}. {st}" for i, st in enumerate(rem["steps_ar"], 1)] + ["", "</div>"]
    if rem.get("references"):
        out += ["", "- **References:** " + ", ".join(rem["references"])]
    out.append("")
    return out


def _ai_rem_html(f: Dict[str, Any], esc) -> str:
    b = _rem_block(f)
    rem = b["rem"]
    if not b["status"] or b["status"] == "skipped":
        return ""
    if not rem:
        from ..core.llm import QUIET_REASONS
        if b["reason"] in QUIET_REASONS:
            return ""
        return (f"<details open><summary>{esc(_REM_H)}</summary><p class=\"meta\">AI remediation unavailable "
                f"({esc(b['reason'])}); use the static remediation above.</p></details>")
    ex = rem.get("example") or {}
    h = [f"<details open><summary>{esc(_REM_H)}</summary>",
         f"<p class=\"meta\">{esc(rem.get('label'))} &middot; <span dir=\"rtl\" lang=\"ar\">{esc(rem.get('label_ar'))}</span></p>",
         f"<p><span class=\"badge\" style=\"background:#5b8cff\">{esc(rem.get('priority'))}</span> "
         f"effort {esc(rem.get('effort'))} <span class=\"meta\">model {esc(rem.get('model'))}</span></p>",
         f"<p><strong>Root cause:</strong> {esc(rem.get('root_cause_en'))}</p>"]
    if rem.get("root_cause_ar"):
        h.append(f"<p dir=\"rtl\" lang=\"ar\" style=\"text-align:right\"><strong>\u0627\u0644\u0633\u0628\u0628 \u0627\u0644\u062c\u0630\u0631\u064a:</strong> {esc(rem['root_cause_ar'])}</p>")
    if rem.get("steps_en"):
        h.append("<ol>" + "".join(f"<li>{esc(x)}</li>" for x in rem["steps_en"]) + "</ol>")
    if ex.get("code"):
        h.append(f"<h5>Example{(' - ' + esc(ex.get('title'))) if ex.get('title') else ''} ({esc(ex.get('kind'))})</h5><pre>{esc(ex['code'])}</pre>")
    if rem.get("steps_ar"):
        h.append("<div dir=\"rtl\" lang=\"ar\" style=\"text-align:right\"><ol>"
                 + "".join(f"<li>{esc(x)}</li>" for x in rem["steps_ar"]) + "</ol></div>")
    if rem.get("references"):
        h.append("<p class=\"meta\">References: " + ", ".join(esc(r) for r in rem["references"]) + "</p>")
    h.append("</details>")
    return "".join(h)

class ReporterAgent:
    name = "ReporterAgent"

    def __init__(self, log: Optional[LogFn] = None):
        self.log = log or (lambda msg, level="info": None)

    async def run(
        self, scan_id: str, target_url: str, recon: Dict[str, Any], findings: List[Dict[str, Any]],
        analysis: Dict[str, Any], memory: Optional[Dict[str, Any]] = None,
        coverage: Optional[Dict[str, Any]] = None, attack_classes: Optional[List[str]] = None,
        layers: Optional[List[int]] = None, deep: Optional[Dict[str, Any]] = None,
        authenticated: bool = False, auth_kind: str = "none",
        bilingual: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        self.log("Generating Markdown and HTML reports...", "info")
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        self._extra = {"coverage": coverage or {}, "attack_classes": attack_classes or [], "layers": layers or [],
                       "deep": deep or {},
                       "aggressive_findings": [f for f in findings if f.get("check_type") == "aggressive"],
                       "sqlmap_findings": [f for f in findings if f.get("check_type") == "sqlmap"],
                       "authenticated": bool(authenticated), "auth_kind": auth_kind or "none",
                       "bilingual": bilingual or {}}
        md = self._markdown(scan_id, target_url, recon, findings, analysis, memory)
        html_doc = self._html(scan_id, target_url, recon, findings, analysis, memory)
        md_path = REPORTS_DIR / f"pentrix-report-{scan_id}.md"
        html_path = REPORTS_DIR / f"pentrix-report-{scan_id}.html"
        md_path.write_text(md, encoding="utf-8")
        html_path.write_text(html_doc, encoding="utf-8")
        self.log(f"Report saved: {md_path.name} and {html_path.name}", "success")
        return {"markdown_path": str(md_path), "html_path": str(html_path), "markdown": md}

    # ------------------------------------------------------------------ markdown
    def _exec_md(self, analysis) -> list:
        bi = (self._extra or {}).get("bilingual") or {}
        en = (bi.get("summary_en") or analysis.get("executive_summary") or analysis.get("summary") or "").strip()
        ar = (bi.get("summary_ar") or "").strip()
        by = bi.get("generated_by") or "template"
        from ..core.llm import ai_note
        _note = ai_note(bi.get("ai_status"), bi.get("ai_reason"))
        lines = ["## Executive Summary / \u0627\u0644\u0645\u0644\u062e\u0635 \u0627\u0644\u062a\u0646\u0641\u064a\u0630\u064a", "",
                 f"_Summary generated by: {by}_", "",
                 *([f"_{_note}_", ""] if _note else []),
                 "### English", "", en, ""]
        if ar:
            lines += ["### \u0627\u0644\u0639\u0631\u0628\u064a\u0629 (Arabic)", "", ar, ""]
        return lines

    def _markdown(self, scan_id, target_url, recon, findings, analysis, memory) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        counts = analysis.get("severity_counts") or {}
        ver = analysis.get("verification") or {}
        lines = [
            "# Vulnerability Assessment Report - PENTRIX AI", "",
            f"**Scan ID:** `{scan_id}`  ",
            f"**Target:** {target_url}  ",
            f"**Date:** {now}  ",
            f"**Analysis engine:** {analysis.get('engine', 'rules')}  ",
            f"**Overall risk:** {analysis.get('risk_level')} ({analysis.get('risk_score')}/100)  ",
            f"**Highest CVSS v3.1 base score:** {analysis.get('top_cvss', 0)}  ",
            f"**Verification:** {ver.get('confirmed', 0)} confirmed / {ver.get('unverified', 0)} unverified  ",
            f"**Authenticated scan:** {'yes (' + str(self._extra.get('auth_kind')) + ')' if self._extra.get('authenticated') else 'no'}", "",
            *self._exec_md(analysis),
            "## Severity Overview", "",
            "| Critical | High | Medium | Low | Info |", "|----------|------|--------|-----|------|",
            f"| {counts.get('critical', 0)} | {counts.get('high', 0)} | {counts.get('medium', 0)} | {counts.get('low', 0)} | {counts.get('info', 0)} |", "",
            "_Severity is derived from the CVSS v3.1 base score. Unverified findings are demoted by one level._", "",
            "## Audit Information", "",
            f"- Final URL: {recon.get('final_url')}",
            f"- Status code: {recon.get('status_code')}",
            f"- Title: {recon.get('title')}",
            f"- Server: {recon.get('server')}",
            f"- Technologies: {', '.join(recon.get('technologies') or []) or '-'}", "",
            "## Findings", "",
        ]
        if not findings:
            lines.append("_No findings within the scope of this assessment._")
        for i, f in enumerate(findings, 1):
            cf = f.get("case_file") or {}
            replay = cf.get("replay") or {}
            gate = cf.get("gate") or {}
            probe = cf.get("probe") or {}
            sev_info = cf.get("severity") or {}
            lines += [
                f"### {i}. [{str(f.get('severity', '')).upper()}] {f.get('title')}", "",
                f"- **Verification:** {_verdict(f)}" + (" (severity demoted)" if sev_info.get("demoted") else ""),
                f"- **CVSS v3.1:** {f.get('cvss_score')} - `{f.get('cvss_vector')}`",
                f"- **Category:** {f.get('category')}  |  **CWE:** {f.get('cwe') or '-'}",
                f"- **URL:** `{f.get('url') or target_url}`",
                f"- **Description:** {f.get('description')}",
                f"- **Evidence:** `{f.get('evidence')}`",
                f"- **Remediation:** {f.get('remediation')}",
                f"- **Lifecycle:** {f.get('remediation_state') or 'Open'}",
                f"- **OWASP:** {(f.get('standards') or {}).get('owasp_top10') or '-'}",
                f"- **MITRE ATT&CK:** {(f.get('standards') or {}).get('mitre_attack') or '-'} ({(f.get('standards') or {}).get('mitre_attack_name') or ''})",
                f"- **SOC 2 / ISO 27001:** {(f.get('standards') or {}).get('soc2') or '-'} / {(f.get('standards') or {}).get('iso27001') or '-'}", "",
                "#### Ready fix", "",
                f"{((f.get('ready_fix') or {}).get('summary') or '-')}", "",
            ]
            for plat, snip in (((f.get('ready_fix') or {}).get('snippets')) or {}).items():
                lines += [f"**{plat}**", "", "```", snip, "```", ""]
            lines += _ai_md(f)
            lines += _ai_rem_md(f)
            lines += [
                "#### Exploit path", "",
            ]
            for step in (f.get('exploit_path') or []):
                lines.append(f"{step.get('n')}. `{step.get('t')}` **{step.get('title')}** — {step.get('note') or ''}")
                if step.get('request'):
                    lines += ["", "```http", step['request'], "```", ""]
                if step.get('response_excerpt'):
                    lines += ["", "```", step['response_excerpt'], "```", ""]
            lines += [
                "",
                "<details><summary>Case file</summary>", "",
                f"- Probe: `{probe.get('method', 'GET')} {probe.get('url')}`"
                + (f" headers={json.dumps(probe.get('headers'))}" if probe.get("headers") else ""),
                f"- Assertion: `{json.dumps(probe.get('assertion'))}`",
                f"- Original response: status={((cf.get('original') or {}).get('status'))}, size={((cf.get('original') or {}).get('size'))}",
                f"- Replay: status={replay.get('status')}, size={replay.get('size')}, matched={replay.get('matched')}, "
                f"response sha256=`{replay.get('body_sha256')}`",
                f"- Evidence hash (sha256): `{f.get('evidence_hash')}`  (matches original: {replay.get('hash_match')})",
                f"- Gate verdict: **{gate.get('verdict')}** - {gate.get('reason')}",
                f"- Memory: {(cf.get('memory') or {}).get('note') or '-'}", "", "</details>", "",
            ]
        lines += self._deep_md()
        lines += ["## Priorities", ""]
        for p in analysis.get("priorities") or []:
            lines.append(f"- **{p.get('title')}**: {p.get('reason')} -> {p.get('action')}")
        lines += ["", "## General Recommendations", ""]
        for r in analysis.get("recommendations") or []:
            lines.append(f"- {r}")
        extra = getattr(self, "_extra", {})
        lines += ["", "## Coverage & Layers", "",
                  f"- Depth layers: {extra.get('layers') or '-'}",
                  f"- Attack classes: {', '.join(extra.get('attack_classes') or []) or '-'}",
                  f"- Coverage counts: {extra.get('coverage') or '-'}", ""]
        if memory:
            lines += ["", "## Target Memory", "",
                      f"Host `{memory.get('host')}` - assessed {memory.get('scans_run')} time(s); "
                      f"{memory.get('learned_facts_count')} learned facts.", "",
                      "| Check | Status | Yield | Hits | Confirmed | Barren streak |",
                      "|-------|--------|-------|------|-----------|---------------|"]
            for c in memory.get("checks") or []:
                lines.append(
                    f"| {c['label']} | {c['status']} | {c['effective_score']} | "
                    f"{c['hits_total']} | {c['confirmed_total']} | {c['barren_streak']} |"
                )
        lines += ["", "---", "",
                  "_Generated by PENTRIX AI. Authorized testing only. CONFIRMED means the probe was reproduced against the live target; "
                  "findings still require human review._", ""]
        return "\n".join(lines)

    # ------------------------------------------------------------ deep sections
    def _deep_md(self) -> List[str]:
        deep = getattr(self, "_extra", {}).get("deep") or {}
        out: List[str] = []
        techs = deep.get("technologies") or []
        if techs:
            out += ["## Technologies", "", "| Technology | Version | Sources | CVEs (version-based) | CISA KEV |",
                    "|---|---|---|---|---|"]
            for t in techs:
                cves = t.get("cves") or []
                top = ", ".join(c["id"] for c in cves[:4]) + (" …" if len(cves) > 4 else "")
                out.append(f"| {t['name']} | {t.get('version') or '-'} | {', '.join(t.get('sources') or [])[:80]} | "
                           f"{len(cves)}{' (' + top + ')' if top else ''} | {sum(1 for c in cves if c.get('kev'))} |")
            out.append("")
        d = deep.get("discovery") or {}
        if d:
            hosts = [h for h in d.get("hosts") or [] if not h.get("primary")]
            out += ["## Discovered Assets", "",
                    f"Scope: `*.{d.get('base_domain')}` · {d.get('subdomains_found') or 0} names from passive sources · "
                    f"{len(hosts)} live subdomain(s) · {len(d.get('paths') or [])} path(s)"
                    + (f" · {d.get('crawled')} URL(s) crawled (katana)" if d.get("crawled") else "")
                    + (" · wildcard DNS detected" if d.get("wildcard") else ""), ""]
            if hosts:
                out += ["| Host | HTTP | Title | Tech |", "|---|---|---|---|"]
                out += [f"| {h['url']} | {h.get('status')} | {(h.get('title') or '-')[:60]} | {', '.join(h.get('tech') or [])[:80]} |"
                        for h in hosts]
                out.append("")
            if d.get("paths"):
                out += ["| Path | HTTP | Classification |", "|---|---|---|"]
                out += [f"| {p['path']} | {p['status']} | {p.get('severity')} · {p.get('title')} |" for p in d["paths"]]
                out.append("")
        ps = deep.get("portscan") or {}
        if ps.get("hosts"):
            out += ["## Perimeter — Open Ports (nmap)", "",
                    f"{ps.get('open_count') or 0} open port(s) across {len(ps.get('hosts') or [])} host(s) "
                    f"(TCP connect + service/version, recon only).", "",
                    "| Host | Port | Service | Version |", "|---|---|---|---|"]
            for h in ps["hosts"]:
                for p in h.get("ports") or []:
                    ver = " ".join(x for x in (p.get("product"), p.get("version")) if x) or "-"
                    out.append(f"| {h.get('host')} | {p['port']}/{p['proto']} | {p.get('service') or '-'} | {ver} |")
            out.append("")
        agg = getattr(self, "_extra", {}).get("aggressive_findings") or []
        if agg:
            out += ["## Active Exploitation Evidence (Aggressive mode)", "",
                    "_Active, confirmed exploitation (non-destructive proofs). Detection/exploitation patterns adapted "
                    "from Claude-BugHunter (Sachin Sharma, https://github.com/elementalsouls/Claude-BugHunter, CC BY 4.0)._", "",
                    "| # | Class | Verdict | CVSS | URL | Evidence |", "|---|---|---|---|---|---|"]
            for i, f in enumerate(agg, 1):
                ev = (f.get('evidence') or '').replace('|', '\\|').replace('\n', ' ')[:180]
                out.append(f"| {i} | {str(f.get('cwe') or '')} | {_verdict(f)} | {f.get('cvss_score')} | "
                           f"`{str(f.get('url') or '')[:70]}` | {ev} |")
            out.append("")
        sqlm = getattr(self, "_extra", {}).get("sqlmap_findings") or []
        if sqlm:
            out += ["## Advanced SQL Injection (sqlmap)", "",
                    "_Deep SQL-injection confirmation (non-destructive: injection + minimal read-only evidence, "
                    "no data dump, no shell)._", "",
                    "| # | DBMS | Param | Technique | CVSS | URL |", "|---|---|---|---|---|---|"]
            for i, f in enumerate(sqlm, 1):
                sm = f.get("sqlmap") or {}
                tech = "; ".join(sm.get("techniques") or []).replace("|", "\\|")[:50] or "-"
                out.append(f"| {i} | {sm.get('dbms') or '-'} | {sm.get('param') or '-'} | {tech} | "
                           f"{f.get('cvss_score')} | `{str(f.get('url') or '')[:70]}` |")
            out.append("")
        return out

    def _deep_html(self, esc) -> str:
        deep = getattr(self, "_extra", {}).get("deep") or {}
        parts: List[str] = []
        techs = deep.get("technologies") or []
        if techs:
            rows = "".join(
                f"<tr><td>{esc(t['name'])}</td><td>{esc(t.get('version') or '-')}</td><td>{esc(', '.join(t.get('sources') or []))}</td>"
                f"<td>{len(t.get('cves') or [])} {esc(', '.join(c['id'] for c in (t.get('cves') or [])[:4]))}</td>"
                f"<td>{sum(1 for c in (t.get('cves') or []) if c.get('kev'))}</td></tr>" for t in techs)
            parts.append(f"<section><h2>Technologies</h2><table class='cf'><tr><th>Technology</th><th>Version</th><th>Sources</th>"
                         f"<th>CVEs (version-based)</th><th>CISA KEV</th></tr>{rows}</table></section>")
        d = deep.get("discovery") or {}
        if d:
            hosts = [h for h in d.get("hosts") or [] if not h.get("primary")]
            hr = "".join(f"<tr><td><code>{esc(h['url'])}</code></td><td>{esc(h.get('status'))}</td><td>{esc(h.get('title'))}</td>"
                         f"<td>{esc(', '.join(h.get('tech') or []))}</td></tr>" for h in hosts)
            pr = "".join(f"<tr><td><code>{esc(p['path'])}</code></td><td>{esc(p['status'])}</td><td>{esc(p.get('severity'))} · "
                         f"{esc(p.get('title'))}</td></tr>" for p in d.get("paths") or [])
            parts.append(
                f"<section><h2>Discovered Assets</h2><p>Scope <code>*.{esc(d.get('base_domain'))}</code> · "
                f"{esc(d.get('subdomains_found') or 0)} names from passive sources · {len(hosts)} live subdomain(s) · "
                f"{len(d.get('paths') or [])} path(s)"
                + (f" · {esc(d.get('crawled'))} URL(s) crawled (katana)" if d.get('crawled') else "") + "</p>"
                + (f"<table class='cf'><tr><th>Host</th><th>HTTP</th><th>Title</th><th>Tech</th></tr>{hr}</table>" if hr else "")
                + (f"<table class='cf'><tr><th>Path</th><th>HTTP</th><th>Classification</th></tr>{pr}</table>" if pr else "")
                + "</section>")
        ps = deep.get("portscan") or {}
        if ps.get("hosts"):
            pr = "".join(
                "".join(f"<tr><td><code>{esc(h.get('host'))}</code></td><td>{esc(p['port'])}/{esc(p['proto'])}</td>"
                        f"<td>{esc(p.get('service') or '-')}</td>"
                        f"<td>{esc(' '.join(x for x in (p.get('product'), p.get('version')) if x) or '-')}</td></tr>"
                        for p in h.get('ports') or [])
                for h in ps['hosts'])
            parts.append(
                f"<section><h2>Perimeter — Open Ports (nmap)</h2>"
                f"<p>{esc(ps.get('open_count') or 0)} open port(s) across {len(ps.get('hosts') or [])} host(s) "
                f"(TCP connect + service/version, recon only).</p>"
                f"<table class='cf'><tr><th>Host</th><th>Port</th><th>Service</th><th>Version</th></tr>{pr}</table></section>")
        agg = getattr(self, "_extra", {}).get("aggressive_findings") or []
        if agg:
            rows = "".join(
                f"<tr><td>{esc(f.get('cwe') or '-')}</td>"
                f"<td>{esc(_verdict(f))}</td><td>{esc(f.get('cvss_score'))}</td>"
                f"<td><code>{esc((f.get('url') or '')[:70])}</code></td>"
                f"<td><code>{esc((f.get('evidence') or '')[:200])}</code></td></tr>" for f in agg)
            parts.append(
                "<section><h2>Active Exploitation Evidence (Aggressive mode)</h2>"
                "<p class=\"meta\">Active, confirmed exploitation (non-destructive proofs). Detection/exploitation "
                "patterns adapted from Claude-BugHunter (Sachin Sharma, "
                "https://github.com/elementalsouls/Claude-BugHunter, CC BY 4.0).</p>"
                f"<table class='cf'><tr><th>CWE</th><th>Verdict</th><th>CVSS</th><th>URL</th><th>Evidence</th></tr>{rows}</table></section>")
        sqlm = getattr(self, "_extra", {}).get("sqlmap_findings") or []
        if sqlm:
            rows = "".join(
                f"<tr><td>{esc((f.get('sqlmap') or {}).get('dbms') or '-')}</td>"
                f"<td>{esc((f.get('sqlmap') or {}).get('param') or '-')}</td>"
                f"<td>{esc('; '.join((f.get('sqlmap') or {}).get('techniques') or []))}</td>"
                f"<td>{esc(f.get('cvss_score'))}</td>"
                f"<td><code>{esc((f.get('url') or '')[:70])}</code></td></tr>" for f in sqlm)
            parts.append(
                "<section><h2>Advanced SQL Injection (sqlmap)</h2>"
                "<p class=\"meta\">Deep SQL-injection confirmation (non-destructive: injection + minimal "
                "read-only evidence, no data dump, no shell).</p>"
                f"<table class='cf'><tr><th>DBMS</th><th>Param</th><th>Technique</th><th>CVSS</th><th>URL</th></tr>{rows}</table></section>")
        return "\n".join(parts)

    # ---------------------------------------------------------------------- html
    def _html(self, scan_id, target_url, recon, findings, analysis, memory) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        counts = analysis.get("severity_counts") or {}
        ver = analysis.get("verification") or {}

        def esc(x: Any) -> str:
            return html.escape("" if x is None else str(x))

        _bi = (self._extra or {}).get("bilingual") or {}
        _en = (_bi.get("summary_en") or analysis.get("executive_summary") or analysis.get("summary") or "").strip()
        _ar = (_bi.get("summary_ar") or "").strip()
        _by = _bi.get("generated_by") or "template"
        from ..core.llm import ai_note as _ai_note_fn
        _ai_note = _ai_note_fn(_bi.get("ai_status"), _bi.get("ai_reason"))
        def _paras(txt):
            return "".join(f"<p>{esc(p.strip())}</p>" for p in txt.split("\n\n") if p.strip()) or "<p></p>"
        exec_block = (
            "<h2>Executive Summary / \u0627\u0644\u0645\u0644\u062e\u0635 \u0627\u0644\u062a\u0646\u0641\u064a\u0630\u064a</h2>"
            f"<p class=\"meta\">Summary generated by: {esc(_by)}</p>"
            + (f"<p class=\"meta\">{esc(_ai_note)}</p>" if _ai_note else "")
            +             f"<div class=\"exec-en\"><h3>English</h3>{_paras(_en)}</div>"
            + (f"<div class=\"exec-ar\" dir=\"rtl\" lang=\"ar\" style=\"text-align:right\">"
               f"<h3>\u0627\u0644\u0639\u0631\u0628\u064a\u0629</h3>{_paras(_ar)}</div>" if _ar else "")
        )

        cards = []
        for f in findings:
            sev = str(f.get("severity", "info")).lower()
            color = SEV_COLORS.get(sev, "#90a4ae")
            cf = f.get("case_file") or {}
            replay = cf.get("replay") or {}
            gate = cf.get("gate") or {}
            probe = cf.get("probe") or {}
            orig = cf.get("original") or {}
            verdict = _verdict(f)
            vcolor = "#00e5a8" if verdict == "CONFIRMED" else "#ffc107"
            demoted = (cf.get("severity") or {}).get("demoted")
            cards.append(f"""
            <article class="finding" style="border-left:4px solid {color}">
              <div class="row">
                <span class="badge" style="background:{color}">{esc(sev.upper())}</span>
                <span class="badge" style="background:{vcolor}">{esc(verdict)}</span>
                <span class="cvss">CVSS {esc(f.get('cvss_score'))}</span>
                {'<span class="meta">severity demoted (unverified)</span>' if demoted else ''}
              </div>
              <h3>{esc(f.get('title'))}</h3>
              <p class="meta">Category: {esc(f.get('category'))} - CWE: {esc(f.get('cwe') or '-')} - <code>{esc(f.get('cvss_vector'))}</code></p>
              <p>{esc(f.get('description'))}</p>
              <p><strong>Evidence:</strong> <code>{esc(f.get('evidence'))}</code></p>
              <p><strong>Remediation:</strong> {esc(f.get('remediation'))}</p>
              <p><strong>Lifecycle:</strong> {esc(f.get('remediation_state') or 'Open')}</p>
              <p><strong>OWASP:</strong> {esc((f.get('standards') or {}).get('owasp_top10') or '-')}<br/>
                 <strong>ATT&amp;CK:</strong> {esc((f.get('standards') or {}).get('mitre_attack') or '-')}
                 {esc((f.get('standards') or {}).get('mitre_attack_name') or '')}<br/>
                 <strong>SOC 2 / ISO:</strong> {esc((f.get('standards') or {}).get('soc2') or '-')} /
                 {esc((f.get('standards') or {}).get('iso27001') or '-')}</p>
              <details open><summary>Ready fix</summary>
                <p>{esc(((f.get('ready_fix') or {}).get('summary') or '-'))}</p>
                {''.join(f'<h5>{esc(k)}</h5><pre>{esc(v)}</pre>' for k,v in (((f.get('ready_fix') or {}).get('snippets')) or {}).items())}
              </details>
              {_ai_html(f, esc)}
              {_ai_rem_html(f, esc)}
              <details open><summary>Exploit path</summary>
                <ol>{''.join(f"<li><code>{esc(s.get('t'))}</code> <b>{esc(s.get('title'))}</b> — {esc(s.get('note') or '')}" + (f"<pre>{esc(s.get('request'))}</pre>" if s.get('request') else '') + (f"<pre>{esc(s.get('response_excerpt'))}</pre>" if s.get('response_excerpt') else '') + "</li>" for s in (f.get('exploit_path') or []))}</ol>
              </details>
              <details>
                <summary>Case file</summary>
                <table class="cf">
                  <tr><th>Probe</th><td><code>{esc(probe.get('method', 'GET'))} {esc(probe.get('url'))}</code>{(' <code>headers=' + esc(json.dumps(probe.get('headers'))) + '</code>') if probe.get('headers') else ''}</td></tr>
                  <tr><th>Assertion</th><td><code>{esc(json.dumps(probe.get('assertion')))}</code></td></tr>
                  <tr><th>Original response</th><td>status {esc(orig.get('status'))}, {esc(orig.get('size'))} bytes</td></tr>
                  <tr><th>Replay</th><td>status {esc(replay.get('status'))}, {esc(replay.get('size'))} bytes, matched: {esc(replay.get('matched'))}<br/>response sha256 <code>{esc(replay.get('body_sha256'))}</code><br/>excerpt: <code>{esc(replay.get('excerpt'))}</code></td></tr>
                  <tr><th>Evidence hash</th><td><code>{esc(f.get('evidence_hash'))}</code> (matches original: {esc(replay.get('hash_match'))})</td></tr>
                  <tr><th>Gate verdict</th><td><strong style="color:{vcolor}">{esc(gate.get('verdict'))}</strong> - {esc(gate.get('reason'))}</td></tr>
                  <tr><th>CWE / CVSS</th><td>{esc(f.get('cwe'))} / {esc(f.get('cvss_score'))} <code>{esc(f.get('cvss_vector'))}</code></td></tr>
                  <tr><th>Remediation</th><td>{esc(f.get('remediation'))}</td></tr>
                  <tr><th>Memory</th><td>{esc((cf.get('memory') or {}).get('note') or '-')}</td></tr>
                </table>
              </details>
            </article>""")

        pri = "".join(f"<li><strong>{esc(p.get('title'))}</strong> - {esc(p.get('reason'))}</li>" for p in (analysis.get("priorities") or []))
        recs = "".join(f"<li>{esc(r)}</li>" for r in (analysis.get("recommendations") or []))
        mem_html = ""
        if memory:
            rows = "".join(
                f"<tr><td>{esc(c['label'])}</td><td>{esc(c['status'])}</td><td>{esc(c['effective_score'])}</td>"
                f"<td>{esc(c['hits_total'])}</td><td>{esc(c['confirmed_total'])}</td><td>{esc(c['barren_streak'])}</td></tr>"
                for c in memory.get("checks") or []
            )
            mem_html = f"""
  <section>
    <h2>Target Memory</h2>
    <p>Host <code>{esc(memory.get('host'))}</code> - assessed {esc(memory.get('scans_run'))} time(s); {esc(memory.get('learned_facts_count'))} learned facts.</p>
    <table class="cf"><tr><th>Check</th><th>Status</th><th>Yield</th><th>Hits</th><th>Confirmed</th><th>Barren streak</th></tr>{rows}</table>
  </section>"""

        return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>PENTRIX AI Report - {esc(scan_id)}</title>
<style>
  :root {{ --bg:#070b14; --card:#101827; --text:#e8eef8; --muted:#8b9bb4; --accent:#00e5a8; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: Inter,"Segoe UI",Arial,sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #12203a 0%, var(--bg) 55%); color:var(--text); line-height:1.65; padding:2rem; }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  header {{ border:1px solid #1e2a44; background:linear-gradient(135deg,#0d1526,#122038); border-radius:18px; padding:2rem; margin-bottom:1.5rem; box-shadow:0 0 40px rgba(0,229,168,.08); }}
  .brand {{ color:var(--accent); letter-spacing:.12em; font-weight:800; font-size:.9rem; }}
  h1 {{ margin:.4rem 0; font-size:1.8rem; }}
  .stats {{ display:grid; grid-template-columns:repeat(5,1fr); gap:.6rem; margin:1.2rem 0; }}
  .stat {{ background:var(--card); border-radius:12px; padding:.8rem; text-align:center; border:1px solid #1e2a44; }}
  .stat b {{ display:block; font-size:1.4rem; }}
  .finding {{ background:var(--card); border-radius:14px; padding:1.1rem 1.2rem; margin-bottom:.9rem; border:1px solid #1e2a44; }}
  .row {{ display:flex; gap:.5rem; align-items:center; flex-wrap:wrap; }}
  .badge {{ display:inline-block; color:#061018; font-weight:800; font-size:.72rem; padding:.15rem .6rem; border-radius:999px; }}
  .cvss {{ font-weight:700; color:var(--accent); }}
  .meta, code {{ color:var(--muted); font-size:.88rem; }}
  code {{ background:#0a1220; padding:.1rem .35rem; border-radius:6px; word-break:break-all; }}
  details {{ margin-top:.6rem; border-top:1px solid #1e2a44; padding-top:.5rem; }}
  summary {{ cursor:pointer; color:var(--accent); font-weight:600; }}
  table.cf {{ width:100%; border-collapse:collapse; margin-top:.5rem; font-size:.9rem; }}
  table.cf th, table.cf td {{ text-align:left; vertical-align:top; padding:.4rem .5rem; border-bottom:1px solid #1e2a44; }}
  table.cf th {{ color:var(--muted); width:160px; }}
  section {{ margin-top:1.5rem; }}
  footer {{ margin-top:2rem; color:var(--muted); font-size:.85rem; border-top:1px solid #1e2a44; padding-top:1rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">PENTRIX AI</div>
    <h1>Vulnerability Assessment Report</h1>
    <p>Target: <strong>{esc(target_url)}</strong></p>
    <p>Authenticated scan: <strong>{("yes (" + esc(str(self._extra.get("auth_kind"))) + ")") if self._extra.get("authenticated") else "no"}</strong></p>
    <p class="meta">Scan {esc(scan_id)} - {esc(now)} - engine: {esc(analysis.get('engine'))}</p>
    <p>Overall risk: <strong style="color:var(--accent)">{esc(analysis.get('risk_level'))}</strong> ({esc(analysis.get('risk_score'))}/100)
       - highest CVSS v3.1: <strong>{esc(analysis.get('top_cvss'))}</strong>
       - verification: <strong>{esc(ver.get('confirmed', 0))}</strong> confirmed / {esc(ver.get('unverified', 0))} unverified</p>
    <div class="stats">
      <div class="stat"><b style="color:#ff2d55">{counts.get('critical',0)}</b>Critical</div>
      <div class="stat"><b style="color:#ff6b35">{counts.get('high',0)}</b>High</div>
      <div class="stat"><b style="color:#ffc107">{counts.get('medium',0)}</b>Medium</div>
      <div class="stat"><b style="color:#4fc3f7">{counts.get('low',0)}</b>Low</div>
      <div class="stat"><b style="color:#90a4ae">{counts.get('info',0)}</b>Info</div>
    </div>
    {exec_block}
  </header>
  <section>
    <h2>Audit Information</h2>
    <p>Final URL: <code>{esc(recon.get('final_url'))}</code><br/>
       Status: {esc(recon.get('status_code'))} - Server: {esc(recon.get('server'))}<br/>
       Title: {esc(recon.get('title'))}</p>
  </section>
  <section>
    <h2>Findings ({len(findings)})</h2>
    {''.join(cards) if cards else '<p>No findings.</p>'}
  </section>
{self._deep_html(esc)}
  <section>
    <h2>Priorities</h2><ul>{pri or '<li>-</li>'}</ul>
    <h2>Recommendations</h2><ul>{recs}</ul>
  </section>{mem_html}
  <footer>
    Automated report by PENTRIX AI - authorized testing only. CONFIRMED = reproduced against the live target by the verification gate; findings still require human review.
  </footer>
</div>
</body>
</html>
"""
