# Third-Party Notices & Attribution — PENTRIX AI

## Claude-BugHunter (aggressive-mode active exploitation checks)

PENTRIX AI's **Aggressive scan mode** (`backend/app/agents/aggressive_agent.py`) adapts
detection signatures, exploitation payload shapes, bypass variants, and the
severity/CWE/OWASP rubric for its active checks (SSTI, LFI/path traversal, Open Redirect,
reflected XSS, SQL injection, OS command injection, SSRF, XXE, GraphQL introspection, and
JWT `alg:none`) from the **Claude-BugHunter** project.

- **Project:** Claude-BugHunter — 58 `hunt-*` skills across 24 vulnerability classes,
  derived from 681 disclosed HackerOne reports.
- **Author / copyright holder:** Sachin Sharma
- **Repository:** https://github.com/elementalsouls/Claude-BugHunter
- **Licensing (dual):** code under the MIT License; documentation / skill content
  (methodology, payloads, regex catalogs, severity rubrics) under **CC BY 4.0**.

### What was used and how
Only *content* under CC BY 4.0 was used: payload patterns, response-signature regexes
(`root:...:0:0:` for file read, template-arithmetic evaluation, SQL error strings,
cloud-metadata signatures, introspection schema shape, etc.) and the per-class
CWE/OWASP/severity mapping. These patterns were **re-implemented in PENTRIX's own agent
code** — no skill files were copied wholesale. Each adapted pattern is credited in a code
comment at its use site, and every aggressive-mode finding carries this attribution inline
in its description and in the report's "Active Exploitation Evidence" section.

### CC BY 4.0 attribution statement
> Portions of PENTRIX AI's aggressive-mode detection/exploitation logic are adapted from
> "Claude-BugHunter" by Sachin Sharma (https://github.com/elementalsouls/Claude-BugHunter),
> used under CC BY 4.0. Changes were made: patterns were re-implemented as PENTRIX agent
> code with non-destructive, gated, confirming probes.

PENTRIX AI keeps every aggressive payload non-destructive and runs the mode only behind the
ownership gate (owner instance or a live DNS-verified domain), never against demo targets
for non-owners.
