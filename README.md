# PENTRIX AI

AI-powered web vulnerability detection for **authorized** security assessments.
منصة PENTRIX AI لكشف ثغرات تطبيقات الويب — للاختبار الأمني المصرّح به فقط.

> **Authorized testing only.** Every scan requires `authorized=true`. Local/internal targets are blocked,
> and non-demo targets require ownership proof (DNS TXT). Use it only on systems you own or have written permission to test.
> See [docs/ETHICS.md](docs/ETHICS.md).

## What it does

- Staged assessment pipeline: recon → discovery → scan → verification → scoring → report
- Scan modes: light, deep, and aggressive (active checks on authorized targets only), with an optional AI planning agent
- Verification gates, CVSS v3.1 scoring, case-file view per finding, and per-target memory
- Optional external engines: nuclei, katana, subfinder, httpx, ffuf, nmap, sqlmap (each is skipped gracefully if not installed)
- Optional AI features via an OpenAI-compatible LLM (OpenRouter): executive summaries, AI verification and AI remediation advice
- Bilingual (English / Arabic) web console and PDF reports
- Ownership verification, kill switch, safe command checker, HTTP API and a CLI client

## PENTRIX Copilot

A read-only security analyst in the console (floating button, or `Ctrl/⌘ + I`). It summarizes reports, explains
findings, prioritizes fixes and compares scans using only the caller's own scans, cites every finding it mentions,
and refuses offensive requests. With an AI key it streams model answers; without one it gives clearly labelled
local report summaries. See [docs/COPILOT.md](docs/COPILOT.md).

## Accuracy benchmark

The repository includes a seeded lab with an answer key ([benchmark/](benchmark/README.md)): a shop with 16 planted
weaknesses and a hardened twin with decoys that must produce no findings.

| Light mode, rule-based engine, no API key | Result |
|---|---|
| Planted weaknesses found | 16 / 16 |
| False positives on the hardened twin | 0 |
| True findings confirmed by live replay | 100% |
| Scan time | ≈14 s |

The tests workflow re-runs this benchmark on every push and fails if a false positive appears.

## CI/CD

```yaml
- uses: Alimazen1/pentrix-ai@main
  with:
    target: https://staging.example.com   # an app you own or are authorized to test
    fail-on: high
    confirmed-only: "true"
    owner-token: ${{ secrets.PENTRIX_OWNER_TOKEN }}
```

Or with the CLI in any pipeline: `python -m backend.cli scan URL --authorized --wait --fail-on high --confirmed-only`
(exit code 4 when the gate fails). Compare two scans with `python -m backend.cli diff SCAN_ID`
or `GET /api/scan/{id}/diff`. See [docs/github-action.example.yml](docs/github-action.example.yml).

## Repository layout

```
.
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI entry point (serves the API and the frontend)
│   │   ├── api/routes.py    # HTTP API
│   │   ├── core/            # config, database (SQLite), orchestrator, auth, ownership, LLM client, ...
│   │   ├── agents/          # scanner, crawler, discovery, nuclei, port scan, sqlmap, AI verifier/remediation, reports
│   │   ├── models/          # pydantic schemas
│   │   └── resources/       # wordlist and Arabic fonts for PDF reports
│   ├── cli/                 # PENTRIX CLI client
│   └── requirements.txt
├── frontend/                # static landing page + console (HTML/CSS/JS, no build step)
├── benchmark/               # seeded accuracy lab, answer key and scoring runner
├── tests/                   # safety regression tests (pytest)
├── action.yml               # GitHub Action
├── docs/ETHICS.md           # acceptable use
├── deploy/                  # sanitized systemd unit and Caddyfile examples
├── .env.example             # environment variables (placeholders only)
└── THIRD_PARTY_NOTICES.md
```

Runtime folders `data/` (SQLite DB `data/pentrix.db`, caches) and `reports/` are created automatically and are git-ignored.

## Run locally

Requirements: Python 3.11+ (developed on 3.12). Linux is recommended for the optional external engines.

```bash
git clone <repository-url> pentrix && cd pentrix
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt

cp .env.example .env               # optional; edit values
set -a; . ./.env; set +a           # the app reads OS environment variables

PYTHONPATH=. uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

- Landing page: http://localhost:8000/
- Console: http://localhost:8000/app
- API docs: http://localhost:8000/docs

CLI client:

```bash
PENTRIX_API=http://localhost:8000 python -m backend.cli --help
```

Optional engines (deep / aggressive modes) are looked up at `/usr/local/bin/{nuclei,subfinder,pd-httpx,ffuf,katana}`,
`/usr/bin/nmap` and `/usr/bin/sqlmap`; override with `PENTRIX_<TOOL>_BIN`.

## Environment variables

All settings come from environment variables (see `.env.example`). Never commit a real `.env`.

| Variable | Purpose |
|----------|---------|
| `PENTRIX_OWNER_TOKEN` | Owner token for this deployment (owner mode). Keep secret. |
| `PENTRIX_OWNERSHIP_METHODS` | Ownership verification methods (default `dns`). |
| `PENTRIX_NVD_API_KEY` | Optional NVD API key for faster CVE lookups. |
| `PENTRIX_OPENAI_API_KEY` | Optional OpenRouter API key for AI features. |
| `OPENAI_BASE_URL` | OpenAI-compatible base URL (`https://openrouter.ai/api/v1`). |
| `OPENAI_MODEL` | Model id used by the LLM client. |
| `PENTRIX_SUMMARY_MODEL` | Model for AI summaries (defaults to `OPENAI_MODEL`). |
| `PENTRIX_LLM_FALLBACK_MODEL` | Fallback model if the primary model fails. |
| `PENTRIX_AI_VERIFY_MAX`, `PENTRIX_AI_REMEDIATION_MAX` | Max finding groups sent to the LLM per scan. |
| `PENTRIX_LLM_RETRIES`, `PENTRIX_LLM_BACKOFF` | LLM retry count and backoff. |
| `PENTRIX_DEMO_LAB_URL` | Optional owner-only demo lab preset URL (its exact host:port becomes scannable). |
| `PENTRIX_LAB_TARGETS` | Extra local labs that may be scanned, as exact `host:port` pairs (e.g. `127.0.0.1:8089`). The only exception to the internal-address guard; owner mode still required. |

Many scan-tuning options (`PENTRIX_NUCLEI_*`, `PENTRIX_KATANA_*`, `PENTRIX_NMAP_*`, ...) have safe defaults in `backend/app/core/config.py`.

### AI / LLM (optional)

AI features call an OpenAI-compatible API through **OpenRouter**. They are strictly optional and additive:
if no key is configured, or the API fails, PENTRIX falls back to its deterministic offline analysis and templated
summaries, and every scan still completes.

## Deployment

Production runs the same app under systemd behind Caddy (HTTPS reverse proxy). See [deploy/README.md](deploy/README.md).

## Tests

```bash
pip install pytest && PYTHONPATH=. pytest -q tests
```

## Safety

Vulnerabilities in PENTRIX itself: report privately via [GitHub security advisories](https://github.com/Alimazen1/pentrix-ai/security/advisories/new)
(policy at `/security` and `/.well-known/security.txt`). Findings are indicators that need human review. See [docs/ETHICS.md](docs/ETHICS.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
