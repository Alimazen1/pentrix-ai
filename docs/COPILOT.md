# PENTRIX Copilot

A read-only security analyst inside the PENTRIX console. It answers questions about **your own** scan results:
summaries, what to fix first, explanations of findings, CVSS/CWE/OWASP, comparisons between scans, remediation
roadmaps and executive summaries, in Arabic or English.

Copilot never starts scans, never runs commands, never changes scan data and refuses to write exploits or
offensive tooling.

## Two modes

| Mode | When | What the user sees |
|---|---|---|
| **AI** | An OpenAI-compatible key is configured on the server | Streaming answers from the model, grounded in the redacted context of the user's scans, with `[F1]`-style source references |
| **Local report summary** | No key, AI disabled, or the provider fails before answering | Deterministic templates over the same data. Every answer starts with "Local report summary — … This is not an AI answer." |

If the provider fails mid-answer, the partial answer is kept and marked as interrupted.

## How it works

```
browser (copilot.js)                     server (backend/app/copilot)
  ─ POST /api/copilot/session ─────────►  workspace.py   signed HttpOnly cookie for this browser's client id
  ─ GET  /api/copilot/suggestions ─────►  context.py     only suggestions the data can answer
  ─ POST /api/copilot/chat (SSE) ──────►  service.py     guard → context → llm.chat_stream / local.py → store
  ◄── event: meta / delta / done ──────
```

* **workspace.py** – who is asking. The owner (owner token or owner session) sees all scans. A browser sees only
  scans started with its random client id, and only if it also presents the server-signed `px_copilot` cookie
  (HttpOnly, SameSite=Strict, scoped to `/api/copilot`). A client id header alone is refused.
* **context.py** – authorized retrieval. A scan or finding id sent by the page is used only if it belongs to the
  caller's workspace; public live-demo scans are never included. Evidence is redacted (cookies, Authorization,
  bearer tokens, passwords, API keys, JWTs, private keys, bcrypt hashes, e-mail addresses) and instruction-like text
  inside report data is neutralised. Each scan and finding gets a reference (`S1`, `F3`) so every statement is
  traceable; the UI turns references into links to the finding.
* **guard.py** – input limits (2,000 characters), refusal of exploit/payload/attack requests and of requests to
  run scans, and the `<report_data>` framing that marks scan content as untrusted.
* **service.py** – the system prompt (never returned to the client), detail/expertise/language preferences,
  conversation history (last 10 turns), streaming, cancellation, fallback and persistence.
* **local.py** – local-mode templates. Uses only stored values; "fixed" is never claimed unless the remediation
  state is `Fixed` (set by a retest replay).
* **store.py** – SQLite tables, retention purge, per-workspace rate limit, owner-only settings.
* **core/llm.py → `chat_stream`** – OpenAI-compatible streaming with the same guarantees as the existing `chat()`:
  never raises, never logs or returns the key, honours the circuit breaker.

## Database changes

Created automatically at startup (`CREATE TABLE IF NOT EXISTS`, no change to existing tables):

| Table | Purpose |
|---|---|
| `copilot_conversations` | id, workspace key (one-way hash of the client id, or `owner`), title, page, scan id, timestamps |
| `copilot_messages` | role, content, mode (`ai`/`local`/`refusal`), model, cited sources, token usage, status |
| `copilot_settings` | owner-editable settings (enabled, model, max tokens, retention days) |

Report data sent to the model is rebuilt for each question and is not stored. With "Save conversation history"
off, nothing is written.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PENTRIX_OPENAI_API_KEY` / `OPENAI_API_KEY` | – | Provider key (existing). Without it Copilot runs in local mode. |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Any OpenAI-compatible endpoint (existing) |
| `OPENAI_MODEL` | `gpt-4o-mini` | Default model (existing) |
| `PENTRIX_COPILOT_MODEL` | shared model | Model for Copilot only; also editable by the owner in Settings |
| `PENTRIX_COPILOT_ENABLED` | `1` | Default on/off (owner can change it in Settings) |
| `PENTRIX_COPILOT_MAX_TOKENS` | `1100` | Max answer tokens (200–4000) |
| `PENTRIX_COPILOT_RETENTION_DAYS` | `30` | Delete conversations idle longer than this; `0` keeps them |
| `PENTRIX_COPILOT_RATE` / `PENTRIX_COPILOT_RATE_WINDOW` | `20` / `300` | Questions per workspace per window (seconds) |
| `PENTRIX_COPILOT_IP_RATE` | 30 | Questions per client IP per window (stops new workspaces from dodging the per-workspace limit) |
| `PENTRIX_COPILOT_DAILY_CAP` | 300 | AI answers per UTC day for the whole instance. Persisted in `copilot_settings`, so a restart does not reset it. Over the cap Copilot answers from the local report summary and says so. The owner is never blocked. |
| `PENTRIX_COPILOT_IP_DAILY_CAP` | 40 | AI answers per UTC day per client IP (same fallback) |
| `PENTRIX_COPILOT_MAX_CONCURRENT` | 4 | Simultaneous AI streams; extra questions use the local summary |
| `PENTRIX_COPILOT_SECRET` | generated | Cookie signing key (≥32 chars). If unset, a random key is created once in `data/copilot.secret` (mode 600). |

## User settings (Settings → PENTRIX Copilot)

Show/hide Copilot, answer language (same as question / English / Arabic), detail (concise / balanced / detailed),
expertise (beginner / intermediate / expert), save history, include redacted evidence when asking the AI, clear all
history. The owner also sees provider status, global enable, model, max tokens and retention. The key itself is
only ever set on the server.

## Keyboard

`Ctrl/⌘ + I` open or close · `Enter` send · `Shift + Enter` new line · `Esc` stop generating, leave full screen,
close history or close the panel.

## Tests

```bash
PYTHONPATH=. pytest -q tests/test_copilot.py
```

20 tests: header-only and forged-cookie refusal, cookie bound to its own client id, cross-workspace isolation of
scans, findings and conversations, live-demo exclusion, redaction and injection framing, no secrets in the model
prompt, local mode (English and Arabic), empty workspace, provider failure fallback, offensive and action requests
refused without a model call, persistence / regenerate / delete / clear, history off, input validation and rate
limit, data-driven suggestions, owner-only admin, retention purge, and the real SSE parser (including that an
HTTP error never leaks the key).

## Known limitations

* PENTRIX has no user accounts, so a "workspace" is a browser (or the owner). Anyone who obtains a browser's
  client id from its local storage *and* can make requests from a browser holding its cookie has the same access
  as that browser; this is the same trust model as the rest of the console.
* The short rate-limit windows (per workspace and per IP) and the per-IP daily count are in memory per process (PENTRIX runs one worker) and reset on restart; the global daily AI cap is persisted.
* The local mode understands a fixed set of questions; free-form questions get a list of what it can answer.
* Business impact in AI answers is general guidance: PENTRIX does not know how important each asset is to the
  business unless the user says so in the conversation.
* AI answers can be wrong. The UI says so next to the input, and references let users check each claim.

## Deployment

Nothing extra to install: no new Python or JavaScript dependencies. Deploy the branch as usual, restart the
service, and the tables are created on start. To enable AI mode set a provider key in the service environment
(see `.env.example`). To turn Copilot off entirely set `PENTRIX_COPILOT_ENABLED=0` or untick it in Settings as the
owner.


## Cost and abuse protection (v2.7.0)

* Every AI answer reserves one unit of the daily budget before the provider is called; if the provider fails before
  producing any text the unit is returned. Caps: global per day, per IP per day, concurrent streams, and a per-workspace
  and per-IP short window. At a cap Copilot never errors: it answers from the local report summary and labels it.
* Input is limited to 2,000 characters, history sent to the model to about 6,000 characters, report context to
  about 22,000 characters and the answer to max_tokens (200-4000, default 1100).
* The owner can read today's usage in GET /api/copilot/admin (field usage).
* Links in answers are rendered only for https URLs on well-known security reference hosts; everything else is plain text.
