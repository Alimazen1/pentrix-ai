# PENTRIX CLI

Command-line client for the PENTRIX AI HTTP API (same capabilities as the web console).

## Install / run

**On the server (after deploy):**

```bash
pentrix health
pentrix meta
```

`/usr/local/bin/pentrix` launches `/opt/pentrix/.venv/bin/python -m backend.cli`.

**Locally (staging tree):**

```bash
cd /path/to/pentrix-deploy
PYTHONPATH=app .venv-test/bin/python -m backend.cli --help
# or
export PENTRIX_API=https://pentrix.dev
PYTHONPATH=app python3 -m backend.cli health
```

## Environment

| Variable | Purpose |
|----------|---------|
| `PENTRIX_API` | Base URL (default `https://pentrix.dev`) |
| `PENTRIX_OWNER_TOKEN` | Owner token (never printed) |
| `PENTRIX_CLIENT_ID` | Stable client id for `list` scoping |

## Examples

```bash
pentrix scan https://demo.testfire.net --mode light --authorized --wait
pentrix status <scan_id>
pentrix list
pentrix report <scan_id> --format pdf --out report.pdf
pentrix stop <scan_id>
pentrix meta
```

Auth (in-memory only, never logged):

```bash
pentrix scan https://app.example.com --mode deep --authorized \
  --auth-kind bearer --auth-bearer "$TOKEN" --wait
```
