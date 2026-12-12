# PENTRIX AI benchmark

A small, repeatable accuracy test with a known answer key, so PENTRIX's numbers can be checked
instead of taken on trust.

## How it works

`lab_app.py` serves the same shop ("Northwind Outfitters") in two profiles:

| Profile | Port | What it contains | What it measures |
|---|---|---|---|
| `vulnerable` | 8088 | 16 seeded weaknesses listed in `ground_truth.json` (headers, cookie, CORS, exposed `.env` / `.git` / SQL dump / phpinfo / OpenAPI, reflected XSS, SQL error) | How many PENTRIX finds (recall) |
| `hardened` | 8089 | The same pages with every weakness fixed, plus decoys: HTML-encoded reflection, the word "SQL" in page text, `/.env`, `/config.php` and `/debug/` answering **200** with a friendly error page | Anything reported here is a false positive |

`run_benchmark.py` scans both through the real PENTRIX API and scores the findings by `check_id`.

## Run it

```bash
python benchmark/lab_app.py --profile vulnerable --port 8088 &
python benchmark/lab_app.py --profile hardened   --port 8089 &

export PENTRIX_OWNER_TOKEN=$(openssl rand -hex 32)
PENTRIX_LAB_TARGETS=127.0.0.1:8088,127.0.0.1:8089 PYTHONPATH=. \
  uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 &

python benchmark/run_benchmark.py --token "$PENTRIX_OWNER_TOKEN"            # rule-based engine
python benchmark/run_benchmark.py --token "$PENTRIX_OWNER_TOKEN" --autonomous   # + AI planning agent (needs an LLM key)
```

`PENTRIX_LAB_TARGETS` is the only way to scan a loopback address, and it is port-exact:
allowing `127.0.0.1:8088` does not open any other port on that host. Lab targets are not demo
targets, so the ownership gate still applies (owner mode).

## Latest result (Light mode, rule-based engine, no LLM key)

| Metric | Result |
|---|---|
| Seeded weaknesses found (recall) | 16 / 16 (100%) |
| Precision | 100% |
| False positives on both labs | 0 |
| True findings confirmed by live replay | 100% |
| Scan time, vulnerable lab | ≈14 s |

The first run of this benchmark found a real bug: a path that answered **200** with a "friendly"
error page was reported as an exposed file. `scanner.py` now recognises error pages served with 200,
and the decoys stay in the lab so the bug cannot come back unnoticed.

## Read these numbers honestly

- The lab was written for PENTRIX's built-in Light checks, so 100% here means *the checks do what
  they claim and stay quiet on safe look-alikes*. It is not a claim about every website.
- Scoring is per check type: two XSS parameters on one site count as one `xss.reflected`.
- For a comparison with other scanners, point OWASP ZAP or Nikto at the same two labs and score
  their output against `ground_truth.json`; for real-world coverage, use OWASP Juice Shop or DVWA.
