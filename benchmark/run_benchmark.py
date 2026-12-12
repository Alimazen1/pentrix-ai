"""
PENTRIX AI benchmark runner.

Scans the two lab profiles through the real PENTRIX API (owner mode) and scores the result against
benchmark/ground_truth.json:

  recall     = seeded weaknesses found on the vulnerable lab / all seeded weaknesses
  precision  = correct findings / all scored findings (vulnerable + hardened)
  false pos. = findings on the hardened lab, where nothing is vulnerable
  verified   = share of true findings that the live-replay gate marked Confirmed

Usage (PENTRIX, the vulnerable lab on :8088 and the hardened lab on :8089 must be running):
    PENTRIX_LAB_TARGETS=127.0.0.1:8088,127.0.0.1:8089 PENTRIX_OWNER_TOKEN=... uvicorn backend.app.main:app
    python benchmark/run_benchmark.py --api http://127.0.0.1:8000 --token "$PENTRIX_OWNER_TOKEN"
Add --autonomous to let the AI agent plan the scan (needs an LLM key on the server).
Writes benchmark/results.json and prints a Markdown table.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent


def run_scan(client: httpx.Client, target: str, mode: str, autonomous: bool, timeout: int) -> dict:
    r = client.post("/api/scan", json={"target_url": target, "authorized": True, "mode": mode,
                                       "autonomous": autonomous, "notes": "benchmark"})
    r.raise_for_status()
    sid = r.json()["id"]
    t0 = time.time()
    while True:
        s = client.get(f"/api/scan/{sid}").json()
        if s["status"] in ("completed", "failed", "stopped", "error"):
            s["_seconds"] = round(time.time() - t0, 1)
            s["_id"] = sid
            return s
        if time.time() - t0 > timeout:
            raise TimeoutError(f"scan {sid} did not finish in {timeout}s")
        time.sleep(2)


def _confirmed(f: dict) -> bool:
    return f.get("verified") in (True, 1) or str(f.get("verdict") or "").upper() == "CONFIRMED"


def score(vuln_scan: dict, hard_scan: dict, truth: dict) -> dict:
    expected = set(truth["vulnerable"])
    env = set(truth["environmental"])

    def ids(scan):
        out = {}
        for f in scan.get("findings") or []:
            cid = f.get("check_id") or ""
            if cid and cid not in env:
                out.setdefault(cid, []).append(f)
        return out

    v, h = ids(vuln_scan), ids(hard_scan)
    tp = sorted(expected & set(v))
    fn = sorted(expected - set(v))
    fp_v = sorted(set(v) - expected)           # reported on the vulnerable lab but not seeded
    fp_h = sorted(h)                            # anything on the hardened lab is wrong
    n_fp = len(fp_v) + len(fp_h)
    confirmed = [c for c in tp if any(_confirmed(f) for f in v[c])]
    return {
        "seeded": len(expected),
        "true_positives": tp,
        "missed": fn,
        "false_positives_vulnerable_lab": fp_v,
        "false_positives_hardened_lab": fp_h,
        "recall_pct": round(100 * len(tp) / len(expected), 1) if expected else 0.0,
        "precision_pct": round(100 * len(tp) / (len(tp) + n_fp), 1) if (tp or n_fp) else 0.0,
        "false_positive_count": n_fp,
        "live_confirmed_pct": round(100 * len(confirmed) / len(tp), 1) if tp else 0.0,
        "seconds_vulnerable": vuln_scan["_seconds"],
        "seconds_hardened": hard_scan["_seconds"],
        "requests_vulnerable": (vuln_scan.get("summary") or {}).get("requests_sent"),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--token", required=True, help="PENTRIX owner token")
    ap.add_argument("--vulnerable", default="http://127.0.0.1:8088/")
    ap.add_argument("--hardened", default="http://127.0.0.1:8089/")
    ap.add_argument("--mode", default="light", choices=("light", "deep", "aggressive"))
    ap.add_argument("--autonomous", action="store_true")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--out", default=str(HERE / "results.json"))
    a = ap.parse_args()

    truth = json.loads((HERE / "ground_truth.json").read_text())
    with httpx.Client(base_url=a.api, timeout=60, headers={"X-Pentrix-Owner-Token": a.token}) as c:
        if not c.get("/api/owner/status").json().get("owner"):
            sys.exit("Owner token rejected (it must match PENTRIX_OWNER_TOKEN and be at least 32 characters).")
        vs = run_scan(c, a.vulnerable, a.mode, a.autonomous, a.timeout)
        hs = run_scan(c, a.hardened, a.mode, a.autonomous, a.timeout)

    res = score(vs, hs, truth)
    res.update(mode=a.mode, autonomous=a.autonomous, scan_ids=[vs["_id"], hs["_id"]],
               run_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    Path(a.out).write_text(json.dumps(res, indent=2))

    print(f"| Metric | Result |\n|---|---|")
    print(f"| Seeded weaknesses found (recall) | {len(res['true_positives'])}/{res['seeded']} ({res['recall_pct']}%) |")
    print(f"| Precision | {res['precision_pct']}% |")
    print(f"| False positives (both labs) | {res['false_positive_count']} |")
    print(f"| True findings confirmed by live replay | {res['live_confirmed_pct']}% |")
    print(f"| Scan time (vulnerable lab) | {res['seconds_vulnerable']} s |")
    if res["missed"]:
        print("\nMissed:", ", ".join(res["missed"]))
    if res["false_positive_count"]:
        print("False positives:", ", ".join(res["false_positives_vulnerable_lab"] + res["false_positives_hardened_lab"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
