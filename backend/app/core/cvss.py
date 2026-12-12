"""
PENTRIX AI - small CVSS v3.1 base-score calculator + finding-type metric map.
Implements the FIRST CVSS v3.1 specification (base metrics only).
"""
from __future__ import annotations

import math
from typing import Dict, Tuple

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


def roundup(value: float) -> float:
    """CVSS v3.1 Roundup (Appendix A) - avoids floating point artefacts."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> Dict[str, str]:
    parts = vector.strip().split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        parts = parts[1:]
    metrics = dict(p.split(":", 1) for p in parts if ":" in p)
    missing = [m for m in METRIC_ORDER if m not in metrics]
    if missing:
        raise ValueError(f"CVSS vector missing metrics: {missing}")
    return metrics


def build_vector(m: Dict[str, str]) -> str:
    return "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in METRIC_ORDER)


def base_score(metrics: Dict[str, str]) -> float:
    changed = metrics["S"] == "C"
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[metrics["PR"]]
    iss = 1 - (1 - CIA[metrics["C"]]) * (1 - CIA[metrics["I"]]) * (1 - CIA[metrics["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * AV[metrics["AV"]] * AC[metrics["AC"]] * pr * UI[metrics["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def severity_from_score(score: float) -> str:
    """Qualitative rating (CVSS v3.1 table 14). 0.0 is mapped to 'info'."""
    if score <= 0:
        return "info"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def score_vector(vector: str) -> Tuple[float, str]:
    metrics = parse_vector(vector)
    score = base_score(metrics)
    return score, severity_from_score(score)


def _v(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N") -> str:
    return build_vector(dict(AV=av, AC=ac, PR=pr, UI=ui, S=s, C=c, I=i, A=a))


# Finding type (check_id) -> CVSS v3.1 vector. Documented rationale in README.
CVSS_BY_CHECK: Dict[str, str] = {
    "hdr.csp": _v(ac="H", ui="R", c="L", i="L"),
    "hdr.hsts": _v(ac="H", ui="R", c="L", i="L"),
    "hdr.xfo": _v(ac="L", ui="R", i="L"),
    "hdr.xcto": _v(ac="H", ui="R", i="L"),
    "hdr.referrer": _v(ac="H", ui="R", c="L"),
    "hdr.permissions": _v(),
    "disc.server": _v(),
    "disc.powered_by": _v(ac="H", c="L"),
    "cookie.secure": _v(ac="H", ui="R", c="H"),
    "cookie.httponly": _v(ac="H", ui="R", c="L"),
    "transport.http": _v(ac="H", ui="R", c="H", i="H"),
    "exposure.env": _v(c="H", i="H"),
    "exposure.git": _v(c="H"),
    "exposure.sql": _v(c="H"),
    "exposure.phpinfo": _v(c="L"),
    "exposure.api_docs": _v(c="L"),
    "exposure.public_file": _v(),
    "exposure.admin_login": _v(),
    "exposure.generic": _v(ac="H", c="L"),
    "cors.credentials": _v(ui="R", c="H", i="L"),
    "cors.wildcard": _v(ac="H", ui="R", c="L"),
    "xss.reflected": _v(ui="R", s="C", c="L", i="L"),
    "sqli.error": _v(ac="H", c="H", i="H"),
}

DEFAULT_VECTOR = _v(ac="H", c="L")


def cvss_for_check(check_id: str) -> Dict[str, object]:
    vector = CVSS_BY_CHECK.get(check_id, DEFAULT_VECTOR)
    score, sev = score_vector(vector)
    return {"vector": vector, "score": score, "severity": sev}


if __name__ == "__main__":  # quick self-test against published reference values
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[0] == 9.8
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")[0] == 6.1
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")[0] == 10.0
    assert score_vector("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")[0] == 5.5
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")[0] == 0.0
    print("cvss self-test OK")
