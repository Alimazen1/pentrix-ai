# Acceptable use — PENTRIX AI

- Scan **only** targets you own or for which you hold explicit, written authorization.
- The product refuses every request that does not set `authorized=true`.
- Local, loopback, and private-network targets are blocked.
- Probes are non-destructive: GET only, rate-limited, request-budgeted, and scope-checked on every redirect hop.
- Verification replays follow the same safety rules as the initial scan.
- Findings are indicators; they require human triage before any remediation or disclosure decision.
- Misuse is the operator's responsibility and may be unlawful.
