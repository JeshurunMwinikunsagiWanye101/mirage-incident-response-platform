# Incident Report — #1: Suspicious account activity — repeated failed logins

- Category: account_compromise | Severity: HIGH | Status: ESCALATED
- Assignee: analyst | MITRE ATT&CK: T1110.001,T1078
- Impact 4 × Likelihood 4 | Created 2026-12-25T00:54:49Z

## Description
Synthetic telemetry: 14 failed logins for account j.adjei in 10 minutes followed by one success from a new synthetic source IP.

## IOCs (synthetic lab data)
- [ip] 203.0.113.66 (source=synthetic-lab, confidence=high)
- [domain] evil-c2.example.lab (source=synthetic-lab, confidence=medium)

## Investigation notes
- 2026-12-25T00:54:50Z analyst: moved to IN_TRIAGE (demo)
- 2026-12-25T00:54:50Z analyst: moved to INVESTIGATING (demo)
- 2026-12-25T00:54:50Z analyst: escalated to IR lead (demo)

Generated from live platform data. All IOCs are synthetic lab indicators.
