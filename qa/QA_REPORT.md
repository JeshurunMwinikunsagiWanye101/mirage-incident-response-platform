# QA & Security Review — Mirage Incident Response Platform (P05)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** Independent subagents were unavailable (platform usage limit). This is a separate post-build verification pass with claims re-executed, disclosed here and in the master report.
**Date:** 2026-12-25

## Verification executed

| Check | Result |
|---|---|
| `python -m pytest -q` | **10 passed** (domain: severity bands, transitions, IOC/MITRE validation, enrichment; API: login, RBAC, lifecycle, IOCs, notes, escalate, report, stats, dashboard) |
| `ruff check src tests scripts` | Clean after fixes (incl. file-level B008 exemption for FastAPI `Depends` idiom) |
| `bandit -r src -q` | Exit 0 (B105 `bearer` false positive + B608 constant-clause query suppressed with justification) |
| `python scripts/run_demo.py` | Exit 0; 5 incidents created, IOC enrichment risk flags, escalate + false-positive close paths, viewer RBAC 403 verified, stats + report + dashboard verified. Evidence: `evidence/demo-transcript.txt`, `evidence/sample-incident-report.md` |

## Findings

- **F-01 MEDIUM (fixed):** SQLite connection created without `check_same_thread=False` crashed under FastAPI TestClient's worker thread. Fixed in `db.connect`.
- **F-02 MEDIUM (fixed):** Demo failed on Windows temp-dir cleanup because the DB connection stayed open. Fixed by exposing `app.state.connection` and closing it in the demo (and in tests via tmp_path isolation).
- **F-03 LOW (accepted):** Bandit B105 on `"token_type": "bearer"` (OAuth scheme name, not a secret) and B608 on the incident-list query (only constant clause keywords interpolated; values bound). Both suppressed inline with justification.
- **F-04 LOW (accepted):** Ruff B008 on FastAPI `Depends()` defaults — the framework idiom; file-level exemption documented in `app.py`.

## Gates

G1 PASS · G2 PASS · G3 PASS (10 tests) · G4 PASS (RBAC/auth verified live in demo) · G5 PASS · G6 CONDITIONAL (Director QA; subagent unavailable — disclosed) · G7 PASS pending final master verification.

## Decision

**CONDITIONAL PASS** — no CRITICAL/HIGH findings remain.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-01: removed coded default passwords; Settings.from_env now reads IR_*_PASSWORD env vars (or explicit test/demo injection) and require_seed_passwords() fails fast before DB connect. Regression: test_missing_seed_passwords_fail_fast.
- SEC-02: sessions carry expires_at (migration for existing DBs; TTL env-configurable); login throttling with lockout (429). Regressions: test_session_expiry_enforced, test_login_throttling_locks_out.
- Verification: pytest 13 passed (10 original + 3 new); ruff clean (src tests scripts); bandit -r src clean; demo runs green. Evidence refreshed under evidence/.

