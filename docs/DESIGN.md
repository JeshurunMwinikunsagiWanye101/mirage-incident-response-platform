# Design — Incident Response and Threat Intelligence Platform (P05)

## Problem
During an incident, analysts juggle tickets, chat threads, and spreadsheets. Details get lost, IOCs are not correlated, and post-incident reporting starts from scratch. This platform gives one auditable home for an incident's lifecycle: categorisation, severity, assignment, IOCs with enrichment, MITRE ATT&CK mapping, notes, escalation, closure, and reporting.

## Intended users
SOC/IR analysts (create, triage, escalate), IR leads (admin), and read-only stakeholders (viewer).

## Functional requirements
1. Incident CRUD with category, impact×likelihood severity scoring, assignee, MITRE ATT&CK techniques.
2. Enforced status lifecycle: NEW → IN_TRIAGE → INVESTIGATING → (ESCALATED) → CONTAINED → CLOSED / FALSE_POSITIVE.
3. IOC management (ip/domain/url/sha256/md5/email/file_name) with strict validation and deterministic **synthetic offline** enrichment (no external lookups, no fetching of malicious URLs).
4. Investigation notes, escalation shortcut, closure timestamps.
5. Role-based access: admin/analyst write; viewer read-only. Full audit trail of mutations.
6. Dashboard (server-rendered HTML from live DB), JSON stats, per-incident Markdown report export.
7. Five synthetic demonstration incidents (account compromise, compromised endpoint, phishing, network anomaly, policy violation) — no functional malware, no real data.

## Non-functional requirements
Local-first SQLite, env-based config, PBKDF2 password hashing, opaque session tokens stored as digests, parameterized SQL, HTML escaping.

## Dependencies
Python 3.11, FastAPI, Uvicorn, Pydantic, SQLite (stdlib); pytest + httpx for tests.

## Acceptance criteria
- `python scripts/run_demo.py` executes the full workflow and writes `evidence/demo-transcript.txt` + `evidence/sample-incident-report.md`.
- Invalid transitions/IOCs/RBAC violations are rejected with 4xx (tested).
- `python -m pytest -q` passes.
