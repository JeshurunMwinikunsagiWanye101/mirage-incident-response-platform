# Mirage Incident Response and Threat Intelligence Platform

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-incident-response-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-incident-response-platform/actions/workflows/ci.yml)

**Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**

Status: **Complete — tested locally (see Testing)**

## Overview
An incident management platform for the full IR lifecycle: create and categorise incidents, score severity (impact × likelihood), assign analysts, record IOCs with offline synthetic enrichment, map MITRE ATT&CK techniques, write investigation notes, escalate, close, and export post-incident reports — all audited, all role-gated.

## Problem
Incident work scattered across chats and spreadsheets loses IOCs, timelines, and accountability. This platform centralises the record and enforces a sane lifecycle.

## Features
- Incident CRUD with enforced status transitions (NEW → IN_TRIAGE → INVESTIGATING → ESCALATED/CONTAINED → CLOSED).
- Severity auto-scoring from impact × likelihood bands.
- IOC management with strict per-type validation + deterministic synthetic enrichment (offline; flags bundled synthetic known-bad indicators).
- MITRE ATT&CK technique mapping, investigation notes, escalation workflow, closure timestamps.
- RBAC (admin/analyst write; viewer read-only), PBKDF2 password hashing, session-token auth, full audit trail.
- Live dashboard (HTML from SQLite), JSON statistics, Markdown incident reports.
- Five synthetic demonstration incidents covering account compromise, endpoint compromise, phishing, network anomaly, and policy violation.

## Technology stack
Python 3.11 · FastAPI · Uvicorn · Pydantic · SQLite · pytest/httpx (TestClient)

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (Mermaid diagram) and [docs/DESIGN.md](docs/DESIGN.md).

## Installation & configuration
```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn incident_platform.app:create_app --factory --host 127.0.0.1 --port 8000
```
Demo accounts and env overrides: [.env.example](.env.example), [docs/SETUP.md](docs/SETUP.md).

## Usage — reproducible demonstration
```powershell
python scripts/run_demo.py
```
Evidence: [evidence/demo-transcript.txt](evidence/demo-transcript.txt) · [evidence/sample-incident-report.md](evidence/sample-incident-report.md)

### Screenshot — incident dashboard (seeded synthetic data)

![Incident Response dashboard — incidents table with severity and status](docs/screenshots/dashboard.png)

*Genuine capture from the running application seeded with the bundled synthetic incidents.*

## Testing
```powershell
python -m pytest -q
```
Results recorded in `evidence/test-results.txt` (regenerated during final verification).

## Security considerations
See [docs/SECURITY.md](docs/SECURITY.md). Synthetic lab data only; enrichment never fetches external resources.

## Skills demonstrated
Incident response lifecycle · severity scoring · IOC management & enrichment · MITRE ATT&CK mapping · RBAC & audit trails · secure API development · technical reporting

## Limitations & future improvements
See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License & contributions
MIT — see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md).
