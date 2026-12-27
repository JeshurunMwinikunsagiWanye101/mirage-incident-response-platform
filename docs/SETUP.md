# Setup — Incident Response Platform (P05)

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn incident_platform.app:create_app --factory --host 127.0.0.1 --port 8000
```

Local demo accounts (override via `.env` variables before any non-lab use):
`admin` / `analyst` / `viewer` with the passwords in `.env.example`.

## Demonstration (reproducible, isolated temp DB)
```powershell
python scripts/run_demo.py
```
Writes `evidence/demo-transcript.txt` and `evidence/sample-incident-report.md`.

## Tests
```powershell
python -m pytest -q
```

## API sketch
- `POST /api/auth/login` → bearer token
- `POST /api/incidents` (analyst/admin), `GET /api/incidents?status=&severity=`
- `POST /api/incidents/{id}/transition`, `POST /api/incidents/{id}/escalate`
- `POST /api/incidents/{id}/iocs`, `POST /api/incidents/{id}/notes`
- `GET /api/stats`, `GET /api/incidents/{id}/report` (Markdown), `GET /` dashboard

## First-run credentials (audit remediation, SEC-01/SEC-02)

There are no default passwords. Before starting the server, set IR_ADMIN_PASSWORD, IR_ANALYST_PASSWORD and IR_VIEWER_PASSWORD in your shell environment (see .env.example for placeholders + optional IR_SESSION_TTL_SECONDS / IR_LOGIN_MAX_ATTEMPTS / IR_LOGIN_LOCKOUT_SECONDS). The app fails fast with a clear message if they are missing. Sessions expire after the TTL (default 8h); repeated failed logins trigger a temporary lockout (429). Tests/demos inject isolated lab passwords explicitly via Settings(seed_passwords=...) against temporary databases only.

