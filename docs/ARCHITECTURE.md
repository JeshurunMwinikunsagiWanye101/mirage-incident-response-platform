# Architecture — Incident Response Platform (P05)

```mermaid
flowchart LR
    UI[Dashboard HTML /] --> APP[FastAPI app]
    API[JSON API + Bearer auth] --> APP
    APP --> DOM[domain.py<br/>severity · transitions · IOC validation · enrichment]
    APP --> DB[(SQLite<br/>incidents · iocs · notes · users · sessions · audit_log)]
    APP --> SEC[security.py<br/>PBKDF2 + session digests]
    APP --> REP[Markdown incident report]
```

## Modules
| Module | Responsibility |
|---|---|
| `src/incident_platform/domain.py` | Pure logic: severity bands, status machine, IOC/MITRE validation, synthetic enrichment |
| `src/incident_platform/app.py` | API + dashboard; RBAC; audit on every mutation |
| `src/incident_platform/db.py` | Schema + connection + audit helper |
| `src/incident_platform/security.py` | Password hashing, session tokens, seed users |
| `src/incident_platform/config.py` | Env-based settings |

## Trust boundaries
- All mutating endpoints require a bearer session; viewers are read-only (403 on write).
- Enrichment is offline and synthetic: it never fetches URLs or calls reputation services.
- Demo credentials are local-lab defaults overridable by environment variables (see `.env.example`).
