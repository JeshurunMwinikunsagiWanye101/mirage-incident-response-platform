# Security — Incident Response Platform (P05)

- Passwords hashed with PBKDF2-HMAC-SHA256 (600k iterations); session tokens are random and stored only as SHA-256 digests.
- RBAC: `viewer` is read-only; mutations return 403. Unauthenticated requests return 401.
- All SQL is parameterized (the single f-string query interpolates only constant clause keywords; values remain bound).
- Dashboard HTML escapes all database values.
- IOC enrichment is fully offline/synthetic — no URL fetching, no external reputation calls, no real threat-intel feeds.
- Seed/demo data is fabricated training material. No functional malware, payloads, or real personal data.
- Override all demo passwords via environment variables outside a local lab.
