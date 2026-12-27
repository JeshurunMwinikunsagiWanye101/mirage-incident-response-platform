# Security — Incident Response Platform (P05)

- Passwords hashed with PBKDF2-HMAC-SHA256 (600k iterations); session tokens are random and stored only as SHA-256 digests.
- RBAC: `viewer` is read-only; mutations return 403. Unauthenticated requests return 401.
- All SQL is parameterized (the single f-string query interpolates only constant clause keywords; values remain bound).
- Dashboard HTML escapes all database values.
- IOC enrichment is fully offline/synthetic — no URL fetching, no external reputation calls, no real threat-intel feeds.
- Seed/demo data is fabricated training material. No functional malware, payloads, or real personal data.
- Override all demo passwords via environment variables outside a local lab.

## Post-audit hardening (SEC-01/SEC-02)

- No coded default credentials: seed passwords must come from environment variables; create_app fails fast before opening the database if unset.
- Sessions expire (IR_SESSION_TTL_SECONDS, default 28800, bounded 60..604800) and are enforced on every authenticated request; legacy tokens without expiry are rejected.
- Login throttling: IR_LOGIN_MAX_ATTEMPTS consecutive failures (default 5) lock the account for IR_LOGIN_LOCKOUT_SECONDS (default 300) with HTTP 429.


Deployment scope: throttling state is per-process; run a single instance (documented lab scope). Multi-instance deployments would need a shared throttle store.

