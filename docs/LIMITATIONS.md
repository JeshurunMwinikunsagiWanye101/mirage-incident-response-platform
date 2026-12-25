# Limitations & Future Improvements — P05

- Threat-intel enrichment is a deterministic synthetic-lab stand-in (bundled known-bad list + structural checks). Real deployments would integrate vetted feeds/APIs with caching and rate limits.
- Single-node SQLite; no clustering, queues, or push notifications.
- MITRE mapping is validated for format (T####(.###)/TA####) but not against a live ATT&CK catalogue.
- No email/SIEM ingestion: incidents are created via API (automation hooks are future work).
- Sessions do not expire automatically (logout/revocation endpoint is a future improvement).
- Dashboard is intentionally minimal server-rendered HTML (no JS framework build step).
