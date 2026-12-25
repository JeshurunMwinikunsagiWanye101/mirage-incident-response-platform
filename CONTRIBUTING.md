# Contributing

1. Branch from `main`, keep changes focused, and add tests for new behaviour.
2. Run `python -m pytest -q` and `ruff check src tests` (install dev tools as needed).
3. Run `python scripts/run_demo.py` and commit only real generated evidence.
4. Never commit secrets, real IOCs from production incidents, or real personal data — synthetic lab data only.
