"""Reproducible demonstration using FastAPI TestClient on an isolated DB.

Flow: login as analyst -> create the 5 synthetic seed incidents -> attach
IOCs (offline enrichment) -> add investigation notes -> triage/escalate one
incident -> close one as false positive -> stats + markdown report export.
Writes real evidence files. No external systems are contacted.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient

from incident_platform.app import create_app
from incident_platform.config import Settings


def main() -> int:
    evidence = ROOT / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    lines: list[str] = ["Mirage Incident Response Platform — demonstration (synthetic data only)", ""]

    def log(text: str) -> None:
        lines.append(text)
        print(text)

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings.from_env(root=ROOT, db_path=Path(tmp) / "demo.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})
        fastapi_app = create_app(settings)
        client = TestClient(fastapi_app)

        login = client.post("/api/auth/login", json={"username": "analyst",
                                                     "password": "MirageAnalyst!2026"})
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        log(f"LOGIN analyst -> HTTP {login.status_code} role={login.json()['user']['role']}")

        seeds = json.loads((ROOT / "data" / "seed_incidents.json").read_text(encoding="utf-8"))
        created_ids: list[int] = []
        for seed in seeds:
            payload = {k: seed[k] for k in
                       ("title", "description", "category", "impact", "likelihood", "assignee", "mitre_techniques")}
            resp = client.post("/api/incidents", json=payload, headers=headers)
            assert resp.status_code == 201, resp.text
            inc = resp.json()
            created_ids.append(inc["id"])
            log(f"CREATE #{inc['id']} [{inc['severity']}] {inc['title']}")
            for ioc in seed["iocs"]:
                r = client.post(f"/api/incidents/{inc['id']}/iocs", json=ioc, headers=headers)
                assert r.status_code == 201, r.text
                log(f"  IOC {r.json()['type']}={r.json()['value']} enrichment_risk={r.json()['enrichment']['risk']}")

        first = created_ids[0]
        for status in ("IN_TRIAGE", "INVESTIGATING"):
            r = client.post(f"/api/incidents/{first}/transition",
                            json={"status": status, "note": f"moved to {status} (demo)"}, headers=headers)
            assert r.status_code == 200, r.text
            log(f"TRANSITION #{first} -> {status}: HTTP 200")
        r = client.post(f"/api/incidents/{first}/escalate",
                        json={"status": "ESCALATED", "note": "escalated to IR lead (demo)"}, headers=headers)
        assert r.status_code == 200, r.text
        log(f"ESCALATE #{first} -> ESCALATED: HTTP 200 severity={r.json()['severity']}")

        last = created_ids[-1]
        for status in ("IN_TRIAGE", "INVESTIGATING", "FALSE_POSITIVE"):
            r = client.post(f"/api/incidents/{last}/transition", json={"status": status}, headers=headers)
            assert r.status_code == 200, r.text
        log(f"CLOSE-TEST #{last}: NEW->IN_TRIAGE->INVESTIGATING->FALSE_POSITIVE: HTTP 200")

        viewer_login = client.post("/api/auth/login", json={"username": "viewer",
                                                            "password": "MirageViewer!2026"})
        vheaders = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}
        denied = client.post("/api/incidents", json={"title": "x", "category": "other"}, headers=vheaders)
        log(f"RBAC viewer create incident -> HTTP {denied.status_code} (expected 403)")

        stats = client.get("/api/stats", headers=headers)
        log(f"STATS {json.dumps(stats.json())}")

        report = client.get(f"/api/incidents/{first}/report", headers=headers)
        assert report.status_code == 200
        (evidence / "sample-incident-report.md").write_text(report.text, encoding="utf-8")
        log(f"REPORT incident #{first} written: evidence/sample-incident-report.md ({len(report.text)} chars)")

        dash = client.get("/")
        log(f"DASHBOARD GET / -> HTTP {dash.status_code} contains_table={('<table' in dash.text)}")
        client.close()
        fastapi_app.state.connection.close()

    (evidence / "demo-transcript.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nTranscript saved: {evidence / 'demo-transcript.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
