"""Tests: domain logic, auth/RBAC, incident lifecycle, IOCs, reports, UI."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from incident_platform.app import create_app
from incident_platform.config import Settings
from incident_platform.domain import (
    DomainError,
    enrich_ioc,
    severity_from_score,
    validate_ioc,
    validate_mitre,
    validate_transition,
)


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(Settings.from_env(root=ROOT, db_path=tmp_path / "t.db")))


def auth(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture()
def analyst(client: TestClient) -> dict[str, str]:
    return auth(client, "analyst", "MirageAnalyst!2026")


# -------------------------------------------------------------------- domain

def test_severity_bands() -> None:
    assert severity_from_score(5, 5) == "CRITICAL"
    assert severity_from_score(4, 4) == "HIGH"
    assert severity_from_score(3, 3) == "MEDIUM"
    assert severity_from_score(1, 2) == "LOW"
    with pytest.raises(DomainError):
        severity_from_score(0, 3)
    with pytest.raises(DomainError):
        severity_from_score(6, 3)


def test_transition_machine() -> None:
    validate_transition("NEW", "IN_TRIAGE")
    validate_transition("INVESTIGATING", "ESCALATED")
    with pytest.raises(DomainError):
        validate_transition("CLOSED", "NEW")
    with pytest.raises(DomainError):
        validate_transition("NEW", "ESCALATED")


def test_ioc_validation() -> None:
    assert validate_ioc("ip", "203.0.113.66") == "203.0.113.66"
    assert validate_ioc("domain", "Evil-C2.Example.lab") == "evil-c2.example.lab"
    with pytest.raises(DomainError):
        validate_ioc("ip", "not-an-ip")
    with pytest.raises(DomainError):
        validate_ioc("sha256", "abcd")
    with pytest.raises(DomainError):
        validate_ioc("carrier-pigeon", "x")


def test_mitre_validation() -> None:
    assert validate_mitre("T1110.001, t1078") == ["T1110.001", "T1078"]
    with pytest.raises(DomainError):
        validate_mitre("TA99")


def test_enrichment_flags_synthetic_known_bad() -> None:
    hit = enrich_ioc("ip", "203.0.113.66")
    assert hit["known_bad_synthetic"] is True and hit["risk"] == "high"
    miss = enrich_ioc("ip", "198.51.100.23")
    assert miss["known_bad_synthetic"] is False


# ----------------------------------------------------------------------- api

def test_login_wrong_password_and_me(client: TestClient, analyst: dict[str, str]) -> None:
    assert client.post("/api/auth/login",
                       json={"username": "analyst", "password": "wrong"}).status_code == 401
    me = client.get("/api/me", headers=analyst)
    assert me.status_code == 200 and me.json()["role"] == "analyst"
    assert client.get("/api/me").status_code == 401


def test_incident_lifecycle_and_rbac(client: TestClient, analyst: dict[str, str]) -> None:
    created = client.post("/api/incidents", headers=analyst, json={
        "title": "Suspicious account activity", "category": "account_compromise",
        "impact": 4, "likelihood": 4, "mitre_techniques": "T1110.001"})
    assert created.status_code == 201
    inc = created.json()
    assert inc["severity"] == "HIGH" and inc["status"] == "NEW"
    iid = inc["id"]

    bad = client.post(f"/api/incidents/{iid}/transition", headers=analyst,
                      json={"status": "CLOSED"})  # NEW->CLOSED is allowed; use invalid below
    assert bad.status_code == 200

    viewer = auth(client, "viewer", "MirageViewer!2026")
    assert client.post("/api/incidents", headers=viewer, json={
        "title": "nope", "category": "other"}).status_code == 403


def test_invalid_transition_rejected(client: TestClient, analyst: dict[str, str]) -> None:
    created = client.post("/api/incidents", headers=analyst, json={
        "title": "t", "category": "other", "impact": 1, "likelihood": 1})
    iid = created.json()["id"]
    resp = client.post(f"/api/incidents/{iid}/transition", headers=analyst,
                       json={"status": "ESCALATED"})
    assert resp.status_code == 422


def test_iocs_notes_escalate_report_stats(client: TestClient, analyst: dict[str, str]) -> None:
    created = client.post("/api/incidents", headers=analyst, json={
        "title": "Compromised endpoint (synthetic)", "category": "malware",
        "impact": 5, "likelihood": 3})
    iid = created.json()["id"]
    ioc = client.post(f"/api/incidents/{iid}/iocs", headers=analyst,
                      json={"type": "ip", "value": "203.0.113.66", "confidence": "high"})
    assert ioc.status_code == 201 and ioc.json()["enrichment"]["known_bad_synthetic"] is True
    assert client.post(f"/api/incidents/{iid}/iocs", headers=analyst,
                       json={"type": "ip", "value": "999.1.1.1"}).status_code == 422
    note = client.post(f"/api/incidents/{iid}/notes", headers=analyst,
                       json={"body": "Isolating host for triage (synthetic action)"})
    assert note.status_code == 201
    for status in ("IN_TRIAGE", "INVESTIGATING"):
        assert client.post(f"/api/incidents/{iid}/transition", headers=analyst,
                           json={"status": status}).status_code == 200
    esc = client.post(f"/api/incidents/{iid}/escalate", headers=analyst, json={"status": "ESCALATED"})
    assert esc.status_code == 200 and esc.json()["status"] == "ESCALATED"

    report = client.get(f"/api/incidents/{iid}/report", headers=analyst)
    assert report.status_code == 200
    assert "203.0.113.66" in report.text and "MITRE" in report.text

    stats = client.get("/api/stats", headers=analyst)
    assert stats.json()["incidents"] == 1 and stats.json()["iocs"] == 1


def test_dashboard_renders(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200 and "Incident Response" in resp.text
