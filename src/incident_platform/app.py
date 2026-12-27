"""FastAPI application: incident management API + server-rendered dashboard."""

# ruff: noqa: B008  # FastAPI Depends() in parameter defaults is the framework idiom

from __future__ import annotations

import html
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .config import Settings
from .db import audit, connect, expiry_timestamp, utc_now
from .domain import (
    CATEGORIES,
    SEVERITIES,
    DomainError,
    enrich_ioc,
    severity_from_score,
    validate_ioc,
    validate_mitre,
    validate_transition,
)
from .security import new_session_token, seed_users, token_digest, verify_password

WRITE_ROLES = {"admin", "analyst"}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    category: str = Field(min_length=1, max_length=64)
    impact: int = Field(default=3, ge=1, le=5)
    likelihood: int = Field(default=3, ge=1, le=5)
    assignee: str | None = Field(default=None, max_length=64)
    mitre_techniques: str = Field(default="", max_length=512)


class TransitionIn(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    note: str | None = Field(default=None, max_length=2000)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class IocIn(BaseModel):
    type: str = Field(min_length=1, max_length=16)
    value: str = Field(min_length=1, max_length=512)
    source: str = Field(default="synthetic-lab", max_length=128)
    confidence: str = Field(default="medium", max_length=32)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    seed_passwords = settings.require_seed_passwords()  # fail fast before opening the DB
    conn = connect(settings.db_path)
    seed_users(conn, seed_passwords)
    app = FastAPI(title="Mirage Incident Response Platform")
    app.state.connection = conn  # exposed so tests/demos can close cleanly (Windows file locks)

    def current_user(request: Request) -> dict[str, Any]:
        header = request.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token")
        digest = token_digest(header[7:].strip())
        row = conn.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token_digest = ? AND s.expires_at > ?", (digest, utc_now())).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Invalid or expired session")
        return dict(row)

    def require_write(user: dict[str, Any]) -> None:
        if user["role"] not in WRITE_ROLES:
            raise HTTPException(status_code=403, detail="Role may not modify incidents")

    def get_incident(incident_id: int) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return dict(row)

    _login_failures: dict[str, tuple[int, float]] = {}

    def _login_locked(username: str) -> bool:
        _count, locked_until = _login_failures.get(username, (0, 0.0))
        return locked_until > time.monotonic()

    def _record_failed_login(username: str) -> None:
        count, _locked_until = _login_failures.get(username, (0, 0.0))
        count += 1
        locked_until = time.monotonic() + settings.login_lockout_seconds if count >= settings.login_max_attempts else 0.0
        _login_failures[username] = (count, locked_until)

    @app.post("/api/auth/login")
    def login(payload: LoginIn) -> dict[str, Any]:
        if _login_locked(payload.username):
            raise HTTPException(status_code=429, detail="Too many failed login attempts; try again later")
        row = conn.execute("SELECT username, role, password_hash FROM users WHERE username = ?",
                           (payload.username,)).fetchone()
        if row is None or not verify_password(payload.password, row["password_hash"]):
            _record_failed_login(payload.username)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        _login_failures.pop(payload.username, None)
        token = new_session_token()
        conn.execute("INSERT INTO sessions(token_digest, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                     (token_digest(token), row["username"], utc_now(), expiry_timestamp(settings.session_ttl_seconds)))
        conn.commit()
        audit(conn, row["username"], "LOGIN", "user", row["username"])
        return {"access_token": token, "token_type": "bearer",  # nosec B105
                "user": {"username": row["username"], "role": row["role"]}}

    @app.get("/api/me")
    def me(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        return user

    @app.post("/api/incidents", status_code=201)
    def create_incident(payload: IncidentIn,
                        user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        if payload.category not in CATEGORIES:
            raise HTTPException(status_code=422, detail=f"Unknown category: {payload.category}")
        try:
            severity = severity_from_score(payload.impact, payload.likelihood)
            techniques = validate_mitre(payload.mitre_techniques)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        now = utc_now()
        cur = conn.execute(
            "INSERT INTO incidents(title, description, category, severity, status, assignee,"
            " mitre_techniques, impact, likelihood, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, 'NEW', ?, ?, ?, ?, ?, ?)",
            (payload.title, payload.description, payload.category, severity,
             payload.assignee, ",".join(techniques), payload.impact, payload.likelihood, now, now))
        conn.commit()
        incident_id = int(cur.lastrowid)
        audit(conn, user["username"], "INCIDENT_CREATED", f"incident:{incident_id}", severity)
        return get_incident(incident_id)

    @app.get("/api/incidents")
    def list_incidents(status: str | None = None, severity: str | None = None,
                       user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        clauses, params = [], []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            if severity.upper() not in SEVERITIES:
                raise HTTPException(status_code=422, detail="Invalid severity filter")
            clauses.append("severity = ?")
            params.append(severity.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM incidents {where} ORDER BY created_at DESC, id DESC",  # nosec B608 - constants only
            params).fetchall()
        return {"incidents": [dict(r) for r in rows], "count": len(rows)}

    @app.get("/api/incidents/{incident_id}")
    def incident_detail(incident_id: int,
                        user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        incident = get_incident(incident_id)
        iocs = [dict(r) for r in conn.execute(
            "SELECT * FROM iocs WHERE incident_id = ? ORDER BY id", (incident_id,)).fetchall()]
        notes = [dict(r) for r in conn.execute(
            "SELECT * FROM notes WHERE incident_id = ? ORDER BY id", (incident_id,)).fetchall()]
        return {"incident": incident, "iocs": iocs, "notes": notes,
                "ioc_enrichment": [enrich_ioc(i["type"], i["value"]) for i in iocs]}

    @app.post("/api/incidents/{incident_id}/transition")
    def transition(incident_id: int, payload: TransitionIn,
                   user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        incident = get_incident(incident_id)
        try:
            validate_transition(incident["status"], payload.status)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        closed_at = utc_now() if payload.status == "CLOSED" else None
        conn.execute(
            "UPDATE incidents SET status = ?, closed_at = COALESCE(?, closed_at), updated_at = ? WHERE id = ?",
            (payload.status, closed_at, utc_now(), incident_id))
        conn.commit()
        if payload.note:
            conn.execute("INSERT INTO notes(incident_id, author, body, created_at) VALUES (?, ?, ?, ?)",
                         (incident_id, user["username"], payload.note, utc_now()))
            conn.commit()
        audit(conn, user["username"], "INCIDENT_TRANSITION", f"incident:{incident_id}",
              f"{incident['status']}->{payload.status}")
        return get_incident(incident_id)

    @app.post("/api/incidents/{incident_id}/escalate")
    def escalate(incident_id: int, payload: TransitionIn,
                 user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        payload.status = "ESCALATED"
        return transition(incident_id, payload, user)

    @app.post("/api/incidents/{incident_id}/notes", status_code=201)
    def add_note(incident_id: int, payload: NoteIn,
                 user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_incident(incident_id)
        cur = conn.execute(
            "INSERT INTO notes(incident_id, author, body, created_at) VALUES (?, ?, ?, ?)",
            (incident_id, user["username"], payload.body, utc_now()))
        conn.commit()
        audit(conn, user["username"], "NOTE_ADDED", f"incident:{incident_id}", "")
        row = conn.execute("SELECT * FROM notes WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/incidents/{incident_id}/iocs", status_code=201)
    def add_ioc(incident_id: int, payload: IocIn,
                user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_incident(incident_id)
        try:
            value = validate_ioc(payload.type, payload.value)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if payload.confidence not in {"low", "medium", "high"}:
            raise HTTPException(status_code=422, detail="confidence must be low|medium|high")
        cur = conn.execute(
            "INSERT INTO iocs(incident_id, type, value, source, confidence, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, payload.type, value, payload.source, payload.confidence, utc_now()))
        conn.commit()
        audit(conn, user["username"], "IOC_ADDED", f"incident:{incident_id}", f"{payload.type}:{value}")
        row = conn.execute("SELECT * FROM iocs WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        result = dict(row) if row else {}
        result["enrichment"] = enrich_ioc(payload.type, value)
        return result

    @app.get("/api/stats")
    def stats(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        by_status = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) AS n FROM incidents GROUP BY status").fetchall()}
        by_severity = {r["severity"]: r["n"] for r in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM incidents GROUP BY severity").fetchall()}
        return {
            "incidents": conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
            "iocs": conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0],
            "open": sum(n for s, n in by_status.items() if s not in {"CLOSED", "FALSE_POSITIVE"}),
            "by_status": by_status, "by_severity": by_severity,
        }

    @app.get("/api/incidents/{incident_id}/report", response_class=PlainTextResponse)
    def incident_report(incident_id: int,
                        user: dict[str, Any] = Depends(current_user)) -> str:
        detail = incident_detail(incident_id, user)
        inc = detail["incident"]
        lines = [
            f"# Incident Report — #{inc['id']}: {inc['title']}",
            "",
            f"- Category: {inc['category']} | Severity: {inc['severity']} | Status: {inc['status']}",
            f"- Assignee: {inc['assignee'] or 'unassigned'} | MITRE ATT&CK: {inc['mitre_techniques'] or 'n/a'}",
            f"- Impact {inc['impact']} × Likelihood {inc['likelihood']} | Created {inc['created_at']}",
            "", "## Description", inc["description"] or "(none)", "", "## IOCs (synthetic lab data)",
        ]
        for ioc in detail["iocs"]:
            lines.append(f"- [{ioc['type']}] {ioc['value']} (source={ioc['source']}, confidence={ioc['confidence']})")
        if not detail["iocs"]:
            lines.append("- (none recorded)")
        lines += ["", "## Investigation notes"]
        for note in detail["notes"]:
            lines.append(f"- {note['created_at']} {note['author']}: {note['body']}")
        if not detail["notes"]:
            lines.append("- (none recorded)")
        lines += ["", "Generated from live platform data. All IOCs are synthetic lab indicators."]
        return "\n".join(lines) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        rows = conn.execute(
            "SELECT id, title, category, severity, status, assignee FROM incidents"
            " ORDER BY id DESC LIMIT 50").fetchall()
        body_rows = "".join(
            "<tr>" + "".join(
                f"<td>{html.escape(str(row[key]))}</td>"
                for key in ("id", "title", "category", "severity", "status", "assignee")) + "</tr>"
            for row in rows) or "<tr><td colspan='6'>No incidents yet — create one via the API.</td></tr>"
        counts = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Mirage Incident Response Platform</title></head><body>"
            "<h1>Mirage — Incident Response &amp; Threat Intelligence</h1>"
            f"<p>Incidents in database: <strong>{counts}</strong>. "
            "All data is synthetic lab data. Log in via <code>POST /api/auth/login</code>, then use the JSON API.</p>"
            "<table border='1' cellspacing='0' cellpadding='4'>"
            "<tr><th>ID</th><th>Title</th><th>Category</th><th>Severity</th><th>Status</th><th>Assignee</th></tr>"
            f"{body_rows}</table></body></html>"
        )

    return app


def serve() -> None:
    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=int(__import__("os").environ.get("IR_PORT", "8000")))
