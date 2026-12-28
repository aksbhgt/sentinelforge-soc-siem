#!/usr/bin/env python3
"""SentinelForge REST API."""

import json
import sqlite3
from typing import Optional, Literal
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from backend.siem import DB_PATH, connect

app = FastAPI(
    title="SentinelForge SIEM API",
    description="REST API for the SentinelForge SOC platform.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)


def get_db():
    db = connect(DB_PATH)
    try:
        yield db
    finally:
        db.close()


def parse_event(row):
    item = dict(row)
    try:
        item["event_data"] = json.loads(item["event_data"])
    except (TypeError, json.JSONDecodeError):
        item["event_data"] = {}
    return item


@app.get("/")
def root():
    return {
        "name": "SentinelForge SIEM API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get("/api/health")
def health():
    db = get_db()
    try:
        connection = next(db)
        connection.execute("SELECT 1")
        return {
            "status": "healthy",
            "database": "connected",
            "database_path": str(DB_PATH),
        }
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    finally:
        db.close()


@app.get("/api/stats")
def stats():
    db = connect(DB_PATH)
    try:
        totals = {
            "events": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "alerts": db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "incidents": db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
        }

        alerts_by_severity = {
            row["severity"]: row["total"]
            for row in db.execute("""
                SELECT severity, COUNT(*) AS total
                FROM alerts GROUP BY severity
            """)
        }

        alerts_by_status = {
            row["status"]: row["total"]
            for row in db.execute("""
                SELECT status, COUNT(*) AS total
                FROM alerts GROUP BY status
            """)
        }

        events_by_provider = {
            row["provider"] or "Unknown": row["total"]
            for row in db.execute("""
                SELECT provider, COUNT(*) AS total
                FROM events GROUP BY provider
            """)
        }

        events_by_id = {
            str(row["event_id"]): row["total"]
            for row in db.execute("""
                SELECT event_id, COUNT(*) AS total
                FROM events
                GROUP BY event_id
                ORDER BY total DESC
                LIMIT 15
            """)
        }

        return {
            "totals": totals,
            "alerts_by_severity": alerts_by_severity,
            "alerts_by_status": alerts_by_status,
            "events_by_provider": events_by_provider,
            "top_event_ids": events_by_id,
        }
    finally:
        db.close()


@app.get("/api/events")
def list_events(
    event_id: Optional[int] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    db = connect(DB_PATH)
    try:
        conditions = []
        params = []

        if event_id is not None:
            conditions.append("event_id = ?")
            params.append(event_id)

        if severity:
            conditions.append("LOWER(severity) = LOWER(?)")
            params.append(severity)

        if search:
            conditions.append("""
                (COALESCE(process_name, '') LIKE ?
                 OR COALESCE(username, '') LIKE ?
                 OR COALESCE(command_line, '') LIKE ?
                 OR COALESCE(provider, '') LIKE ?)
            """)
            term = f"%{search}%"
            params.extend([term, term, term, term])

        where = "WHERE " + " AND ".join(conditions) if conditions else ""

        total = db.execute(
            f"SELECT COUNT(*) FROM events {where}", params
        ).fetchone()[0]

        rows = db.execute(f"""
            SELECT id, source_file, timestamp, event_id, provider,
                   channel, computer, username, process_name,
                   parent_process, command_line, severity, event_data,
                   ingested_at
            FROM events
            {where}
            ORDER BY timestamp DESC, id DESC
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [parse_event(row) for row in rows],
        }
    finally:
        db.close()


@app.get("/api/alerts")
def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    db = connect(DB_PATH)
    try:
        conditions = []
        params = []

        if status:
            conditions.append("LOWER(a.status) = LOWER(?)")
            params.append(status)

        if severity:
            conditions.append("LOWER(a.severity) = LOWER(?)")
            params.append(severity)

        where = "WHERE " + " AND ".join(conditions) if conditions else ""

        total = db.execute(
            f"SELECT COUNT(*) FROM alerts a {where}", params
        ).fetchone()[0]

        rows = db.execute(f"""
            SELECT a.id, a.title, a.description, a.severity, a.status,
                   a.source_event_id, a.mitre_technique, a.created_at,
                   e.event_id AS source_event_type,
                   e.timestamp AS source_event_timestamp,
                   e.source_file AS source_file
            FROM alerts a
            LEFT JOIN events e ON e.id = a.source_event_id
            {where}
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [dict(row) for row in rows],
        }
    finally:
        db.close()


@app.get("/api/incidents")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    db = connect(DB_PATH)
    try:
        conditions = []
        params = []

        if status:
            conditions.append("LOWER(status) = LOWER(?)")
            params.append(status)

        if severity:
            conditions.append("LOWER(severity) = LOWER(?)")
            params.append(severity)

        where = "WHERE " + " AND ".join(conditions) if conditions else ""

        total = db.execute(
            f"SELECT COUNT(*) FROM incidents {where}", params
        ).fetchone()[0]

        rows = db.execute(f"""
            SELECT id, title, description, severity, status,
                   analyst_notes, created_at, updated_at
            FROM incidents
            {where}
            ORDER BY updated_at DESC, id DESC
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [dict(row) for row in rows],
        }
    finally:
        db.close()


# ---------- Incident management ----------

class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=5000)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    analyst_notes: str = Field(default="", max_length=10000)


class IncidentUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    status: Optional[Literal["open", "investigating", "resolved", "closed"]] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=10000)


@app.post("/api/incidents", status_code=201)
def create_incident(payload: IncidentCreate):
    db = connect(DB_PATH)
    try:
        now = datetime.now(timezone.utc).isoformat()

        cursor = db.execute("""
            INSERT INTO incidents (
                title, description, severity, status,
                analyst_notes, created_at, updated_at
            ) VALUES (?, ?, ?, 'open', ?, ?, ?)
        """, (
            payload.title,
            payload.description,
            payload.severity,
            payload.analyst_notes,
            now,
            now,
        ))

        db.commit()

        row = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (cursor.lastrowid,)
        ).fetchone()

        return dict(row)
    finally:
        db.close()


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: int):
    db = connect(DB_PATH)
    try:
        row = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()

        if row is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        return dict(row)
    finally:
        db.close()


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: int, payload: IncidentUpdate):
    updates = payload.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPException(status_code=400, detail="No update fields provided")

    if any(value is None for value in updates.values()):
        raise HTTPException(status_code=422, detail="Update values cannot be null")

    allowed_fields = {
        "title", "description", "severity", "status", "analyst_notes"
    }

    if not set(updates).issubset(allowed_fields):
        raise HTTPException(status_code=400, detail="Invalid update field")

    db = connect(DB_PATH)
    try:
        existing = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()

        if existing is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        updates["updated_at"] = datetime.now(timezone.utc).isoformat()

        assignments = ", ".join(
            f"{field} = ?" for field in updates
        )

        db.execute(
            f"UPDATE incidents SET {assignments} WHERE id = ?",
            [*updates.values(), incident_id]
        )
        db.commit()

        row = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()

        return dict(row)
    finally:
        db.close()
