# SentinelForge Architecture

## Purpose

SentinelForge is a local-first mini-SIEM/SOC lab project. It ingests exported Windows telemetry, stores normalized events in SQLite, applies rule-based detections, and exposes the results through a FastAPI API and a React dashboard.

## Components

### 1. Ingestion engine (`backend/siem.py`)
- Accepts JSON files containing an array of Windows event records.
- Normalizes common fields (timestamp, event ID, provider, host, user, process, command line).
- Stores the full event payload in `event_data` (JSON) and preserves the original record in `raw_json` (local DB only).
- Deduplicates events using a SHA-256 `event_uid` derived from source identity fields.

### 2. Detection engine (`backend/detection.py`)
- Reads normalized events from SQLite.
- Applies rule-based detections:
  - `SF-001` Suspicious PowerShell Encoded Command (`T1059.001`)
  - `SF-002` Local Administrators Group Membership Changed (`T1098.007`)
- Inserts deduplicated alerts using deterministic `alert_uid` values.

### 3. Data store (SQLite)
- Local file: `data/sentinelforge.db`
- Tables:
  - `events`: normalized telemetry and raw JSON payload
  - `alerts`: detection outputs linked to source events
  - `incidents`: analyst-created investigation records

### 4. API (`backend/api.py`)
- FastAPI service for dashboard and local automation.
- Read endpoints: health, stats, events, alerts, incidents.
- Write endpoints: create incident, update incident.
- Uses Pydantic validation for incident payloads.

### 5. Frontend (`frontend/`)
- React + TypeScript + Vite single-page dashboard.
- Views: overview, event explorer, alerts, incidents.
- Polls API data and supports incident creation/status updates.
- Event chart is lazy-loaded to keep the initial bundle smaller.

## Runtime flow

```mermaid
sequenceDiagram
    participant W as Windows Lab (Sysmon/Security)
    participant J as Exported JSON
    participant S as siem.py
    participant DB as SQLite
    participant D as detection.py
    participant API as FastAPI
    participant UI as React Dashboard

    W->>J: Export/convert EVTX telemetry to JSON
    J->>S: python -m backend.siem ingest <file.json>
    S->>DB: Insert normalized events (dedupe by event_uid)
    D->>DB: Scan events and insert alerts (dedupe by alert_uid)
    UI->>API: GET /api/stats/events/alerts/incidents
    API->>DB: Query data
    DB-->>API: Rows
    API-->>UI: JSON response
    UI->>API: POST/PATCH /api/incidents
    API->>DB: Create/update incident
```

## Design choices

- **SQLite for simplicity:** zero service dependencies and easy local reproducibility.
- **Deterministic IDs:** prevents duplicate event/alert records during repeated imports/runs.
- **Small rule set:** favors explainable detections over noisy coverage.
- **Local-only CORS/API defaults:** matches home-lab scope and reduces accidental exposure.
- **Evidence separation:** raw evidence remains outside the git repository; DB is local and ignored.

## Trust boundaries / security notes

- API has no authentication and is intended for localhost use only.
- Raw event JSON may contain sensitive fields; the DB stores them locally and must not be published.
- The dashboard displays stored telemetry for analyst use; sanitize before sharing screenshots or exports.
- Detection outputs are investigative leads, not proof of compromise.