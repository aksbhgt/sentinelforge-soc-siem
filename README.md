# SentinelForge — SOC & SIEM Home Lab

SentinelForge is a lightweight, local-first SOC/SIEM portfolio project built to demonstrate practical security monitoring, Windows telemetry ingestion, rule-based detection, evidence-driven investigation, and incident tracking on a modest Ubuntu workstation (8 GB RAM target).

The project combines a Python ingestion/detection engine, a SQLite data store, a FastAPI backend, and a React + TypeScript dashboard. It is designed for a small, reproducible home-lab workflow rather than production-scale security operations.

## Project overview

**Objective:** Build a defensible, locally runnable mini-SIEM that can ingest Windows endpoint telemetry, normalize and store events, generate detection alerts mapped to MITRE ATT&CK, and support analyst triage through a dashboard and incident register.

**What this project demonstrates:**
- Windows Sysmon/Security event ingestion from exported JSON telemetry.
- Normalized event storage with deduplication.
- Rule-based detections with MITRE ATT&CK mapping.
- REST API for health, statistics, events, alerts, and incidents.
- Analyst-facing dashboard for monitoring and incident management.
- Evidence provenance and case-report documentation.

## Features and capabilities

- **Ingestion engine (`backend/siem.py`)**: parses Windows event JSON exports, normalizes key fields, stores records in SQLite, and prevents duplicate inserts using a deterministic event UID.
- **Detection engine (`backend/detection.py`)**: runs rule-based checks over stored events and creates deduplicated alerts.
- **Detection rules (current):**
  - **SF-001 — Suspicious PowerShell Encoded Command** (High, `T1059.001`)
  - **SF-002 — Local Administrators Group Membership Changed** (Medium, `T1098.007`)
- **FastAPI backend (`backend/api.py`)**: exposes health/stats/events/alerts/incidents endpoints and supports incident creation/updates.
- **React dashboard (`frontend/`)**: overview metrics, event distribution chart, event explorer, alert table, and incident management UI.
- **Incident workflow**: create incidents, track status (`open`, `investigating`, `resolved`, `closed`), and record analyst notes.
- **Evidence handling**: preserved evidence manifests/reports and documented provenance (original evidence is kept outside this repository).

## Architecture

```mermaid
flowchart LR
    A[Windows VM\nSysmon + Security logs] --> B[EVTX export / JSON conversion]
    B --> C[Ingestion engine\nbackend/siem.py]
    C --> D[(SQLite\n data/sentinelforge.db)]
    D --> E[Detection engine\nbackend/detection.py]
    E --> D
    D --> F[FastAPI backend\nbackend/api.py]
    F --> G[React dashboard\nfrontend/src]
    G --> H[Analyst review\nEvents / Alerts / Incidents]
    H --> I[Case reports & notes\nreports/ + docs/]
```

### Data flow (summary)

1. Windows endpoint telemetry is collected in an isolated lab (Sysmon/Security EVTX).
2. Evidence is exported/converted to JSON for ingestion (original EVTX remains preserved outside the repo).
3. `siem.py` normalizes and inserts events into SQLite (`events` table) with deduplication.
4. `detection.py` evaluates stored events and writes deduplicated alerts (`alerts` table).
5. `api.py` serves read/write endpoints for the dashboard and API consumers.
6. The dashboard displays metrics, events, alerts, and supports incident tracking (`incidents` table).

## Technology stack

| Layer | Technology |
|---|---|
| Ingestion / detection | Python 3 (standard library + project modules) |
| API | FastAPI, Pydantic, Uvicorn |
| Database | SQLite (local file: `data/sentinelforge.db`) |
| Frontend | React 19, TypeScript, Vite, Recharts, Lucide React |
| Testing | Python `unittest` (API uses FastAPI `TestClient`) |
| Lab evidence / hunting (external) | Windows Sysmon, Windows Security logs, Chainsaw, SigmaHQ |

## Repository structure

```text
sentinelforge-soc-siem/
├── README.md
├── LICENSE
├── requirements.txt
├── .gitignore
├── .env.example
├── backend/
│   ├── api.py            # FastAPI REST API
│   ├── detection.py      # Rule-based detections (SF-001, SF-002)
│   └── siem.py           # Ingestion, normalization, SQLite schema/stats
├── frontend/
│   ├── .env.example
│   ├── package.json
│   ├── package-lock.json
│   ├── README.md
│   └── src/              # React dashboard
├── tests/                # Backend unit/API tests (unittest)
├── docs/
│   ├── architecture.md
│   ├── detection-rules.md
│   ├── lab-setup.md
│   └── evidence-provenance.md
├── reports/              # Case reports (sanitized for publication)
└── samples/              # Sanitized sample telemetry
```

> Note: `data/`, local `.venv/`, `frontend/node_modules/`, frontend build output, raw EVTX evidence, and unsanitized JSON dumps are intentionally excluded from version control.

## Installation requirements

- **OS:** Linux (developed/tested on Ubuntu)
- **Python:** 3.12+ (3.10+ should work; project validated with Python 3.12)
- **Node.js:** 20+ recommended (for Vite/React frontend tooling)
- **npm:** comes with Node.js
- **Disk/RAM:** lightweight local setup; designed for an 8 GB RAM machine

No Docker, paid services, or external SIEM platforms are required.

## Local setup

### 1) Clone/open the project

```bash
cd ~/projects/sentinelforge-soc-siem
```

### 2) Backend setup (Python)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 3) Frontend setup

```bash
cd frontend
npm install
cp .env.example .env.local   # optional; default already points to local API
cd ..
```

## Environment configuration

### Backend
- No secrets are required for local operation.
- The backend uses a local SQLite database at `data/sentinelforge.db` (created automatically).
- CORS is configured for local Vite dev/preview ports (`5173`, `5174`, `4173`).

### Frontend (`frontend/.env.local`)
```env
VITE_API_URL=http://127.0.0.1:8000
```

A root `.env.example` and `frontend/.env.example` are provided with placeholders/default local values only.

## Running the project

Run commands from the project root (`~/projects/sentinelforge-soc-siem`) unless noted.

### Start the backend API

```bash
source .venv/bin/activate
uvicorn backend.api:app --reload --host 127.0.0.1 --port 8000
```

- API root: `http://127.0.0.1:8000/`
- Health: `http://127.0.0.1:8000/api/health`
- Swagger docs: `http://127.0.0.1:8000/docs`

### Start the frontend dashboard

```bash
cd frontend
npm run dev
```

- Dashboard (Vite default): `http://127.0.0.1:5173`

## Evidence ingestion instructions

SentinelForge ingests **JSON-exported Windows event records** (not raw EVTX directly). This keeps the ingestion path simple and transparent.

### Recommended safe workflow

1. Collect Windows EVTX evidence in an isolated lab VM.
2. Preserve original EVTX files and SHA-256 hashes outside this repository.
3. Convert/export the events to JSON (array of event records) using your trusted workflow.
4. Ingest the JSON file(s) into SentinelForge:

```bash
source .venv/bin/activate
python -m backend.siem ingest /path/to/exported-events.json
```

5. Run detections:

```bash
python -m backend.detection run
```

6. View database stats:

```bash
python -m backend.siem stats
```

### Important safety notes
- Do **not** copy raw EVTX files into the public repository.
- Do **not** ingest or publish unsanitized telemetry containing sensitive identifiers.
- The ingestion command stores normalized event data in the local SQLite DB (`data/sentinelforge.db`), which is gitignored.

## Detection rule explanations (MITRE ATT&CK)

### SF-001 — Suspicious PowerShell Encoded Command
- **Severity:** High
- **MITRE ATT&CK:** `T1059.001` (Command and Scripting Interpreter: PowerShell)
- **Data source:** Sysmon-style process creation events (`Event ID 1`) with command-line data
- **Logic:** Flags PowerShell (`powershell.exe` / `pwsh`) process creation events containing encoded-command flags (e.g., `-EncodedCommand`, `-enc`).
- **Why it matters:** Encoded PowerShell commands can obscure script content and are commonly used to evade casual inspection.
- **Response guidance:** Decode and review the command, validate the parent process/user context, and confirm whether the activity was authorized.

### SF-002 — Local Administrators Group Membership Changed
- **Severity:** Medium
- **MITRE ATT&CK:** `T1098.007` (Account Manipulation: Additional Local or Domain Groups)
- **Data source:** Windows Security auditing event (`Event ID 4732`)
- **Logic:** Flags events where a member is added to the local Administrators group (target SID `S-1-5-32-544`).
- **Why it matters:** Unauthorized privilege escalation via local admin group changes is a high-impact persistence/privilege action.
- **Response guidance:** Validate the initiating account, target member, and change ticket/authorization; investigate surrounding authentication and process activity.

See [`docs/detection-rules.md`](docs/detection-rules.md) for details.

## Incident investigation workflow

1. **Triage alerts** in the dashboard (or via `/api/alerts`) and review severity, MITRE mapping, and source event context.
2. **Pivot into events** using the event explorer/search to inspect related process, user, and command-line telemetry.
3. **Create an incident** when activity requires tracking (dashboard "Create incident" or `POST /api/incidents`).
4. **Document findings** in analyst notes and update status as the investigation progresses.
5. **Record evidence and conclusions** in case reports under `reports/` (sanitized for publication).
6. **Preserve evidence integrity**: keep original evidence/hashes outside the repo and do not overwrite source artifacts.

## API endpoint documentation

Base URL (local): `http://127.0.0.1:8000`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API metadata and links |
| GET | `/api/health` | Health check (DB connectivity) |
| GET | `/api/stats` | Aggregate counts and breakdowns |
| GET | `/api/events` | List events (filters: `event_id`, `severity`, `search`, `limit`, `offset`) |
| GET | `/api/alerts` | List alerts (filters: `status`, `severity`, `limit`, `offset`) |
| GET | `/api/incidents` | List incidents (filters: `status`, `severity`, `limit`, `offset`) |
| POST | `/api/incidents` | Create an incident |
| GET | `/api/incidents/{incident_id}` | Get a single incident |
| PATCH | `/api/incidents/{incident_id}` | Update incident fields (`title`, `description`, `severity`, `status`, `analyst_notes`) |

### Example API calls

```bash
curl http://127.0.0.1:8000/api/health
curl "http://127.0.0.1:8000/api/events?limit=10&event_id=4732"
curl "http://127.0.0.1:8000/api/alerts?severity=high"
curl -X POST http://127.0.0.1:8000/api/incidents \
  -H "Content-Type: application/json" \
  -d '{"title":"Suspicious admin change review","severity":"medium","description":"Review SF-002 alert context."}'
```

## Testing and production build commands

### Backend tests (from project root)

```bash
source .venv/bin/activate
python -m pip check
python -m unittest discover -s tests -p "test_*.py" -v
```

### Frontend lint and production build

```bash
cd frontend
npm run lint
npm run build
```

### Verified local results (this workspace)

- Python dependency check: `No broken requirements found.`
- Backend tests: `22` tests passing (`unittest`, Python 3.12)
- Frontend lint: passes (`eslint .`)
- Frontend production build: passes (`tsc -b && vite build`)
- Local DB snapshot (existing workspace data): `4088` events, `2` alerts, `1` incident

> The API test suite emits a third-party deprecation warning from the FastAPI/Starlette testclient stack; tests still pass. No tests or checks were disabled.

## Actual lab findings and limitations

### Actual lab findings (from documented cases)

- **Case 001 (Windows baseline investigation):** No confirmed malicious activity was identified in the collected telemetry. Detections were assessed as expected/likely benign baseline or analyst-generated activity, with residual items documented for follow-up.
- **Exercise 002 (Encoded PowerShell detection):** A controlled encoded PowerShell execution was generated and detected by the hunting workflow (MITRE `T1059.001` context). The exercise validated telemetry collection and detection/analysis workflow; it did **not** establish malicious activity.

The repository also contains a local lab snapshot with two generated alerts matching the implemented rules (SF-001 and SF-002) and incident-tracking capability.

### Limitations

- Not a production SIEM (no distributed ingestion, correlation engine, authentication, or HA).
- Ingestion expects JSON-exported event arrays; raw EVTX parsing is not performed by the app.
- Detection coverage is intentionally small (two rules) for clarity and defensibility.
- SQLite is single-file/local and suitable for lab-scale data only.
- Evidence reviewed in reports is limited to collected lab exports; no network telemetry or threat-intel enrichment is included.
- Dashboard/API are designed for local use (no auth/RBAC/hardening for internet exposure).

## Visual identity (official palette)

| Color | Hex | Role |
|---|---|---|
| Midnight Black | `#0B0B0C` | Main application background |
| Pure White | `#FFFFFF` | Primary text and high-contrast elements |
| Lime Green | `#C6F432` | Primary accent, active navigation, highlights and key indicators |

Supporting UI shades used for depth/contrast (not brand replacements): `#141416` (surfaces), `#1B1B1E` (secondary surfaces), `#29292D` (borders), `#A1A1AA` (muted text), `#202711` (subtle lime surface).

## Screenshots

> Genuine screenshots captured from the locally running SentinelForge dashboard (real app + local lab dataset). Sensitive UI values (usernames/hostnames/SIDs/paths) were visually redacted before capture; the underlying database was not modified.

### Overview dashboard
![SentinelForge Overview Dashboard](docs/screenshots/overview.png)

### Event Explorer
![SentinelForge Event Explorer](docs/screenshots/event-explorer.png)

### Detection Alerts
![SentinelForge Detection Alerts](docs/screenshots/detection-alerts.png)

### Incident Management
![SentinelForge Incident Management](docs/screenshots/incident-management.png)

## Security and privacy considerations

- **Evidence integrity:** original evidence is preserved outside the repository; do not overwrite or delete source artifacts.
- **No raw telemetry publication:** raw EVTX files, local SQLite DBs, unsanitized JSON dumps, and raw hunt outputs are excluded by `.gitignore`.
- **Sensitive data handling:** reports/examples should be sanitized before publication (usernames, hostnames, SIDs, local paths, and other identifying telemetry).
- **Local-only defaults:** API/dashboard are configured for localhost development; do not expose them publicly without adding authentication and security controls.
- **Defensive framing:** detections and lab exercises are documented as telemetry/analysis outcomes, not proof of compromise unless supported by evidence.

## Related documentation

- [Architecture](docs/architecture.md)
- [Detection rules](docs/detection-rules.md)
- [Lab setup](docs/lab-setup.md)
- [Evidence provenance](docs/evidence-provenance.md)
- [Case 001 report](reports/case-001-windows-baseline.md)
- [Exercise 002 report](reports/exercise-002-encoded-powershell.md)
