# Lab Setup

This document describes a reproducible, local lab workflow for generating and analyzing the telemetry used by SentinelForge. It reflects the project's home-lab scope (Ubuntu host, Windows VM, local-only tooling).

## Lab goals

- Collect Windows endpoint telemetry (Sysmon + Security logs).
- Preserve original evidence and hashes.
- Export telemetry for ingestion into SentinelForge.
- Run detections and document findings.

## Reference lab environment

- **Host:** Ubuntu Linux workstation (8 GB RAM target)
- **Endpoint VM:** Windows 11 VM (VirtualBox)
- **Telemetry sources:** Sysmon Operational log, Windows Security log
- **Hunting/analysis tools (external):** Chainsaw + Sigma rules (used during evidence analysis)
- **Project tools:** Python 3, SQLite, FastAPI, React/Vite

> This is a lab setup, not production guidance.

## 1) Prepare the Windows VM (isolated)

1. Create a Windows VM in VirtualBox (or similar) on an isolated/local lab network.
2. Install Sysmon with a configuration appropriate for process and registry telemetry.
3. Enable Windows Security auditing needed for account/group change events (e.g., Security Group Management / User Account Management as applicable to your lab policy).
4. Create a non-production test user/account for exercise activity.

## 2) Generate baseline and controlled test activity

Examples used in this project:

- **Baseline activity:** normal system startup/logon/logoff and background service activity.
- **Controlled exercise (SF-001 context):** execute an encoded PowerShell command in the lab VM to generate Sysmon process-creation telemetry.
- **Controlled/admin event (SF-002 context):** perform a local group membership change in a controlled manner to generate Security Event ID 4732.

Only perform tests in an isolated lab you own/control.

## 3) Collect and preserve evidence

1. Export relevant EVTX files (for example, Sysmon Operational and Security).
2. Compute SHA-256 hashes and save the manifest.
3. Store original evidence outside this repository (the project references preserved copies/hashes; originals remain untouched).
4. Record provenance in `docs/evidence-provenance.md`.

## 4) Export telemetry for SentinelForge ingestion

SentinelForge ingests JSON arrays of event records (not raw EVTX).

- Convert/export EVTX records to JSON using your chosen trusted method.
- Keep exported JSON local if it contains unsanitized identifiers.
- A sanitized format example is provided in `samples/sanitized-windows-events.sample.json`.

## 5) Ingest and detect

From the project root:

```bash
source .venv/bin/activate
python -m backend.siem ingest /path/to/exported-events.json
python -m backend.detection run
python -m backend.siem stats
```

## 6) Run the SOC dashboard

Backend:

```bash
source .venv/bin/activate
uvicorn backend.api:app --reload --host 127.0.0.1 --port 8000
```

Frontend (new terminal):

```bash
cd frontend
npm install
npm run dev
```

## 7) Document the investigation

- Create/update an incident in the dashboard.
- Write a case report in `reports/` (sanitize identifiers before publishing).
- Record durable decisions and evidence notes in `docs/`.

## Safety and privacy checklist

- Do not publish raw EVTX files or unsanitized JSON exports.
- Do not commit the local SQLite DB (`data/sentinelforge.db`).
- Redact usernames, hostnames, SIDs (when sensitive), local paths, and IPs from public-facing artifacts.
- Keep conclusions evidence-based; do not label lab simulations as real compromise.