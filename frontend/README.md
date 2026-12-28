# SentinelForge Frontend

React + TypeScript + Vite dashboard for the SentinelForge SOC/SIEM project.

## What this UI provides

- **Overview:** event/alert/incident totals, alert severity summary, top event IDs chart, recent alerts.
- **Event explorer:** searchable recent event telemetry from the API.
- **Detection alerts:** alert table with severity, status, MITRE technique, and source event.
- **Incidents:** create and update incident records (status/notes workflow).

## Requirements

- Node.js 20+ recommended
- Backend API running locally (default: `http://127.0.0.1:8000`)

## Setup

```bash
npm install
cp .env.example .env.local   # optional
```

## Environment

`frontend/.env.example`:

```env
VITE_API_URL=http://127.0.0.1:8000
```

## Run

```bash
npm run dev      # local dev server (Vite)
npm run lint     # ESLint
npm run build    # TypeScript project build + Vite production build
npm run preview  # preview production build
```

## Notes

- The dashboard expects the SentinelForge FastAPI backend.
- The event distribution chart is lazy-loaded to reduce initial bundle size.
- This UI is intended for local lab use; do not expose it publicly without proper auth/hardening.