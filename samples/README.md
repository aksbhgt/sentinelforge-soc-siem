# Samples

This directory contains **sanitized/synthetic** sample data for demonstrating SentinelForge's ingestion format.

## Files

- `sanitized-windows-events.sample.json` — small synthetic JSON array showing the Windows-event shape expected by `python -m backend.siem ingest`.

## Notes

- Values are fictional/redacted (e.g., `LAB-HOST`, `lab-user`).
- Do not place real unsanitized telemetry exports in this directory.
- Raw EVTX files, real JSON dumps, and hunt outputs must remain outside the repository.