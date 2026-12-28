# Evidence Provenance

## Source

Original source: preserved local evidence directory outside this repository (source path redacted).

This project references preserved copies of previously collected Windows EVTX evidence, Chainsaw hunt outputs, SHA-256 manifests, and investigation notes/reports used during lab analysis.

## Handling principles

- Original source files remain untouched.
- Raw EVTX files and unsanitized telemetry exports are **not** published in this repository.
- Hash manifests (SHA-256) are preserved with the evidence set to support integrity verification.
- Historical detection/hunt results are retained separately from new SIEM processing and detection runs.

## Evidence currently present in the local workspace (gitignored)

The local workspace contains evidence copies under `evidence/windows/` (including EVTX files, JSON exports, hunt outputs, and SHA-256 manifests). These files are intentionally excluded by `.gitignore` and should not be committed or published.

## Publication guidance

When sharing this project publicly:

- Keep only sanitized reports and synthetic samples in Git.
- Redact usernames, hostnames, SIDs (where sensitive), local paths, and other identifying telemetry.
- Do not claim conclusions beyond what the preserved evidence supports.