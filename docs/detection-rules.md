# Detection Rules

This document describes the detection rules implemented in `backend/detection.py`.

## Summary

| Rule ID | Title | Severity | MITRE ATT&CK | Data source | Status |
|---|---|---:|---|---|---|
| SF-001 | Suspicious PowerShell Encoded Command | High | T1059.001 | Sysmon-style Event ID 1 (process creation) | Implemented |
| SF-002 | Local Administrators Group Membership Changed | Medium | T1098.007 | Windows Security Event ID 4732 | Implemented |

---

## SF-001 — Suspicious PowerShell Encoded Command

- **Rule ID:** `SF-001`
- **Severity:** High
- **MITRE ATT&CK:** [T1059.001 - PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- **Source event:** `event_id = 1` (process creation) with a command line
- **Detection logic:**
  1. Select process-creation events (`Event ID 1`) with non-null command lines.
  2. Match process name/path indicating PowerShell (`powershell` or `pwsh`).
  3. Match encoded-command flags (`-EncodedCommand` or `-enc`).
  4. Create a deduplicated alert (`alert_uid = sha256("SF-001:<event_uid>")`).

- **Alert fields produced:**
  - Title: `Suspicious PowerShell Encoded Command`
  - Severity: `high`
  - Status: `open`
  - MITRE: `T1059.001`
  - Description includes user, event timestamp, and source event DB ID.

- **Why this matters:** Encoded PowerShell can hide command content from quick review and is commonly used in offensive tradecraft and malware delivery.

- **Triage guidance:**
  - Decode the encoded command safely in an isolated environment.
  - Review parent/child process context and user account.
  - Determine whether the command was expected administrative or test activity.
  - Escalate to an incident if execution context is unauthorized or suspicious.

- **Known limitations:**
  - Only detects encoded-command flag usage, not all malicious PowerShell.
  - Depends on command-line logging being present in ingested telemetry.
  - Does not decode or score the payload.

## SF-002 — Local Administrators Group Membership Changed

- **Rule ID:** `SF-002`
- **Severity:** Medium
- **MITRE ATT&CK:** [T1098.007 - Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
- **Source event:** `event_id = 4732` (member added to a security-enabled local group)
- **Detection logic:**
  1. Select Security events with `Event ID 4732`.
  2. Parse `event_data` JSON.
  3. Match the local Administrators group SID: `S-1-5-32-544`.
  4. Create a deduplicated alert (`alert_uid = sha256("SF-002:<event_uid>")`).

- **Alert fields produced:**
  - Title: `Local Administrators Group Membership Changed`
  - Severity: `medium`
  - Status: `open`
  - MITRE: `T1098.007`
  - Description includes initiating account, member SID, event timestamp, and source event DB ID.

- **Why this matters:** Adding an account to local Administrators can grant high privilege and enable persistence or lateral movement.

- **Triage guidance:**
  - Confirm whether the change was approved (change ticket/admin activity).
  - Identify the initiating account and the added member.
  - Review nearby authentication and privilege-related events.
  - Treat unexpected additions as high-priority investigation items.

- **Known limitations:**
  - Only covers local Administrators group additions (`4732` + SID match).
  - Does not detect group removals, domain-group changes, or other privilege-escalation paths.
  - Alert context depends on fields present in the exported event data.

## Running detections

```bash
source .venv/bin/activate
python -m backend.detection run
```

The command scans stored events and prints counts for scanned events, matches, new alerts, and duplicates skipped.