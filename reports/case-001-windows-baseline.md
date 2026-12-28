# SOC Investigation Report — Case 001

**Case:** Windows Endpoint Baseline Investigation  
**Date:** 27 December 2026  
**Endpoint:** Windows 11 VirtualBox VM  
**Analyst:** SOC Analyst (name redacted)  
**Tools:** Sysmon, Chainsaw 2.18.3, SigmaHQ

## Publication note

Identifying lab values (username/host-specific identifiers) are redacted in this public copy. Investigation conclusions are unchanged.

## 1. Objective

Investigate Windows endpoint telemetry, identify Sigma detections, correlate process and account activity, and determine whether suspicious activity is present.

## 2. Evidence collected

- `Sysmon-Operational.evtx`
- `Security.evtx`
- `evidence-sha256.txt`
- `hunt-results`
- `security-hunt-results`
- `sysmon-dump.json`
- `security-dump.json`

Both original EVTX files passed SHA-256 verification.

## 3. Detection summary

**Sysmon: 7 detections**

| Detection | Assessment |
|---|---|
| Sysmon configuration change | Expected during installation |
| LSASS AuditLevel registry modification | Likely benign Windows initialization |
| MIDI registry modifications (2) | Likely benign audio service activity |
| OneDriveSetup.exe deletion (2) | Likely updater cleanup; further context desirable |
| `whoami` execution | Confirmed analyst-generated test |

**Security: 5 detections**

| Event ID | Activity | Assessment |
|---|---|---|
| 4728 | WDAGUtilityAccount added to `<LAB-DOMAIN>\None` | Likely benign initialization |
| 4720 | WDAGUtilityAccount created | Expected system account |
| 4728 | <lab-user> (redacted) added to `<LAB-DOMAIN>\None` | Likely initial account setup |
| 4720 | <lab-user> (redacted) created | Likely initial account setup |
| 4647 | <lab-user> (redacted) logged off | Normal logoff |

## 4. Process correlation

**LSASS registry event**
- Process: `C:\Windows\System32\wininit.exe`
- Parent: `C:\Windows\System32\smss.exe`
- User: `NT AUTHORITY\SYSTEM`

**MIDI registry events**
- Process: `C:\Windows\System32\svchost.exe`
- Service: `AudioEndpointBuilder`
- Parent: `C:\Windows\System32\services.exe`
- User: `NT AUTHORITY\SYSTEM`

These process relationships are consistent with normal Windows initialization and audio service activity.

## 5. Account investigation

- `<lab-user>` (redacted): enabled; member of Users and Administrators.
- `WDAGUtilityAccount`: disabled.
- Event 4728 group SID ending `-513` resolved to `<LAB-DOMAIN>\None` (local domain/group context).
- No evidence in these two 4728 events of an addition to the Administrators group.

## 6. Analyst conclusion

No confirmed malicious activity was identified in the collected telemetry.

Most detections appear consistent with Windows initialization, system services, OneDrive cleanup, and deliberate analyst testing.

The OneDrive deletion events remain classified as likely benign rather than conclusively harmless.

**Disposition:** No confirmed incident. Baseline investigation completed with residual items documented.

## 7. Limitations

- Investigation is limited to the two collected EVTX files.
- No network telemetry or external threat intelligence correlation was performed.
- Historical account membership was not independently reconstructed beyond the recorded Security events.
- No claim of complete endpoint compromise exclusion is made.

## 8. Recommended next steps

1. Preserve the original evidence and hashes.
2. Investigate the OneDrive deletion events' surrounding process activity.
3. Configure repeatable Sysmon and Security log collection.
4. Add a controlled attack simulation in the isolated lab.
5. Validate detections and response procedures against known test activity.

**Case status:** Initial baseline investigation documented.
