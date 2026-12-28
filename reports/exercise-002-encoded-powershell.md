# SOC Investigation — Exercise 002
## Encoded PowerShell Detection

Date: 27 December 2026
Environment: Windows VM / Sysmon / Chainsaw / Sigma

### Publication note
Identifying lab values (username/host-specific identifiers) are redacted in this public copy. Investigation conclusions are unchanged.

### Objective
Generate controlled PowerShell execution using an encoded command
and identify it through endpoint telemetry.

### Evidence
- Sysmon export: Sysmon-Exercise002.evtx
- Chainsaw output: exercise002-hunt-results
- Sigma rules loaded: 2,394
- Detections: 27 across 25 event documents

### Primary Finding
Event ID: 1
Record ID: 2363
Process: powershell.exe
PID: 5220
Parent PID: 1136
User: <LAB-HOST>\<lab-user> (redacted)
Integrity: High

Detection:
- Non Interactive PowerShell Process Spawned
- Suspicious Execution of Powershell with Base64

ATT&CK mapping:
T1059.001 — PowerShell

Decoded command:
Get-Date | Out-File "$env:TEMP\SOC-Lab-Exercise002.txt"

### Secondary Finding
Event ID 1, Record ID 1395:
net.exe mapped a drive letter to a VirtualBox shared folder (`\\<VBOX-SHARE>\<redacted>`).

This was expected VirtualBox shared-folder activity.

### Assessment
The primary detection corresponds to the deliberately generated
encoded PowerShell execution. The command completed successfully
and produced the expected output file.

No malicious activity was established by this exercise.
Other Sigma matches require separate contextual investigation.

### Limitations
The exported EVTX contains historical system activity as well
as the controlled exercise. Sigma matches are detections, not
proof of compromise.

### Conclusion
Exercise 002 successfully demonstrated endpoint telemetry
collection, encoded PowerShell detection, process investigation,
and MITRE ATT&CK mapping.
