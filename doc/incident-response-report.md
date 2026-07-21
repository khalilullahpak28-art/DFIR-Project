# Incident Response Report

**Incident Reference:** DFIR-LAB-2026-07-19-001
**Classification:** Simulated Incident (Controlled Lab Environment)
**Report Date:** July 21, 2026
**Prepared By:** Khalil
**Affected System:** WINDOW-VM2 (192.168.100.10)

---

## Executive Summary

On 2026-07-19, a simulated multi-stage intrusion was executed against a lab endpoint (WINDOW-VM2) to evaluate incident response and forensic investigation capability. The simulated attacker performed host reconnaissance, attempted to harvest credentials from LSASS process memory, and established persistence via two scheduled tasks.

Memory forensics and disk artifact analysis independently confirmed the reconnaissance and persistence stages. The credential-theft attempt was confirmed at the command-execution level, but endpoint protection (Windows Defender) blocked the tool's payload download before it could access LSASS memory directly — meaning the attempt is confirmed, but a successful credential theft is not.

Existing SIEM detection rules (deployed in a prior detection engineering exercise) correctly alerted on all four stages of this attack, including the blocked credential-theft attempt — providing security visibility into the attempt itself, independent of whether the underlying tool succeeded.

**Overall assessment:** the simulated attack was reconnaissance-and-persistence-successful, but credential-theft-blocked. Detection coverage for this specific attack chain was complete (4/4 relevant custom rules fired).

---

## Scope

This investigation covers a single endpoint (WINDOW-VM2) over a defined time window (2026-07-19, approximately 20:40–20:46 UTC). No other systems in the lab environment were investigated as part of this incident, as the simulated attack was contained to this single host.

---

## Timeline of Events

All times UTC, 2026-07-19 unless noted.

| Time | Event | Evidence Source |
|---|---|---|
| 20:42:41 | Attacker (simulated) begins interactive PowerShell session | Memory analysis (Volatility `pslist`) |
| 20:42:41 – 20:43:07 | Credential-theft attempt executed; download of dumping payload script blocked by endpoint protection | Memory analysis (`cmdline`); Atomic Red Team execution log |
| 20:43:07 | Persistence established via two scheduled tasks, created through a `cmd.exe` subprocess | Memory analysis (`pslist`/`cmdline`) |
| 20:45:09 | Independent disk-based confirmation of scheduled-task-creation tool execution | Prefetch analysis (PECmd) |
| 20:43:18 – 20:44:47 | Additional PowerShell activity consistent with further reconnaissance technique execution | Memory analysis (`pslist`) |
| Ongoing (persists) | Both scheduled tasks remain configured to execute on user logon and system startup | Scheduled task definition files |

---

## Indicators of Compromise (IOCs)

| Type | Value | Context |
|---|---|---|
| Scheduled Task Name | `T1053_005_OnLogon` | Persistence — triggers on user logon |
| Scheduled Task Name | `T1053_005_OnStartup` | Persistence — triggers on system startup |
| Task Payload | `cmd.exe /c calc.exe` | Test payload (stand-in for malicious executable) |
| Process Lineage | `powershell.exe → cmd.exe → schtasks.exe` | Pattern consistent with scripted persistence establishment |
| Command Pattern | `get-process lsass \| Out-Minidump` | Credential-theft attempt signature |
| Prefetch Artifact | `SCHTASKS.EXE-2DE769BF.pf` | Confirms scheduled task tool execution on disk |

---

## Root Cause

This was a controlled, simulated attack chain executed via Atomic Red Team for the purposes of this exercise — not an actual unauthorized intrusion. In a real-world equivalent scenario, the root cause enabling this attack chain would typically be: local code execution capability (an attacker already has a foothold and is executing commands directly), rather than an external entry vector, since this exercise began from the assumption of an already-compromised host.

---

## Detection & Response Assessment

Existing SIEM detection rules (deployed in a prior detection engineering project, rule IDs 100010–100013) were evaluated against this specific incident:

| Rule ID | Technique Covered | Fired for This Incident |
|---|---|---|
| 100010 | Credential Access — LSASS Memory (T1003.001) | Yes |
| 100011 | Discovery — System Information (T1082) | Yes |
| 100012 | Discovery — Network Configuration (T1016) | Yes |
| 100013 | Discovery — Local Account (T1087.001) | Yes |

All four relevant detection rules fired during this incident. Notably, the LSASS-dumping detection rule (100010) fired based on command-line pattern matching, providing visibility into the credential-theft *attempt* even though the underlying tool's payload was independently blocked by endpoint protection before real memory access occurred. This demonstrates value beyond endpoint protection alone: security visibility into attempted techniques, not just successful ones.

---

## Recommendations

1. **Maintain layered defenses.** This incident demonstrates the value of having both prevention (Windows Defender blocking the payload download) and detection (SIEM alerting on the attempt) operating together — prevention alone would have left this attempt invisible to security monitoring.
2. **Review and remove unauthorized scheduled tasks.** In a real incident, `T1053_005_OnLogon` and `T1053_005_OnStartup` (or their real-world equivalents) should be removed immediately upon discovery, and the account/session that created them should be reviewed for further signs of compromise.
3. **Investigate credential-theft attempts even when blocked.** A blocked attempt still indicates active hostile intent on the host and should trigger the same investigative response as a successful one — this incident's evidence shows the attempt was real, only the outcome was prevented by a separate control.
4. **Periodically validate detection coverage against realistic multi-stage attack chains**, not just isolated single techniques, to confirm rules continue to provide coverage as attacker behavior is chained together in realistic sequences.

---

## Appendix: Tools & Methodology

- **Memory acquisition:** WinPmem 4.0.1 (`\Device\PhysicalMemory` method)
- **Memory analysis:** Volatility 3 (v2.28.0) — `windows.pslist`, `windows.cmdline`, `windows.handles`
- **Disk artifact collection:** KAPE (Kroll Artifact Parser and Extractor)
- **Prefetch analysis:** PECmd (Eric Zimmerman)
- **Timeline consolidation:** Timeline Explorer (Eric Zimmerman)
- **SIEM correlation:** Wazuh 4.14.6, custom detection rules from prior detection engineering project

Chain of custody for the memory image was maintained via SHA-256 hash verification before and after transfer between the source VM and the analysis workstation.
