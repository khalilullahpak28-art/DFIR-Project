# Memory Forensics & Incident Timeline Reconstruction

A digital forensics and incident response (DFIR) project simulating a realistic multi-stage compromise, then investigating it using memory forensics, disk artifact analysis, and timeline reconstruction — cross-referenced against SIEM detection data from a prior detection engineering project.

This is the third project in a progressive SOC portfolio: (1) SOC automation with Wazuh/Shuffle/TheHive, (2) MITRE ATT&CK-mapped detection engineering with a custom MISP integration, and (3) this project, shifting focus from *detecting* attacks in real time to *investigating* them after the fact.

---

## Table of Contents

- [Project Goal](#project-goal)
- [Lab Architecture](#lab-architecture)
- [Methodology](#methodology)
- [Phase 1: Simulated Incident](#phase-1-simulated-incident)
- [Phase 2: Memory Acquisition](#phase-2-memory-acquisition)
- [Phase 3: Memory Analysis](#phase-3-memory-analysis)
- [Phase 4: Disk Artifact Collection](#phase-4-disk-artifact-collection)
- [Phase 5: Timeline Reconstruction](#phase-5-timeline-reconstruction)
- [Phase 6: SIEM Correlation](#phase-6-siem-correlation)
- [Challenges & Lessons Learned](#challenges--lessons-learned)
- [Limitations & Future Work](#limitations--future-work)

---

## Project Goal

Detection engineering (Project 2) answers "did we notice the attack happening?" This project answers a different question:

> **Given a machine suspected of compromise, can I reconstruct exactly what happened — using only forensic evidence — and does that story match what the SIEM says?**

This is the core skill behind incident response and forensic investigation: building a defensible, evidence-based narrative of an incident from artifacts left behind in memory and on disk, independent of (and then cross-checked against) live detection systems.

---

## Lab Architecture

| Component | Role |
|---|---|
| Windows 10 (VM) | Target/victim endpoint — Sysmon, Wazuh agent, Atomic Red Team installed |
| Kali (host) | Forensic analysis workstation — Volatility 3, Eric Zimmerman's tools |
| Debian (VM) | Wazuh Manager — SIEM correlation source (from Project 2) |
| Shared folder | VirtualBox shared folder between Kali (host) and Windows 10 (VM), used to transfer evidence |

---

## Methodology

1. **Simulate** a realistic multi-stage attack chain (recon → credential theft attempt → persistence) using Atomic Red Team
2. **Acquire** a full memory image of the compromised state
3. **Analyze** memory for process activity, command lines, and signs of credential access
4. **Collect** disk-based artifacts (Prefetch, scheduled task definitions) that survive reboots
5. **Reconstruct** a timeline correlating all evidence sources
6. **Correlate** findings against existing Wazuh/SIEM alert data from Project 2

---

## Phase 1: Simulated Incident

A three-stage attack chain was executed via Atomic Red Team on the Windows 10 endpoint, mimicking realistic attacker progression:

| Stage | Technique | MITRE ID | Purpose |
|---|---|---|---|
| 1 — Recon | System Info & Local Account Discovery | T1082, T1087.001 | Attacker learning about the compromised host |
| 2 — Credential Theft | LSASS Memory Dumping | T1003.001 | Attempting to steal cached credentials |
| 3 — Persistence | Scheduled Task Creation | T1053.005 | Ensuring continued access after reboot |

Each stage was run with a short pause between them to produce realistic timeline separation, and exact execution order was preserved (no cleanup between stages) so later evidence collection would reflect a genuine attack sequence rather than an isolated single test.

---

## Phase 2: Memory Acquisition

**Tool:** WinPmem 4.0.1

Memory was captured using WinPmem's `\Device\PhysicalMemory` access method (`-1` flag). This method was chosen after the default PTE-remapping method (`-2`, the default for 64-bit systems) produced a memory image that contained real data but was **not properly parseable by Volatility 3** — a known compatibility issue when PTE remapping is used inside a virtualized guest, since the hypervisor adds an extra translation layer beneath the guest OS that the remapping technique isn't designed to account for. Switching to the more direct `\Device\PhysicalMemory` method resolved this completely.

**Chain of custody:** the captured image was transferred from Windows 10 to the Kali analysis workstation via a VirtualBox shared folder, and integrity was verified using SHA-256 hash comparison before and after transfer:

```
SHA256: 93552EFA2A642D8545AB83750DB8AFD5C43904177F05E9115DEA7694BCF7E116
```

Hashes matched exactly, confirming the image was not corrupted or altered during transfer.

---

## Phase 3: Memory Analysis

**Tool:** Volatility 3 (v2.28.0)

Using the `windows.pslist` and `windows.cmdline` plugins, the following was recovered directly from memory:

- Full parent-child process chain for the persistence stage:
  ```
  powershell.exe (PID 6344) → cmd.exe (PID 8168) → schtasks.exe (PID 7204)
  ```
- The complete, verbatim command line used to create both persistence mechanisms:
  ```
  "cmd.exe" /c schtasks /create /tn "T1053_005_OnLogon" /sc onlogon /tr "cmd.exe /c calc.exe" &
  schtasks /create /tn "T1053_005_OnStartup" /sc onstart /ru system /tr "cmd.exe /c calc.exe"
  ```
- The memory-capture tool itself (`winpmem64.exe`) visible in the process list — an expected artifact confirming the capture's own timing relative to the events under investigation

**Investigating the LSASS credential-theft attempt:** a search across all process handles for any reference to `lsass.exe` (PID 696) found only expected, benign system-level handles (from `System`, `csrss.exe`, `wininit.exe` — normal OS behavior, not evidence of compromise). No handle from any PowerShell process to LSASS was found.

This is consistent with the Atomic Red Team execution log, which showed the specific test's payload download (`Out-Minidump.ps1`) was blocked by Windows Defender before it could execute:
```
This script contains malicious content and has been blocked by your antivirus software.
```

**Conclusion:** the credential-dumping *attempt* occurred (visible in the command line and process creation events), but real access to LSASS's memory likely never happened, since Defender blocked the tool at the download stage. This distinguishes an *attempted* technique from a *successful* one — an important distinction memory forensics can help confirm.

---

## Phase 4: Disk Artifact Collection

**Tools:** KAPE (Kroll Artifact Parser and Extractor), PECmd (Eric Zimmerman)

KAPE was used to collect three target artifact sets (`Prefetch`, `ScheduledTasks`, `EventLogs`) from the Windows 10 system — 713 files collected in total. The two custom scheduled task definition files (`T1053_005_OnLogon`, `T1053_005_OnStartup`) were not captured by KAPE's default `ScheduledTasks` target (likely a path-scoping limitation in that target's configuration) and were collected manually as a follow-up from `C:\Windows\System32\Tasks\`.

**Prefetch analysis (via PECmd):**

| Executable | Run Count | Last Run (UTC) |
|---|---|---|
| SCHTASKS.EXE | 12 | 2026-07-19 20:45:09 |
| POWERSHELL.EXE | 13 / 44 (two Prefetch entries) | 2026-07-21 (see note below) |

**Note on Prefetch limitations:** PowerShell's Prefetch `LastRun` timestamps reflect its *most recent* execution across the entire system, not specifically the attack-chain session — since PowerShell was used again on subsequent days for forensic analysis work itself, its `LastRun` field was overwritten. This is a known limitation of Prefetch as an evidence source: it shows *that* a program has run and *how many times* cumulatively, but only the single most recent execution timestamp, making it less reliable for isolating one specific historical execution if the program is used again afterward. The `SCHTASKS.EXE` entry did not suffer from this issue, since no legitimate subsequent activity used that specific tool again, giving a clean, isolated timestamp.

**Scheduled task configuration (from XML):** both task definitions were retrieved directly from `C:\Windows\System32\Tasks\`, confirming the exact configured trigger and payload for each persistence mechanism (logon trigger and system-startup trigger, both launching `calc.exe` as the test payload).

---

## Phase 5: Timeline Reconstruction

Combining evidence from memory analysis and disk artifacts into a single chronological view (all times UTC, 2026-07-19):

| Time | Source | Event |
|---|---|---|
| 19:59:48 | Memory (pslist) | Baseline: `lsass.exe` running (PID 696) |
| 20:42:41 | Memory (pslist) | First PowerShell process spawned (PID 6344) — attack chain begins |
| 20:42:41–20:43:07 | Memory (cmdline) + Atomic Red Team execution log | LSASS dump attempt executed; payload download blocked by Windows Defender |
| 20:43:07 | Memory (pslist/cmdline) | `cmd.exe` → `schtasks.exe` chain creates both persistence tasks |
| 20:45:09 | Disk (Prefetch, PECmd) | Independent confirmation: `SCHTASKS.EXE` execution recorded on disk |
| 20:43:18–20:44:47 | Memory (pslist) | Additional PowerShell sessions (subsequent Atomic Red Team invocations) |
| 20:44:47 | Memory (pslist) | `winpmem64.exe` appears — memory capture tool itself, confirms capture timing |
| Persistent (no timestamp) | Disk (Scheduled Task XML) | Both persistence tasks remain configured to trigger on logon/startup |

**Key corroboration:** the process-creation timestamp from memory (20:43:07) and the independent Prefetch execution timestamp from disk (20:45:09) both point to the same event from two entirely separate evidence sources — this kind of cross-source agreement is what gives an investigator confidence in a finding, rather than relying on any single artifact type alone.

---

## Phase 6: SIEM Correlation

Wazuh alerts from Project 2's custom detection rules were checked against this incident:

| Rule ID | Technique | Fired During This Incident? |
|---|---|---|
| 100010 | T1003.001 — LSASS Dumping | ✅ Fired |
| 100011 | T1082 — System Info Discovery | ✅ Fired |
| 100012 | T1016 — Network Config Discovery | ✅ Fired |
| 100013 | T1087.001 — Local Account Discovery | ✅ Fired |

**Notable finding:** rule 100010 (LSASS) fired even though memory forensics found no evidence of actual successful LSASS memory access. This is because the rule matches on **command-line patterns** (e.g., `Out-Minidump`) rather than confirmed memory access — meaning the detection rule correctly flagged the *attempt* regardless of whether the underlying tool succeeded. This is arguably a strength of the detection design from Project 2: it provides visibility into blocked/failed attempts, not only successful compromises, giving analysts earlier warning even when prevention controls (like Defender) are also working.

---

## Challenges & Lessons Learned

- **Memory acquisition method compatibility:** the default 64-bit acquisition method (PTE remapping) failed to produce a Volatility-compatible image inside a virtualized guest; switching to the `\Device\PhysicalMemory` method resolved this. Documented as a reusable lesson for future virtualized DFIR lab work.
- **Driver signature enforcement:** WinPmem's kernel driver initially failed to load due to Windows' Driver Signature Enforcement; resolved by enabling test-signing mode (`bcdedit /set testsigning on`), which required a VM reboot — a tradeoff that cleared volatile memory from the first attack-chain run, requiring the attack sequence to be re-executed before a valid memory capture could be obtained.
- **Tooling friction on the analysis workstation:** Volatility 3 required a specific installation approach on Kali due to Python's externally-managed-environment protections (PEP 668); resolved using `--break-system-packages`. PECmd's Linux compatibility proved unreliable (missing runtime dependency files in the downloaded package), so it was run on Windows 10 directly instead, with only its lightweight CSV output transferred back for analysis — a pragmatic tool-placement decision based on where each tool actually functioned reliably.
- **KAPE target scoping:** the built-in `ScheduledTasks` KAPE target did not capture the specific custom task files created during this test, requiring manual supplementary collection directly from `C:\Windows\System32\Tasks\`. A reminder that automated collection profiles should always be spot-checked against expected evidence rather than trusted blindly.
- **Prefetch timestamp limitations:** discovered firsthand that Prefetch's single `LastRun` timestamp can be overwritten by legitimate subsequent use of the same tool, limiting its reliability for pinpointing one specific historical execution among several.

---

## Limitations & Future Work

- The credential-theft stage's outcome (blocked download) meant no true "successful attack" memory artifact was available to analyze for that stage — a future iteration could test with an offline/pre-staged tool to observe genuine LSASS access artifacts in memory
- SIEM correlation was performed at the rule level (confirming each rule fired at some point) rather than a fully precise per-alert timestamp match against the forensic timeline; a more rigorous version would pull exact alert timestamps into the same combined table
- Only one system was investigated; a more advanced version of this project could involve a simulated lateral-movement scenario across multiple VMs, requiring correlation across more than one host's evidence
- Volatility's `malfind` and network-connection plugins were not explored in this iteration; these could reveal additional injected-code or C2-style artifacts in a more advanced follow-up
