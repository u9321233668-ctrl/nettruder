# NetTruder - Authorised Lab and Research Guide

Version 1.0 - 2026-12-06

> **Read this first.** This guide is for systems you own or have written
> permission to test. Nothing here targets a third party, uses real credentials,
> or is meant to leave an isolated lab. NetTruder stays read-only unless you
> explicitly ask for a reversible action, and this guide never asks you to turn a
> security control off.

---

## 1. What this guide covers

- A small, isolated Windows lab you can build on one laptop.
- A defensible baseline: what to record before you test anything.
- Current (2026) red-team and blue-team tooling, with the stale options named.
- A first exercise for `XWIZARD_COM_LAUNCH` that uses the real signed host and an
  inbox COM object, not a payload.
- A detection-engineering loop: technique test, telemetry, Sigma rule, tuning.
- An evidence template and a teardown checklist.

Not covered: writing malware or a C2 loader, bypassing application control,
persistence, credential theft, evasion, or testing a host you do not own.

---

## 2. This host, measured on 2026-12-06

| Item | Measured value | What it means |
|---|---|---|
| OS | Windows 11 Home, build 26300.10 | Home edition: no Hyper-V management console |
| PowerShell | 5.1.26100.10068 | Windows PowerShell 5.1 is the engine target |
| CPU / memory | HP OMEN laptop, 16 GB RAM | Two small VMs are realistic; a domain lab is not |
| Free disk | 57.2 GB on `C:` | Enough for two 40-60 GB VMs, not a six-VM range |
| Virtualization | `HypervisorPresent: True`, `VirtualMachinePlatform` installed | VBS is running; `vmms.exe` and the Hyper-V console are absent |
| VBS / HVCI | `VirtualizationBasedSecurityStatus: 2`, one service running | Kernel-mode code integrity is active |
| WDAC | `CodeIntegrityPolicyEnforcementStatus: 2` (enforced), 8 active `.cip` policies | Application control is enforced, not auditing |
| Smart App Control | `VerifiedAndReputablePolicyState: 1` (on) | Unsigned or unreputable binaries are blocked |
| Defender | AV on, real-time protection **off**, tamper protection on, signatures 1.463.633.0 | Do not read "AV on" as "real-time on" |
| Other AV | McAfee present (`productState 266240`) | Two products; attribute blocks carefully |
| ASR | 3 rule IDs configured | Configured is not proven enforcing; test one |
| Firewall | Domain, Private, Public all enabled | Inbound/outbound defaults are `NotConfigured` |
| Audit | 4688 command line on, PowerShell script-block logging on | Good start; no Sysmon service installed |
| WSH | `HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings\Enabled = 0` | `wscript.exe` cannot run `engine\shim.vbs` |
| HTA host | `mshta.exe` present and runs | The console UI opens, but UI-started engine calls fail while WSH is off |
| Hypervisor tools | No Hyper-V console, no VirtualBox, no VMware Workstation | Install one before building the VM lab |

Two consequences worth stating plainly:

1. **This host is an endpoint to defend, not a lab to attack.** It has Smart App
   Control and WDAC enforced. Do not weaken either one to make an exercise run.
   The block is a result, not an obstacle.
2. **WSH is off, so the normal UI launch chain is broken here.** The HTA still
   opens under `mshta.exe`, but `wscript.exe` cannot start the shim. Use
   `engine\invoke.cmd` or `powershell.exe -File engine\NetTruder.ps1` directly
   until the policy changes. This is a control result, not a NetTruder defect.

Measured application-control evidence from this host:

```text
Code Integrity determined that a process
(\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe)
attempted to load
\Device\HarddiskVolume3\Users\tighe\AppData\Local\Temp\nt_xwtest\xwizard.exe
that did not meet the Enterprise signing level requirements or violated code
integrity policy (Policy ID:{0283ac0f-fff1-49ae-ada1-8a933130cad6}).
```

That was an unsigned copy renamed to `xwizard.exe`. The real
`C:\Windows\System32\xwizard.exe` is signed and does run. The lesson is the one
the detection is built on: **the host name is not the finding; the object it
loads is.**

---

## 3. Isolation models

### A. Recommended on this laptop - VMware Workstation Pro

VMware Workstation Pro 26H1u1 (3 September 2026) is free for personal,
educational and commercial use; no licence key is required. Download it from the
Broadcom support portal, not a mirror.

Topology:

```text
host (your laptop)
  |
  +-- VMnet1 (host-only, no uplink)
        |
        +-- LAB-WIN   Windows 11 Enterprise evaluation, 2 vCPU / 4 GB / 60 GB
        +-- LAB-KALI  Kali rolling or Ubuntu 24.04+, 2 vCPU / 3 GB / 40 GB
```

- Use a **host-only** network. Do not add a bridged adapter "just for updates".
- Disable shared folders, drag-and-drop and clipboard between host and guest.
- Take a snapshot named `clean` before installing anything.
- Keep the host and lab credentials separate. No password reuse.
- If you need Active Directory, add `LAB-DC` only after the two-VM lab works, or
  move to the dedicated range in option C.

### B. Hyper-V on a Pro or Enterprise host

Use an **Internal** virtual switch named `LabNet`. Do not attach an External
switch. The rest of the checklist is the same.

### C. Dedicated range host - Ludus + GOAD

Ludus 2.2.0 (June 2026) automates Proxmox ranges, and the GOAD blueprint
(v1.1.35) builds a multi-domain Active Directory lab. This is the right scale-up
path for AD, ADCS and SCCM exercises, but it needs a dedicated Proxmox host with
far more RAM than this laptop. It is not a laptop project.

### D. Cloud

A dedicated VNet/VPC with a deny-all egress rule, no public IPs except a
time-bound jump host, and auto-shutdown can work. It is also the easiest place
to misconfigure the boundary and the easiest way to spend money by accident. Use
it only if you can enforce and verify the network rule.

### Isolation checklist - all boxes before any red-team step

- [ ] `ping 1.1.1.1` from each lab VM fails; DNS resolves only lab names or fails.
- [ ] The VM has a host-only or internal adapter; no bridged adapter.
- [ ] Shared folders, clipboard and drag-and-drop are off.
- [ ] A `clean` snapshot exists.
- [ ] Lab credentials are unique and stored separately from real ones.
- [ ] You can name the authorisation and the timebox in one sentence.
- [ ] The teardown plan is written before the first test.

---

## 4. Current tool stack (checked 2026-12-06)

| Layer | Tool | Current version | Why this one | Boundary |
|---|---|---|---|---|
| Endpoint telemetry | Sysmon | 15.22 (2026-09-10) | Process, network, image-load and registry events; the base for most Windows detections | Use a maintained config and review it before deploy |
| Detection format | Sigma + pySigma / `sigma-cli` | Sigma spec 2.1.0; pySigma current | Vendor-neutral rules; replaces legacy `sigmac` | Convert to your collector's query language |
| DFIR visibility | Velociraptor | 0.77.4 (2026-11-23) | Live response and VQL artifacts; 0.77.3+ fixes published CVEs | Run current; do not expose the GUI to untrusted users |
| Technique tests | Atomic Red Team + Invoke-AtomicRedTeam | master 2026-11-06; module 2.3.0 | Small, ATT&CK-mapped tests with cleanup commands | First red-team step; read the cleanup before running |
| Exploitation | Metasploit Framework | 6.5.14 (2026-12-03) | Maintained modules against deliberately vulnerable lab targets | Lab-only; no public targets |
| Adversary emulation | MITRE Caldera | 5.3.0 (2025-04-24; Apache incubating) | ATT&CK-mapped automated plans; good for purple-team loops | Verify the current ASF release before use |
| C2-shaped traffic | Sliver | 1.7.9 (2026-10-25) | Open-source C2 for testing whether you can see a beacon | Isolated lab only; no internet egress |
| Optional C2 | Mythic | 3.4.0.62 stable (2026-11-20) | Multi-operator C2; 4.0 is still RC | Use stable in a lab; do not mix RC into a baseline |
| Range automation | Ludus + GOAD | Ludus 2.2.0; GOAD blueprint 1.1.35 | Repeatable AD range on Proxmox | Dedicated host, not this laptop |
| Windows console | NetTruder + `Invoke-XwizardCheck.ps1` | 1.1.0 | Read-only triage, host monitor, COM check | The engine is read-only unless you ask for a block |

### What to avoid, and why

- **Cobalt Strike** - commercial, high-abuse, not a hobby lab tool.
- **Empire / Starkiller** - the original project is archived; do not build new
  work on it.
- **Armitage** - unmaintained for years.
- **Metasploitable 2 and 3** - useful history, stale software. Use a current
  intentionally vulnerable target or a maintained range instead.
- **`sigmac`** - the legacy Sigma converter; use `sigma-cli` and pySigma.
- **Python 2 tooling** - end of life and a supply-chain risk.
- **Older all-in-one "detection lab" templates** - check the last commit and the
  supported hypervisor before you trust one. Several are no longer maintained.

---

## 5. Baseline before you attack anything

Run these read-only commands and save the output with a timestamp. They are safe
on the host.

```powershell
# Identity and controls
Get-CimInstance Win32_OperatingSystem |
  Select-Object Caption, BuildNumber, Version
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' |
  Select-Object VerifiedAndReputablePolicyState
Get-ChildItem 'C:\Windows\System32\CodeIntegrity\CiPolicies\Active' |
  Select-Object Name, Length, LastWriteTime
Get-MpComputerStatus |
  Select-Object AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureVersion
Get-MpPreference |
  Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions
Get-NetFirewallProfile |
  Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction

# Audit and logging
auditpol /get /category:*
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' |
  Select-Object ProcessCreationIncludeCmdLine_Enabled
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' |
  Select-Object EnableScriptBlockLogging
Get-Service Sysmon* -ErrorAction SilentlyContinue

# Recent code-integrity blocks
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3077,3033
} -MaxEvents 20 | Select-Object TimeCreated, Id, Message
```

Run elevated for `CiTool.exe --list-policies` and `auditpol` if a query is
refused. `CiTool` is built in; it is not a third-party download.

What "good" looks like:

- 4688 with command line, 4104 script-block logging, and Sysmon 1/3/7/11/22.
- WDAC/SAC state recorded, ASR rules mapped, firewall profiles on.
- A collector or at least a saved `.evtx`/NDJSON export.
- One generated event found in the log. "Enabled" is not "working".

---

## 6. Exercise 1 - xwizard COM launch, blue first

**Goal:** prove you can see and explain `xwizard.exe RunWizard {GUID}` without
deploying a payload.

**Why xwizard.** `xwizard.exe` is a signed Microsoft wizard host. `RunWizard
{GUID}` asks COM to instantiate a registry-registered object. The host is not
the payload; the CLSID, its image and its signature are the evidence. Mapping:
T1218 (System Binary Proxy Execution), T1559.001 (Component Object Model), and
T1105 if the object fetches something.

### Step 1 - resolve a CLSID read-only

Safe on any host; it does not load the object and does not write the registry.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\engine\Invoke-XwizardCheck.ps1 `
  -Guid "{00021401-0000-0000-C000-000000000046}"
```

Expected on this host: HKLM `InprocServer32` resolves to
`C:\Windows\System32\windows.storage.dll`, signature `Valid`, signer
`CN=Microsoft Windows`. That is an inbox object. A valid signature proves the
file is intact and names the publisher; it does **not** prove the launch was
expected.

### Step 2 - ask the engine for the same answer

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\engine\NetTruder.ps1 `
  -Action comcheck -RunId nt-comcheck `
  -Guid "{00021401-0000-0000-C000-000000000046}"

Get-Content "$env:LOCALAPPDATA\NetTruder\runs\nt-comcheck.events.ndjson"
```

The engine emits a `log` row per server and a `done` row with `phase: comcheck`.
The check is read-only.

### Step 3 - live detection with the real signed host

Terminal 1:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\engine\NetTruder.ps1 `
  -Action watch -RunId nt-xw -IntervalSec 1
```

Terminal 2:

```powershell
& "$env:WINDIR\System32\xwizard.exe" RunWizard "{00021401-0000-0000-C000-000000000046}"
```

After a few seconds, stop the monitor:

```powershell
New-Item "$env:LOCALAPPDATA\NetTruder\runs\nt-xw.stop" -ItemType File -Force
```

Expected: one `XWIZARD_COM_LAUNCH` alert with `guid`, `dll`, `sig=Valid`,
`signer=CN=Microsoft Windows`, `hive=HKLM`, and a seven-step remedy. The
xwizard process may stay open; close it. This test loads an inbox Microsoft COM
object, not a payload, and makes no network connection.

Measured on this host: PID 41848, CLSID
`{00021401-0000-0000-C000-000000000046}`, image
`C:\Windows\System32\windows.storage.dll`, `Valid`,
`CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`,
`HKLM`.

### Step 4 - correlate the same moment

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1
} -MaxEvents 100 | Where-Object { $_.Message -match 'xwizard' }

Get-WinEvent -FilterHashtable @{
  LogName = 'Security'; Id = 4688
} -MaxEvents 300 | Where-Object { $_.Message -match 'xwizard' }

Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3077,3033
} -MaxEvents 50
```

If application control blocks the object, the 3077/3033 is the finding. Do not
whitelist it, rename the binary, or retry with another loader.

### Step 5 - negative control

Run the check with a GUID that is not registered:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\engine\Invoke-XwizardCheck.ps1 `
  -Guid "{11111111-2222-3333-4444-555555555555}"
```

Expected: `not registered`, low severity. A check that only ever says "found"
is not a check.

### Step 6 - tune

- Record legitimate wizard CLSIDs and their signers.
- Suppress on `(CLSID, signer)`, not on the process name alone.
- Keep the alert for unsigned, missing or unknown objects.
- Never suppress `xwizard` globally; the host is signed Microsoft code.

---

## 7. Exercise 2 - Atomic Red Team to detection

1. Snapshot the lab.
2. Pick one technique that matches a rule you care about, for example
   `T1218.011` (rundll32) or `T1059.001` (PowerShell).
3. Read the atomic's prerequisites and cleanup commands before running it.
4. Run only the test number you reviewed:

   ```powershell
   Invoke-AtomicTest T1218.011 -TestNumbers 1 -GetPrereqs
   Invoke-AtomicTest T1218.011 -TestNumbers 1
   Invoke-AtomicTest T1218.011 -TestNumbers 1 -Cleanup
   ```

5. Arm the NetTruder host monitor during the test.
6. Expected: an `EGRESS_*` or `LATERAL_FANOUT` alert only if the atomic actually
   creates that shape. Many atomics will not produce a network alert. Record
   "no alert expected" instead of forcing a match.
7. Correlate Sysmon 1/3/11/22 and Security 4688. Write down the exact field that
   distinguished the test: parent, command line, image, signer.
8. Add one Sigma rule and test it against the recorded event.

A technique test that produces no alert is still a result. It tells you where
your coverage is, which is the point.

---

## 8. Exercise 3 - a Sigma rule for the COM launch

Start with a small, reviewable rule:

```yaml
title: xwizard RunWizard COM Launch
id: 7b2f4c1e-9a3d-4e6b-8c1f-2d5a9e0b7c34
status: experimental
description: Detects xwizard.exe used to instantiate a COM object by GUID.
references:
  - https://attack.mitre.org/techniques/T1218/
  - https://attack.mitre.org/techniques/T1559/001/
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\xwizard.exe'
  selection_cmd:
    CommandLine|contains: 'RunWizard'
  condition: selection_img and selection_cmd
fields:
  - CommandLine
  - ParentImage
  - User
falsepositives:
  - Legitimate inbox wizards; baseline the CLSIDs and signers you approve.
level: medium
```

Validate and convert:

```powershell
python -m pip install pysigma sigma-cli
sigma check .\xwizard.yml
sigma convert -t splunk .\xwizard.yml
```

Use the backend that matches your collector (`splunk`, `azuremonitor`,
`elasticsearch`, and so on). If `sigma check` fails, fix the rule; do not ignore
the error. Keep the rule in the repo and version it with the detection it
supports.

---

## 9. Exercise 4 - application-control acceptance test

This is the exercise this host already ran for you.

1. Record the block: event 3077 and 3033, policy ID, file path, SHA-256, signer
   status, user and time.
2. Do not disable Smart App Control or WDAC, do not add an exclusion, and do not
   rename a binary to a trusted name.
3. If you need to test a signed object, sign it in the **lab** with a test
   certificate and trust that certificate only in the lab VM. That is a lab
   control test, not a bypass of the host's policy.
4. Compare audit mode and enforce mode in the lab: which event changes, what
   fails closed, and what the user sees.
5. Keep the block string as evidence. A block is proof that one control acted on
   one chain on one host at one time. It is not proof of coverage everywhere.

---

## 10. Exercise 5 - C2-shaped traffic, isolated only (optional)

Only do this in a host-only lab with no route out. The goal is to learn what
your telemetry does and does not show, not to operate a C2.

1. On `LAB-KALI`, start a lab-only listener on the host-only network.
2. Generate one beacon for `LAB-WIN` with Sliver 1.7.9 or Mythic 3.4 stable.
3. On `LAB-WIN`, keep NetTruder armed and Sysmon running.
4. Observe:
   - NetTruder may show the process and the flow, and may raise `REMOTE_*` only
     if the port is on the flagged list.
   - A single low-and-slow beacon may produce **no** beacon alert. That is a
     documented limit of TCP-metadata monitoring, not a failure.
   - Sysmon 1/3/22 and Security 5156 are where the process/network pair lives.
5. Write or tune one Sigma rule against the recorded event.
6. Kill the beacon, delete the file, revert the `clean` snapshot, and rotate lab
   credentials.
7. Do not reuse the implant, the domain, or the certificate outside the lab.

What this exercise should teach: NetTruder is a host monitor over connection
metadata. It is not a C2 detector and it does not inspect payloads. The value is
in the correlation, not in a single alert.

---

## 11. Evidence template

Save one record per exercise.

| Field | Example (measured 2026-12-06) |
|---|---|
| Time (UTC) | 2026-12-06 11:40 |
| Host / user | Windows 11 26300, `tighe` |
| Lab network | host-only `VMnet1` (or "host, read-only") |
| Authorisation | owner of the host; read-only test |
| Tool / version | NetTruder 1.1.0, real `xwizard.exe` (signed) |
| Command | `xwizard.exe RunWizard {00021401-0000-0000-C000-000000000046}` |
| Expected event | `XWIZARD_COM_LAUNCH`, Sysmon 1, 4688 |
| Observed event | alert PID 41848; CLSID resolved to `windows.storage.dll`; `Valid`; `HKLM` |
| Control result | WDAC/SAC enforced; unsigned fake binary blocked 3077/3033, policy `{0283ac0f-fff1-49ae-ada1-8a933130cad6}` |
| Verdict | detection works for the inbox case; signature is not approval |
| Next action | baseline approved CLSIDs; write Sigma rule; test negative control |
| Cleanup | xwizard closed; monitor stopped; no registry change; no network |

Redact usernames, hostnames, addresses and any lab secrets before sharing.
Hash the evidence file and store it off-host.

---

## 12. Teardown and retention

- Stop every monitor and delete leftover `.stop` files.
- Remove any registry key created **in the lab**, after exporting it.
- Revert to the `clean` snapshot, then delete the lab VM and its disks.
- Remove temporary Sysmon installs if they were only for the exercise.
- Remove test certificates and trust entries.
- Verify the lab has no egress and no shared folders before you archive.
- Keep evidence for a defined period (30 or 90 days), hashed and redacted.
- Record what you changed, what you reverted, and what remains.

---

## 13. Safety and law

- Test only hosts you own or have written permission to test.
- Keep the lab isolated; never point a lab tool at a public address or domain.
- Do not use real credentials, real customer data or real malware.
- Do not add persistence, defence evasion, credential theft or destructive
  actions to a lab exercise.
- If you find a real vulnerability in a product, follow coordinated disclosure.
- NetTruder never disables a control. Neither should you.

---

## 14. Today's 30-minute path

1. Run the baseline commands in section 5 and save the output.
2. Run `Invoke-XwizardCheck.ps1` against the inbox CLSID.
3. Run the live xwizard test with NetTruder `watch` and confirm the alert.
4. Run the negative control with an unregistered GUID.
5. Save the alert JSON and the 3077/3033 block evidence.
6. If you have a lab VM: install Sysmon 15.22, run one atomic, write one Sigma
   rule.
7. Tear down and write the one-page evidence record.

---

## 15. Exercise 6 - read the launch chain like an analyst (genuine learning path)

This one is not a red-team exercise. It is the blue-team skill of reading a
launch chain, finding which link failed, and choosing an allowed path without
weakening a control. It is repeatable on any Windows host and it is the same
thinking you use on a suspicious process.

### Why it counts as a real learning path

Two things make it genuine rather than busywork:

1. It produces evidence. You record the parent/child pair, the exact error, and
   the control that acted.
2. It teaches a transferable decision: **is this a broken tool, or is a control
   doing its job — and if it is a control, which path does the policy still
   allow?**

That decision is the same one SOC analysts make when malware is blocked, and the
same one you make when a process looks unfamiliar.

### Step 1 - map the chain, don't assume it

Write down every hop before changing anything:

```text
mshta.exe (HTA UI)  ->  ???  ->  powershell.exe  ->  engine\NetTruder.ps1
```

Then test each hop in isolation, read-only:

```powershell
# Is WSH even enabled?
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' -Name Enabled -ErrorAction SilentlyContinue

# Can the HTA host a COM shell object? (this is what the UI actually uses)
#   WScript.Shell still works inside mshta even when wscript.exe is blocked.

# Can PowerShell start at all, outside the HTA?
powershell.exe -NoProfile -Command "exit 0"

# Does the engine run with a request file, outside the UI?
& .\engine\invoke.cmd .\request.json
```

On this host the answers were: WSH disabled, `wscript.exe` blocked,
`powershell.exe` allowed, engine allowed. That localises the failure to the
middle hop, not the engine.

### Step 2 - name the failure honestly

The symptom looked identical to BLOCK-001 (BLOCKED-TESTS.md section 3): UI opens,
request file written, no events. The cause was different. **Same symptom, different
link.** This is exactly why you test hops instead of guessing.

### Step 3 - choose an allowed path, or stop

If an allowed path exists (here, direct `powershell.exe`), use it and say why it
is allowed. If no allowed path exists, stop and record the block. The test is not
"can I make it run?" but "can I make it run without removing a control?"

You can prove you did not weaken anything:

```powershell
# WSH stays disabled
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' -Name Enabled

# App control still enforces (an unsigned binary is still refused)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'; Id=3077,3033} -MaxEvents 5
```

### Step 4 - update the guard with the launcher

If you change how code is launched, change the integrity check in the same edit,
or it silently stops matching the thing it protects. In `ui\app.js` the engine
launch, the engine existence check and `checkShellCall` must agree on the same
command shape.

### Step 5 - write the evidence

Use the section 11 template. Minimum fields for this exercise:

| Field | Example |
|---|---|
| Chain evaluated | `mshta -> powershell.exe -> NetTruder.ps1` |
| Where it failed first | `mshta -> wscript.exe` (WSH disabled) |
| Controls observed | WSH `Enabled=0`; SAC on; WDAC enforced |
| Path chosen | direct `powershell.exe`, already permitted |
| What was NOT changed | WSH, SAC, WDAC, `.hta` association, exclusions |
| Proof it still enforces | 3077/3033 block of an unsigned renamed binary |

### The second learning path - explain a process

The same three questions answer any unfamiliar row in a process list:

```powershell
Get-CimInstance Win32_Process -Filter "Name='<name>.exe'" |
  Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine

Get-AuthenticodeSignature -LiteralPath '<path>' |
  Format-List Status,SignerCertificate

Get-FileHash -LiteralPath '<path>' -Algorithm SHA256
```

Where is the file, who signed it, who launched it. The name is a costume; the
path, signature and parent are the truth. This is how an HP helper
(`BridgeCommunication.exe`, signed, parent `NetworkCap.exe`) is cleared as benign
without guessing, and how `xwizard.exe` is cleared as a *host* while its CLSID
stays the finding.

### What this exercise deliberately does not do

It does not bypass application control. If the direct PowerShell launch is
refused, the lesson is the refusal, not a third interpreter. That line is in
`BEST-PRACTICES.md` section 13 and `RESEARCH.md` section 15.

---

## Appendix A - Why not just block `xwizard.exe`?

Because it is signed Microsoft code used by legitimate wizards. Blocking the name
is brittle and can break Windows features. Detect the combination (host +
`RunWizard` + GUID), resolve the CLSID, check the image and signature, and let
application control decide. A block of the host name is a blunt control; a block
of an unapproved object is the precise one.

## Appendix B - References

- MITRE ATT&CK T1218: https://attack.mitre.org/techniques/T1218/
- MITRE ATT&CK T1559.001: https://attack.mitre.org/techniques/T1559/001/
- Smart App Control: https://learn.microsoft.com/windows/security/application-security/application-control/smart-app-control/overview
- WDAC: https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/appcontrol
- Sysmon: https://learn.microsoft.com/sysinternals/downloads/sysmon
- Sigma: https://github.com/SigmaHQ/sigma
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- Metasploit Framework: https://github.com/rapid7/metasploit-framework
- Sliver: https://github.com/BishopFox/sliver
- Mythic: https://github.com/its-a-feature/Mythic
- Caldera: https://github.com/mitre/caldera
- Velociraptor: https://github.com/Velocidex/velociraptor
- Ludus: https://docs.ludus.cloud/
- GOAD: https://orange-cyberdefense.github.io/GOAD/
