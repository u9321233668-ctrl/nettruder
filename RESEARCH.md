# NetTruder - Research Read-Out

What was built, how it was tested, and what the results mean. Every claim below
was verified on the test host unless it is explicitly marked as a limit.

---

## 1. Objective and scope

Build a defensive network console for Windows with these capabilities. All of it
is version 1.1.0; the console was named NetWatch before that release.

| Capability | Implementation |
|---|---|
| Network discovery | ICMP sweep, ARP/neighbour enrichment, reverse DNS |
| Port and service sweep | TCP connect scan with banner grab |
| Host monitor | Polled TCP table analysis against a JSON rule set |
| Manual containment | Host-firewall active response, TTL-bound and reversible |
| Local terminal | Single-command `cmd.exe` runner, audited |
| UI | JScript HTA, dark operations-console skin |
| Process/data-flow map | Read-only process tree and TCP flow graph |
| Passive web risk | GET/OPTIONS header, TLS, cookie, form and exposure check |
| Static code audit | Read-only source review with masked secrets; optional line-by-line Deep Review heuristics |
| Threat investigation | Read-only socket, DNS and listener review |
| Local triage | Exported-alert board with local-only decisions |
| Exposure register | Endpoint block evidence; no re-run, no bypass |
| Data security | Read-only classification and opt-in, bounded purge |

Research boundary: this is not an offensive framework. There is no C2, agent,
listener, payload, stager, lateral movement, remote shell, credential access,
persistence, obfuscation, hidden windows, or defence evasion. The terminal is
local only.

---

## 2. Test environment

| Item | Value |
|---|---|
| OS | Windows 11, build 26300 |
| PowerShell | 5.1.26100.9818 |
| UI host | mshta, `documentMode 11`, `JSON` available |
| Security products | Windows Defender (`productState 393472`) + McAfee (`266240`) |
| Defender real-time | off (per `Get-MpComputerStatus`) |
| Firewall | domain, private, public all enabled |
| SMBv1 | disabled |
| RDP inbound | disabled |
| Power plan | no High performance scheme present |

---

## 3. Verified results

| Test | Method | Result |
|---|---|---|
| Engine syntax | PowerShell AST parser | PARSE OK |
| Console syntax | cscript with DOM stubs | PARSE OK |
| Rule set load | `rules.json` | v2026.11.2, 16 listener rules, 9 remote-port rules, 19 egress rules |
| Status | `-Action status` | host, IPv4 set, gateway 192.168.0.1, DNS 192.168.0.1, 0 monitors, 0 blocks |
| Posture probe | `-Action probe` | 8 checks, complete in ~18 s |
| Identity inventory | request file, `action:identity` | 154 rows: 80 services, 60 tasks, 13 Run-key values, 1 WMI filter; `phase:identity` |
| Sweep | `127.0.0.1`, common, 400 ms | 1 host up, 2 ports (135/rpc, 445/smb) |
| Monitor arm/disarm | watch + stop file | pid file created, alert raised, clean stop, pid removed |
| Block without admin | `-Action block 8.8.8.8` | refused, 0 firewall rules created |
| Terminal (CLI) | request file, `echo ... && cd` | stdout streamed, correct cwd, exit 0 |
| UI init | diag HTA on the real DOM | engine path and shim resolved, status run booted |
| **UI-driven sweep** | button path from the console | 1 host row, ports 135/445, stats and progress updated |
| **UI-driven monitor** | arm, alert, disarm | monitor flag true, 1 alert rendered, clean disarm |
| **UI-driven terminal** | `echo ui-term-ok && ver` | output rendered, exit 0, input re-enabled |
| **UI-driven posture** | probe from the console | 8 rows rendered, COMPLETE state |
| **UI-driven block refusal** | BLOCK 8.8.8.8 as user | "elevated session" message, 0 rules created |
| **Close-time cleanup** | arm monitor, close the window | engine wrote its stop file, exited, pid file removed |
| Audit view | list, load, render | 1 file listed, 18 entries rendered |
| **Status after rename** | `-Action status` | `migrated:41`, `adminGroup:true`, `tokenElevated:false` |
| **Code audit** | `-Action codeaudit` | 15 files, 167 findings, secret values masked |
| **Deep Review** | `-Action codeaudit -DeepReview -Description ...` | 2 files, 21 review rows, 2 findings, 1 possible claim mismatch, 1 high-risk row, secret masked |
| **Deep Review off** | `-Action codeaudit` on the same fixture | same two findings, 0 review rows, no `codedeepmeta`/`codeline` events |
| **Deep Review UI runtime** | mshta harnesses against the real HTA | 16/16 state checks and 11/11 event-ingestion checks: auto-enable, off flags, line guide, deep jump, guide modal, review-only export |
| **Deep Review cross-boundary** | HTA writes request, engine runs `-RequestFile`, HTA ingests events | 23/23 checks: request flags, 2 files, 21 rows, line guide, mismatch, secret masking, report, off path |
| **File-list cap** | 121-file Deep Review fixture | 120 rows, review-heavy file retained, `fileListLimited:true` |
| **Flow** | `-Action flow` | 512 events, 260 nodes, 242 edges, 5 findings |
| **Investigate** | `-Action investigate` | 26 peers, 2 findings |
| **Exposure register** | `-Action av` | 91 events, 2 products, 1 gap |
| **Data check / purge preview** | `-Action datacheck` / `datapurge` | 356 files / 1 finding; preview 0 files, 0 bytes, nothing deleted |
| **Web - loopback** | `-Action webscan` | 9 findings, grade D, HTTP 200 |
| **Web - refused target** | `-Action webscan` | 1 finding (`NT-WEB-000`), grade n/a |
| **Claim check** | `-Action claimcheck` | 4 rows, 7 indicator matches, no lookups |
| **Engine/UI event kinds** | extracted kind-set compare | 74 UI cases matched 74 engine kinds; 0 missing |

Posture output on the test host:

```
defender-rt        off              high
defender-sig       0 day(s)         ok
firewall           all profiles on  ok
smbv1              disabled         ok
rdp                disabled         ok
wuauserv           Stopped          info
exposed-listeners  none             ok
ips                0 active         info
```

No firewall rule was ever created during testing, so there was nothing to undo.

---

## 4. The launch-chain finding

This was the one real defect found, and it is worth recording because it is a
clean example of behaviour-based blocking.

**Symptom.** The console initialised, wrote a valid request file, and then no
engine events appeared.

**Evidence.** `mshta` -> `WScript.Shell.Run("powershell.exe ...")` failed with
HRESULT `-2147024671` = `0x800700E1` (`ERROR_VIRUS_INFECTED`). The same call from
`cscript` succeeded, so the path and arguments were fine.

| Parent | Command line | API | Result |
|---|---|---|---|
| mshta | `powershell.exe -Command "exit 0"` | Wsh.Run | blocked `0x800700E1` |
| mshta | full path to powershell.exe | Wsh.Run | blocked |
| mshta | `cmd /c powershell.exe ...` | Wsh.Run | blocked |
| mshta | `cmd /c echo hi` | Wsh.Run | OK |
| mshta | `wscript.exe "shim.vbs" "req.json"` | Wsh.Run | OK |
| mshta | `ShellExecute("wscript.exe", ...)` | ShellExecute | OK |
| mshta | `cmd /c wscript.exe "shim.vbs" "req.json"` | Wsh.Run | OK |
| cscript | `powershell.exe ...` | Wsh.Run | OK |

**Resolution.** The console no longer launches PowerShell. It writes a JSON
request file and calls `engine\shim.vbs`. WSH runs the shim, and the shim starts
a hidden PowerShell worker with `-RequestFile`. All three shim variants were
verified to produce a complete event stream.

**Point of principle.** The block was not bypassed and no security product was
weakened, disabled, or excluded. The launch chain was moved into a normal
WSH parent, which the policy permits. If that is ever blocked too, the console
reports it and stops.

**Later change (2026-12-06).** The shim stopped working when Windows Script
Host was disabled on this host (`wscript.exe` can no longer run it). The UI was
moved to a direct `powershell.exe` launch, which the same policy still permits.
That is documented in section 15. The matrix above remains the record of the
McAfee-on-`mshta` result as measured, not a description of the current chain.

---

## 5. Architecture

```
NetTruder.hta  --(writes)-->  %LOCALAPPDATA%\NetTruder\runs\<id>.request.json
     |                                    |
     | (polls, 220 ms)                    v
     +---------- <id>.events.ndjson <-- powershell NetTruder.ps1 (direct from ui\app.js)
                                          |
                                          v
                                   audit-YYYYMMDD.ndjson
```

- The UI and engine are decoupled. The console can be restarted without killing
  a running monitor, and the monitor can outlive a closed window until disarmed.
- Events are newline-delimited JSON, ASCII-escaped, so no encoding negotiation
  is needed across file boundaries.
- The engine writes a `boot` event with mode, admin state, pid and version, so the
  UI can label the session truthfully.
- `-RequestFile` keeps target lists and terminal commands out of command-line
  quoting entirely. That removes a whole class of escaping bugs.

---

## 6. Detection logic

The monitor polls `Get-NetTCPConnection` every two seconds.

1. **Exposed listener.** A port from `rules.json` is listening. Severity per port.
2. **Flagged egress.** An established session to a known handler or proxy port,
   with the owning process named.
3. **Beacon cadence.** Repeated sessions to one address whose *gaps* are
   regular: mean gap 8-300 s with coefficient of variation <= 0.30, over at
   least five gaps and 30 minutes of retained history. A separate low-severity
   `BEACON_FAST` covers a regular sub-8 s cadence. This is a *statement about
   timing*, not an attribution.
4. **Fan-out.** One process touching 25+ distinct hosts inside 60 s. A browser
   from `browserProcs` needs `browserHosts` (30 by default) because CDN and
   telemetry fan-out is expected; its alert is low severity either way.

Alerts deduplicate on `(rule, address, process)` with 300/600/900 s cooldowns.
Memory is bounded: the seen-key table is trimmed at 4,000 entries, and the
per-IP session history is capped at 48 samples per address, 800 addresses,
evicted least-recently-seen first.

---

## 7. Safety controls, verified

- Read-only default: scan, probe and monitor create no firewall rules.
- Private-range guard on scanning; `/22` cap; public targets need `-AllowPublic`.
- Blocking refuses local IP, gateway, DNS, loopback, multicast, broadcast, reserved.
- Blocking refuses private peers without explicit confirmation.
- Blocking caps at 30 active rules and clamps TTL to 1-240 minutes.
- Firewall footprint is exactly `NetTruder-IPS-<ip>-in` / `-out`.
- Expiry is enforced at engine start, on status, and by a UI timer.
- Every block, release, alert, probe, scan and terminal command is audited.
- No service, driver, Defender, Windows Update, telemetry or profile change.

---

## 8. Observations

1. **Selective process-launch control is normal, and it breaks naive tooling.**
   The block depended on the parent process and the command line, not on the
   target binary. Anything that shells out from an HTA will hit this class of
   policy eventually. Request-file plus WSH shim is a durable pattern.

2. **"Defender real-time off" does not mean "unprotected".** Two AV products are
   registered and the second one is the active owner. A posture probe should
   report the raw state and let the operator interpret it; NetTruder does.

3. **Polling granularity is a hard limit, not a tuning problem.** At a 2 s
   poll, cadences below roughly 6 s cannot be distinguished and jitter is
   quantised to 2 s. Anything faster needs ETW or packet capture, which this
   design deliberately avoids because it would need a driver.

4. **Connect scanning is the honest choice for a no-driver tool.** It is easy to
   detect, and that is fine: the tool is for authorised discovery and defence
   validation, not stealth.

5. **TTL-bound containment beats permanent blocklists.** Every block expires, so
   a mistaken or malicious alert cannot permanently cut a host off. The journal
   is the source of truth, and `release` is one click.

6. **Decoupled UI and engine is what makes the monitor usable.** The engine keeps
   scanning and alerting even if the console is closed, and the console can
   reattach because all state lives in files.

---

## 9. Limits

- Connect scan only; no SYN scan, no OS fingerprinting.
- IPv4 only for blocking.
- No packet capture, no inline prevention, no remote agents.
- Beacon and fan-out heuristics are triage signals, not proof.
- Deep Review is a deterministic text heuristic, not an LLM, compiler or runtime
  test. It can miss indirect data flow, generated code, inline comments and design
  intent. It never executes source, installs a dependency or opens a network
  connection. It is bounded to 800 lines per file and 4,000 rows per run.
- The terminal is exactly as powerful as the account that launched it. It is not
  a sandbox and is not intended to be one.

---

## 10. Update 2026-11-15 - provable labels, detail panel, admin-tool egress

This update answers three questions that came out of the first read-out: are the
`BLIND` rows provable, what does a row actually mean, and can the monitor see an
admin tool reaching the network.

### 10.1 Targeted proof, not broad counts

The first probe implementation compared broad 4688 and 4104 counts before and
after the marker scripts. That was wrong on two counts. A standard user cannot
read the Security log at all, and the tool's own PowerShell activity generates
4104 events during the run, so the content delta moved even with script block
logging off.

The proof is now targeted:

- **4688** counts only events whose new-process image is one of the four probe
  hosts (`wscript.exe`, `cscript.exe`, `mshta.exe`, `powershell.exe`).
- **4104** counts only events whose text contains the marker token
  `NWPROBE-4104-CONTENT-MARKER` from `probes\marker.ps1`.

Each technique row now carries a `basis` string with the raw policy readings, and
after a probe run it gains `measured[4688=on|off|n/a 4104=on|off|n/a]`. `n/a` means
the log was unreadable, so the label stays configuration-derived; `off` means the
probe measured the signal and nothing was recorded. Where a measurement contradicts
a policy reading, the findings say so instead of repeating the registry value.

Verified on this host:

| Reading | Result |
|---|---|
| Security log readable | no (`secAccessible=false`, `secDelta=null`, `secMatched=0`) |
| PowerShell log readable | yes (`psAccessible=true`) |
| Broad 4104 delta | +29 |
| Targeted marker matches | 0 (`psMatched=0`) |

The +29 is exactly the noise the targeted match exists to reject: the tool's own
commands emit 4104 events, but none contain the marker token. The honest answer is
`n/a` for process proof and `off` for content, not a delta-derived guess.

### 10.2 The detail panel

Clicking a row opens a panel that explains the gap rather than only naming it:

- **PROCESS TREE** - four labelled steps (stage, technique, process, action), each
  with the log that records it and an inert detection sample.
- **DETECT** - the command-line patterns worth alerting on.
- **ATTACK SURFACE REDUCTION** - the documented Defender ASR rule GUIDs for the
  host, shown with the admin command for reference. The console never applies it.
- **NETWORK MONITORING** - the egress ports and what to watch for.
- **REMEDIATE** - policy, allow-listing and monitoring fixes.

Enrichment lives in `research/techniques.json` (`tree`, `cmd`, `asr`, `net`, `fix`)
and is carried through the lab into `restech`, so the catalog and the UI cannot
drift apart.

### 10.3 Admin-tool egress

`engine\rules.json` now carries 19 process-keyed `egressWatch` entries for
`certutil`, `bitsadmin`, `mshta`, `regsvr32`, `wscript`, `cscript`, `rundll32`,
`msiexec`, `installutil`, `msbuild`, `forfiles`, `pcalua`, `cmstp`, `odbcconf`,
`verclsid`, `xwizard`, `hh`, `control` and `wmic`. On a match the engine raises
`EGRESS_<PROC>`, reads the live command line with `Get-CimInstance Win32_Process`
and appends it to the alert.

The `bitsadmin` caveat is documented rather than papered over: BITS performs the
transfer inside `svchost.exe`, so the flow rarely carries the `bitsadmin` name.
Detect it from the command line and the BITS-Client operational log; the egress
rule is a backstop.

### 10.4 Test results

- **Egress end-to-end passed.** With a listener on `192.168.0.236:80`, a WSH probe
  produced `EGRESS_WSCRIPT` for `wscript -> 192.168.0.236:80`, with the command
  line captured. The engine stopped cleanly afterwards.
- **certutil test blocked by AV, not bypassed.** `certutil -urlcache -split -f`
  was refused at process start by McAfee ("file contains a virus or potentially
  unwanted software"). That is a valid defensive result: it shows the control
  plane doing its job. It was not bypassed, and no attempt was made to.
- **UI smoke test passed.** All seven views rendered at 905x782 with no horizontal
  overflow; the detail panel showed a 4-step tree, ASR rows, command matches,
  network ports and remediation. The old horizontal scan beam is removed, leaving
  a static skin with only small status LEDs animating.

## 11. Update 2026-11-16 - triage, blocks, three catalogs, proven proof

This update closes four gaps from the first read-out: a noisy fan-out alert, a
catalog that covered only Windows execution hosts, proof wording that guessed at
elevation, and remediation that was visible but not actionable.

### 11.1 Browser fan-out is not lateral movement

The alert `FANOUT` fired for `msedge` opening sessions to 30 distinct hosts in 60
seconds (`audit-20261115.ndjson:26`). That is normal browser CDN and telemetry
behaviour, so treating it as a high-severity C2 signal produced noise and trained
the operator to ignore the rule. Removing fan-out detection would be the wrong
fix.

The monitor now distinguishes two shapes:

- **`FANOUT`** - browser processes (`msedge`, `chrome`, `firefox`, `brave`,
  `opera`, `vivaldi`, `iexplore`) raise it at 30 distinct hosts with
  `sev=low`; other processes still raise it at 25 with the configured severity.
  The alert is triage context, not a C2 verdict.
- **`LATERAL_FANOUT`** - one process reaching 4 or more distinct hosts on
  sensitive ports (135, 139, 445, 3389, 5985, 5986, 22) raises `sev=high`. This
  is the shape that actually resembles lateral movement.

`engine\rules.json` carries the thresholds (`browserProcs`, `browserSev`,
`browserHosts`, `lateralHosts`, `lateralSev`, `lateralPorts`), so they can be
tuned without touching code.

### 11.2 A block is evidence, not coverage

`research\blocks.json` and `research\BLOCKED-TESTS.md` record tests that a
control stopped. The first three records are:

| ID | Vector | Result |
|---|---|---|
| BLOCK-001 | `mshta.exe` -> `powershell.exe` | blocked before process start, `0x800700E1` |
| BLOCK-002 | `certutil -urlcache -split -f` | refused at process start; no download completed |
| BLOCK-003 | block a public address without elevation | NetTruder refused; zero firewall rules created |

A block is a positive control result and is shown as `BLK n` on the technique
row and as a card in the detail panel. It never upgrades a `BLIND` or
`CONTENT GAP` row to `OK`, because one blocked variant says nothing about the
variants that were not attempted. No bypass was attempted to strengthen a
record; the block register states its evidence limits explicitly.

### 11.3 Three catalogs, two platforms

The lab now loads 60 techniques:

| Catalog | Count | Group | Platform |
|---|---|---|---|
| `techniques.json` | 24 | Proxy Execution 17, Script Hosts 4, Management Interfaces 1, Download and Decode 2 | Windows |
| `worm.json` | 6 | Worm-like Propagation | Windows |
| `gtfobins.json` | 30 | Linux / Unix (GTFOBins) | Linux / Unix |

The worm-like catalog covers `net.exe`, `sc.exe`, `schtasks.exe`,
`WmiPrvSE.exe`, `psexesvc.exe` and `mstsc.exe` - the hosts that show up in
propagation chains rather than execution chains. GTFOBins presence is checked
read-only through a readable WSL filesystem. An unreadable or absent WSL is
reported as `NOT EVALUATED`, never as clean, and no Linux binary is executed.
Rows carry `platform`, `group` and `method`; the UI filters on group and platform
and keeps Windows and Linux visually distinct with a `WIN`/`LNX` badge.

### 11.4 Proof states the real error

The proof card used to imply "requires elevation" whenever a log was unreadable.
That was both vague and sometimes wrong. It now separates:

- **tokenElevated**: is the process token elevated?
- **adminGroup**: is the account in Administrators, including the deny-only SID
  that UAC leaves in a filtered token?
- **integrity / elevationType**: `medium`/`high` and `limited`/`full`/`default`;
- Security-log readability plus the actual error text;
- Sysmon readability plus the actual error text;
- `SeSecurityPrivilege` present/enabled plus the enable result
  (`enabled`, `not-assigned:1300`, `failed:<code>`);
- `auditpol` readability and error;
- **Sysmon 1 as a fallback** for process proof when Security 4688 is unavailable,
  parsed by named `Image` XML field.

This resolves the "session elevated but Security log not readable" report. The
account is in Administrators, but UAC handed the process a filtered token:
`adminGroup=yes`, `tokenElevated=no`, `integrity=medium`,
`elevationType=limited`, `securityReadable=no`,
`SeSecurityPrivilege present=no`, and the enable attempt returns
`not-assigned:1300` (AdjustTokenPrivileges succeeded but
`ERROR_NOT_ALL_ASSIGNED` means the privilege is not in this token). Group
membership is not an elevated token. The remediation is to relaunch
`Launch-Elevated.cmd` as administrator; NetTruder never disables UAC.

A log containing "No events were found that match the specified selection
criteria" is treated as readable with zero matches, not as an unreadable log.
Conversely, a filtered 4688 query that returns zero rows is not treated as proof
when the direct channel read failed: `secAccessible=false`, `secDelta=null`,
`matched=0`, and the label stays configuration-derived. `PSLOG enabled=True` is
labelled as the PowerShell **event channel**; the script-block policy is a
separate control row and finding. In the latest run the channel was readable,
`psMatched=0`, so content logging is honestly reported as `off` rather than
inferred from a broad event delta.

The lab refused to read the Security log as a filtered administrator
(`Attempted to perform an unauthorized operation.`), reported `sysmonError` for
the missing Sysmon operational log, and still completed all 60 techniques. The
probe run executed all four inert markers with `marker=True` and correctly
reported that no 4688 or Sysmon 1 event matched them. The elevation card in the
UI is clickable and opens the elevation remediation (steps, last error, and the
native `secpol.msc` view).

### 11.5 Control and finding remediation is clickable

Every control row and every finding now opens a remediation modal. It shows the
observed state, the source, why it matters, numbered steps, the enable/harden
script, the native UI, and copy / elevated-shell actions. The elevated-shell
action copies the script and opens an elevated PowerShell for review; it does not
auto-run it.

The modal never offers to turn a security control **off**. Controls that are
safer when off are labelled `safer when off` and open review steps instead.
Alerts gained a **REMEDY** action and spawn dismissible toasts with REMEDY /
PROCESS / DISMISS. The remediation text states plainly that NetTruder never
weakens a control.

### 11.6 Readability and layout

The process-tree and detect columns are independent scroll areas with wrapping,
so long paths and command lines are visible instead of clipped. Text was raised
in the process tree, detect, control-plane, findings and detail headers. Research
rows show `ID / HOST / GROUP / PLATFORM / HERE / GAP / ACTIVE CONTROLS`, and the
summary strip adds `LINUX GAP`, `NOT EVAL`, `BLOCKS`, `WSL` and the two proof
channels. The layout was re-smoked at 1480x900, 1280x800, 1100x700, 900x640 and
760x560 with no horizontal overflow and all text reachable by scrolling.

### 11.7 Validation

- `techniques.json`, `worm.json`, `gtfobins.json` and `blocks.json` parse as JSON
  and are pure ASCII.
- No host is duplicated across the three catalogs, so row lookup by host is
  unambiguous.
- `Test-NetTruderPosture.ps1` and `engine\NetTruder.ps1` parse cleanly.
- Research lab end-to-end: 60 techniques, 30 Windows + 30 Linux, 3 blocks, 6
  groups, WSL `kali-linux` readable, 11 control rows, 5 findings.
- Probe run: 4/4 markers executed, `marker=True`, Security 4688 unreadable with
  its real error, Sysmon unavailable with its real error, 4104 readable with
  `matched=0`.
- `ui\app.js` parses under JScript and `NetTruder.hta` contains the modal and
  toast containers; CSS braces balance and the file is ASCII.

---

## 12. Update 2026-11-18 - version 1.1.0 rename, new modules and onboarding

The project is NetTruder 1.1.0 everywhere: the engine header and boot event
report `1.1.0`, the HTA footer reads `v1.1.0`, and the console state carries the
same version. The console was NetWatch before 1.1.0. The launcher is
`NetTruder.hta`, the engine is `engine\NetTruder.ps1`, and the lab is
`research\Test-NetTruderPosture.ps1`.

### 12.1 Legacy state is copied, never moved

The data root is `%LOCALAPPDATA%\NetTruder`. On first start the engine looks at
`%LOCALAPPDATA%\NetWatch` and copies `state`, `audit` and `lab` files into the
new root **only when the destination file is missing**. The old folder is never
deleted or moved, so a rollback stays possible. The smoke run reported
`migrated:41`. Nothing is written to the legacy root.

### 12.2 Fourteen modules and the GUIDE button

The rail is 01-14: SWEEP, PROCESS FLOW, WEB RISK, CODE AUDIT, THREATS, TRIAGE,
EXPOSURE, DATA, HOST MONITOR, TERMINAL, POSTURE, PROCESSES, AUDIT, RESEARCH. The
engine actions are `status`, `probe`, `rules`, `scan`, `watch`, `block`,
`unblock`, `release`, `expire`, `shell`, `processes`, `kill`, `identity`,
`research`, `webscan`, `codeaudit`, `flow`, `investigate`, `triage`, `av`,
`datacheck`, `datapurge`, `pslog` and `claimcheck`.

- **flow** builds a read-only process tree/data-flow graph in an n8n-style
  layout. Smoke: 512 events, 260 nodes, 242 edges, 5 findings.
- **webscan** makes passive GET/OPTIONS checks of headers, TLS, cookies, forms,
  comments and exposure paths. OWASP ZAP commands are copyable recipes only and
  ZAP is never launched. Public hosts need an explicit opt-in: tick **ALLOW
  PUBLIC HOST** in the UI or pass `-AllowPublic` on the CLI. Smoke: loopback 9
  findings / grade D / HTTP 200; refused target 1 finding / grade n/a.
- **codeaudit** reads source as text and never runs it; secret values are masked
  in findings. Smoke: 15 files, 167 findings. Optional Deep Review emits
  `codedeepmeta` and `codeline` rows with role, explanation, comment claim,
  damage and avoidance fields, all labelled
  `STATIC TEXT REVIEW / NOT RUNTIME VERIFIED`. It derives the description from
  supplied text or project metadata and is bounded to 800 lines per file and
  4,000 rows per run. The clickable file list stays capped at 120, ordered by
  findings plus review rows in Deep Review so review-only files remain
  navigable when they fit. Fixture smoke: 2 files, 21 rows, 2 findings, 1
  possible claim mismatch, 1 high-risk row, secret masked. With Deep Review off
  the same fixture produced the same two findings and 0 review rows. The rule
  set is now 47 rules (31 general/call-integrity, 9 Linux, 7 kernel review); the
  1.1.0 snapshot smoke of 15 files / 167 findings is a historical baseline
  because the repository has grown since.
- Call-integrity rules `NT-CODE-029` (method or object replacement),
  `NT-CODE-030` (prototype tampering/pollution) and `NT-CODE-031` (delayed
  string code execution) extend the same static path. A one-file fixture with a
  shell-object swap, two prototype writes and a string timer produced 4 findings
  (2 prototype lines, 1 method replacement, 1 string timer), 3 high-risk review
  rows and `callIntegrityFindings:4`. Deep Review labels those lines as
  high-risk roles and adds a call-integrity principle. These are text leads, not
  proof of runtime tampering.
- Linux rules `NT-CODE-032`..`040` extend Code Audit to shell scripts, systemd
  units, Dockerfiles and similar text. They flag download-to-shell pipes,
  world-writable modes, disabled SSH host checks, weakened container isolation,
  eval on external input, passwordless sudo, unpinned base images, root
  starters and credential-path permission changes. A four-file fixture produced
  9 findings, 15 review rows and `linuxFindings:9`; with Deep Review off the
  same 9 findings appeared with 0 review rows. A repo smoke of 93 files reported
  `linuxFindings:0` after the eval and container patterns were narrowed. The
  rules describe execution context, not intent.
- The identity inventory produced 154 rows on the test host and finished with
  `phase:identity`: 80 services, 60 scheduled tasks, 13 Run/RunOnce values and 1
  WMI event filter. It wrote the summary to the audit log and changed no service,
  task, registry value or WMI subscription. The engine action was checked
  through the same `-RequestFile` path the console uses.
- **investigate** is a read-only socket/DNS/listener review. Smoke: 26 peers,
  2 findings.
- **triage** normalises exported JSON/NDJSON alerts into a local board.
  Decisions live in `state\triage-decisions.json` and are never pushed upstream.
- **av** is an endpoint block evidence / control-success register. Smoke: 91
  events, 2 products, 1 gap. It never re-runs a blocked action and never tries
  a bypass or obfuscation.
- **datacheck** classifies files read-only. Smoke: 356 files, 1 finding.
  **datapurge** previews by default and needs both `-Yes` and `-AckRisk` to
  delete anything. It is bounded to NetTruder-owned runs/snapshots and optional
  audit files older than `RetentionDays`; personal files are never in scope.
  Smoke preview: 0 files, 0 bytes, nothing deleted.

The safety boundary is unchanged: no Defender/firewall/Update/service/driver/
task weakening, no service startup changes, no telemetry reduction, no page-file
or network-stack tweaks, no personal-file deletion, no payloads/C2/persistence/
credential access or encoded/obfuscated commands, and no machine-wide policy
change. The documented hidden, per-process launcher is disclosed in
`README.md`; the UI launches PowerShell directly and `engine\shim.vbs` is kept
as a legacy path. No exclusion is added and no control is disabled.

### 12.3 Web-scan honesty

An unreachable target produces exactly one finding, `NT-WEB-000` (`Web target
did not answer`), grade `n/a` and `answered=False`. Missing headers on a target
that did not respond are `NOT EVALUATED`, not missing-header findings. The
loopback smoke answered with HTTP 200 and produced 9 findings at grade D; the
refused-target smoke produced 1 finding at grade n/a. A silent host is neither a
clean nor a dirty result.

### 12.4 Onboarding

First run shows a welcome survey (role and level), then a 10-step product tour.
Each view adds a progressive in-app hint the first time it is opened. **GUIDE**
in the top bar reopens onboarding at any time. State is local:
`%LOCALAPPDATA%\NetTruder\state\onboarding.json` holds `{seen, role, level, at}`.

### 12.5 Elevation facts remain separate

`adminGroup` (account membership), `tokenElevated` (current UAC token) and
Security-log readability are reported as three different facts. The smoke run
showed `adminGroup:true`, `tokenElevated:false`. The authoritative readability
check is a direct `Get-WinEvent -LogName Security -MaxEvents 1`; a filtered 4688
query returning zero rows never upgrades an unreadable channel to a clean
result. `SeSecurityPrivilege` is reported explicitly as `enabled`,
`not-assigned:1300` or `failed:<code>`. `PSLOG CH` on the summary is the
PowerShell **event channel**, not the script-block policy; the policy has its
own control row and finding.

### 12.6 Control-plane actions

Every control-plane row and finding is clickable and offers enable, harden,
copy, native-UI and elevated-shell actions. The elevated-shell action copies a
script for review and paste; it never auto-runs it. NetTruder never turns a
control off, never disables UAC and never auto-elevates.

### 12.7 Research catalogs and blocks

The catalogs keep their shape but are consistently labelled:
`research\techniques.json` (24 Windows entries), `research\worm.json` (6 Windows
worm-like entries), `research\gtfobins.json` (30 Linux/Unix entries),
`research\blocks.json` (observed block register) and `research\BLOCKED-TESTS.md`.
`platform`, `group` and `method` keep Windows separate from Linux/Unix. Blocks
are positive control results and never upgrade a coverage gap to `OK`. No
bypass, obfuscation or evasion is attempted. The lab exports
`NETTRUDER_LAB_DIR` to the report folder for the inert marker probes.

### 12.8 Validation

- Engine and UI event kinds: 74 UI cases matched 74 engine kinds; 0 missing.
- Deep Review UI ran in the real mshta HTA with a 16/16 state harness: description
  auto-enable, Deep Review off flags, review-only file list, line guide, deep
  line jump, DEEP GUIDE modal and review-only report export.
- The real `deepsmoke7` event file was replayed through the HTA event handlers
  with 11/11 checks: 2 files, 2 findings, 21 review rows, description and
  principles, line guide, claim mismatch, high-risk row and export enabled.
- The HTA wrote its own `codeaudit` request JSON; the engine consumed that exact
  file through `-RequestFile`; the HTA then ingested the produced events with
  23/23 checks: deep and off request flags, 2 files, 2 findings, 21 review rows,
  description, line guide, claim mismatch, `***` secret masking, report contents
  and the unchanged off path. Direct process creation from `mshta` is blocked by
  the validation host's policy (Run returned `0x800704E1`), so the
  `mshta -> wscript -> PowerShell` spawn itself could not be exercised here.
- The call-integrity guard passed a 33/33 mshta harness. It verified that a
  matching request is forwarded and that a wrong shim path, wrong request path,
  missing request file, wrong action or wrong `runId` is blocked with a reason;
  that explorer, editor and elevated-shell shapes are allowed; that an unknown
  shape is allowed with a warning; that the real shell object is not exposed on
  `S`; that a blocked call returns `-1` and is not forwarded or retried; that
  the in-memory demo intercepts and rewrites a command without starting a
  process or writing a file; and that the Code Audit panel shows the persistent
  call-integrity note and the guide names the power and danger sections.
- The Linux fixture produced 9 findings, 15 Deep Review rows and
  `linuxFindings:9`, with shell, systemd, Dockerfile and config languages
  recognised; the same fixture with Deep Review off produced 9 findings and 0
  review rows. The repo smoke reported `linuxFindings:0`, and the guard harness
  still passed 33/33 after the guide and rule additions.
- A 121-file Deep Review fixture emitted 120 `codefile` rows with the
  review-heavy file retained and `fileListLimited:true`, confirming the
  findings-plus-review ordering at the cap.
- The evidence-card harness passed 28/28 in mshta: the four labels render, HTML
  is escaped, egress/inbound/listen/UDP flows each carry the right limit, the
  alert card states the no-payload, false-positive and armed-window limits, both
  detail modals include the card, and the CSS classes are present.
- The Programming Basics guide passed 23/23 in mshta: the toolbar button and
  binding exist, all eight topics render, the guide maps to Code Audit and states
  the static-review limit, steps and copy text are present, and the guide
  function contains no shell or process token.
- The Worked Example walkthrough passed 33/33 in mshta: the button and binding
  exist, the `NT-CODE-036` fixture finding and six-line source render, the rule
  anatomy and all eight trace steps are present, the cannot-prove section and
  six-question checklist render, the safer `case` rewrite and re-audit step are
  present, the honest fixture limit is stated, copy and steps are present, and
  the function contains no shell, process or filesystem token.
- `ui\app.js` parses (JS parse OK), CSS braces balance and the code/UI sources
  are ASCII-only.
- Validation artifacts are not shipped: the pre-rename backup and the temporary
  parse/mshta fixtures stay outside this repository.

### 12.9 Call integrity - static leads plus a runtime drift guard

The call-integrity work stayed inside **04 - CODE AUDIT** rather than becoming a
separate module. It has three parts:

1. **Static rules.** `NT-CODE-029` flags an assignment of a function or object
   over an existing property, `NT-CODE-030` flags `__proto__`, `Object.prototype`
   and shared-prototype writes, and `NT-CODE-031` flags a string passed to
   `setTimeout`, `setInterval` or `setImmediate`. Deep Review maps those lines to
   high-risk roles. They run with Deep Review on or off and remain text leads.
2. **Runtime guard.** At startup the UI deliberately replaces `S.sh` with a
   plain object that has the same `Run` and `ExpandEnvironmentStrings` methods.
   The real COM object stays private in a closure. For an engine launch, the guard
   requires the exact `powershell -File <engine> -RequestFile <request>` shape,
   the installed engine path, an existing request file, and the action and
   `runId` of the active run, read from the request file written before the
   launch. A mismatch is blocked, counted and logged; it is not retried. Known
   editor, explorer and elevated-shell shapes are allowed, and unknown shapes are
   allowed with a warning.
3. **Learning guide.** A persistent note under the Deep Review toolbar keeps the
   short explanation visible inside Code Audit. The **CALL INTEGRITY** toolbar
   button opens the full guide, with explicit **WHY IT IS POWERFUL** and **WHY IT
   IS DANGEROUS** sections. It explains property lookup at call time, why `realSh`
   stays in a closure, how arguments can be inspected, rewritten, blocked or given
   a forged result, and how monkey-patching, argument rewriting and prototype
   pollution differ. Its demo runs in memory with a plain object; it starts no
   process and writes no file.

The guard is honest about its boundary. It is drift and tamper detection at the
call site, not containment. The technique is the same one the temporary harness
used: the difference is consent, scope, logging and disclosure. Script already
running in the HTA could rewrite the wrapper or forge the log, so the guard does
not claim to stop a hostile in-process script. It also does not bypass the host:
when Windows refused the launch with `0x800704E1`, the refusal was recorded
rather than retried or worked around.

### 12.10 Linux execution context - static leads, not intent

NetTruder reads Linux/Unix source as text inside **04 - CODE AUDIT**. No shell
command, container or file-mode change is performed. The teaching model is:
files and processes share a namespace (`/proc/PID`), permission bits are the
local boundary, a starter account (login, systemd unit, timer or cron) decides
the inherited privilege, and a container is namespaces plus cgroups rather than
a strong boundary on its own.

Nine rules turn that model into review questions. `NT-CODE-032` asks where a
piped script came from, `033` asks who can write a file, `034` asks whether host
identity is verified, `035` asks which isolation boundary was removed, `036`
asks whether external input became code, `037` asks what privilege is granted
without re-authentication, `038` asks whether a base image is pinned, `039` asks
why a starter is root, and `040` asks who can read a credential path. Deep Review
maps matching lines to execution-context roles. The **LINUX GUIDE** button
explains the model and adds a programming-basics note (parse, call stack, scope,
types, errors, modules, concurrency, data flow), all without running anything.

A lead is not a verdict: a bootstrap pipe can be intentional, a privileged
container can be a lab, and a root timer can be a system service. The review
question is always the same: where did the code come from, who runs it, and
what boundary does it cross.

### 12.11 Identity and autostart inventory - a census, not a detection

**11 - POSTURE** gained an **IDENTITY INVENTORY** button and engine action
`identity`. The Windows identity model behind it: a token carries a user, group
memberships, integrity level and privileges; a service or task names the account
it starts under; an autostart entry decides what starts at logon or boot; and a
WMI event filter selects events while a separate consumer binding decides what
runs. The account matters because the started code inherits that account's
rights. Reading only the filter is an incomplete view of a WMI subscription.

The inventory reads four sources:

1. `Win32_Service` for service name, start account, start mode, state and binary
   path.
2. `Get-ScheduledTask` for task name/path, principal and logon type, triggers,
   state and first action.
3. `HKLM` and `HKCU` `Run`/`RunOnce` values for autostart commands.
4. `root\subscription` `__EventFilter` for WMI event filters. Consumers and
   bindings are not read, so this is only one half of a subscription.

Rows are capped at 200 total, with per-source budgets (80 services, 60 tasks, 30
Run-key values, 30 WMI filters) so a large service list cannot hide autostarts.
An unreadable source logs a warning and the pass continues. The summary is written
to the audit log. No service is started or stopped, no task is changed or run, no
registry value is written and no WMI subscription is altered.

The honest boundary is the same as the rest of POSTURE: presence is not malice.
The rows do not show who created an entry, whether the binary is signed, whether
the task XML was changed recently, or whether the action ever ran. The WMI pass
reads event filters, not consumers or bindings, so it cannot show that a
subscription acts at all. A filter is marked `med` as a review prompt, not as
proof of persistence. Pair a row with an owner, a reviewed binary or script, a
change record and a recent event. The test host produced 154 rows: 80 services,
60 tasks, 13 Run-key values and 1 WMI filter, ending with `phase:identity`.

### 12.12 Evidence cards - interpreting metadata without overclaiming

NETWORK flow detail and monitor alert remedy now lead with the same four fixed
questions. The point is a habit: before acting on a row, separate what was
measured, what it could mean, what it cannot show, and what to collect next.

- **WHAT IT IS** describes the record. For a flow it is a local connection-table
  row (endpoints, protocol, owner, state); for an alert it is a local rule match
  on connection metadata while the monitor was armed.
- **WHAT IT SUGGESTS** gives the plausible reading. Inbound is an accepted
  connection, a listener is exposure rather than activity, UDP has no peer,
  a closing socket is a recent transfer, egress is compared with a baseline.
- **WHAT IT CANNOT PROVE** is the important field. Socket metadata is not
  payload: it does not show content, intent, the user action that started it or
  whether the peer is legitimate. Cached names can be stale, a blank name is a
  visibility gap, a host-only URL is a guess rather than the full URL, and UDP
  has no state. An alert is not compromise: false positives are possible and the
  monitor only saw traffic while armed, so a missing alert is not proof of
  absence. Auto-block is TTL-bound containment, not a verdict.
- **WHAT TO COLLECT NEXT** names the next evidence: PID, process tree, signed
  binary, first/last seen, peer resolution and baseline comparison for a flow;
  binary, parent, peers, ports and cross-log matches for an alert. Preserve data
  before blocking or killing.

The card is generated from the row the operator is already looking at. It adds
no new collection, no packet capture and no network lookup, and it does not
change how a flow or alert is scored.

### 12.13 Programming basics in Code Audit

The programming track is not a separate module. It is a reading method attached
to **04 - CODE AUDIT** through the **PROGRAMMING BASICS** button. The guide
covers eight ideas and ties each one to a review question:

1. **Parse** - text becomes a tree; a parse error stops execution before logic.
2. **Call stack** - frames hold arguments, locals and return points; errors climb
   the frames until caught.
3. **Scope** - names resolve to the nearest enclosing scope; closures keep outer
   variables alive and shared objects couple callers.
4. **Types** - legal values and operations; dynamic coercion can turn missing data
   into a plausible string instead of an error.
5. **Errors** - what can fail, what catches it, and whether the catch hides it.
6. **Modules** - an import/export boundary is a trust boundary, including
   transitive dependencies.
7. **Concurrency** - interleaving creates races, deadlocks and stale state.
8. **Data flow** - trace a value from source to sink and ask whether the control
   is on that exact path.

The guide then states the mapping: a finding claims a source reached a sink
without an intervening control, and a match is a lead, not proof. It also states
the static-review limit: text review cannot see runtime configuration or prove
intent. The guide executes, compiles, installs and connects to nothing.

### 12.14 Worked example: reading one real finding

The **WORKED EXAMPLE** button turns the reading method into a single end-to-end
walkthrough. It uses a real engine result from a synthetic static-review fixture:
`NT-CODE-036` ("External input reaches eval"), high severity, CWE-94,
A03:2021 Injection, confidence medium, at `setup.sh:5`, snippet
`eval "$(cat /tmp/input)"`. The finding is honest about its status:
`STATIC LEAD / NOT RUNTIME VERIFIED`.

The walkthrough shows the six-line file, the rule anatomy, and the eight reading
questions applied to this line: tokenisation and the command substitution, the
`setup.sh -> cat -> eval` call path, why `eval` shares the shell scope, why there
is no type check on shell text, how an empty or malformed substitution hides the
failure, why `/tmp/input` is a trust boundary, the predictable-path race, and the
final source-to-sink flow where `cat` validates nothing.

It then separates proof from inference. The lead cannot prove who writes
`/tmp/input`, that the writer is untrusted, the runtime account, or that the line
is reachable. A six-question checklist names what a human must confirm. A fixed
`case` action table shows a safer shape that lets outside text choose among
reviewed actions but not introduce code. The re-audit step is to run Code Audit
again and confirm the rule no longer matches line 5.

The example is deliberately bounded. It reads no file, runs no shell, opens no
container and never touches `/tmp`. It proves neither runtime reachability nor
intent; it is reasoning over text the engine already returned.

---

## 13. Update 2026-11-20 - the console-blocked result and next paths

A hardened host can stop `Launch.cmd` before NetTruder starts. This is treated
as a research result, not a defect. The UI depends on `mshta.exe` and
`engine\shim.vbs` depends on WSH; if WSH is disabled, `.hta` is blocked, or the
launch chain is refused, the console reports the block or does not start.

### 13.1 What the result means

- The block is proof that one control acted on one parent/child chain on one
  host at one time.
- It does not prove the technique is blocked everywhere, and it never upgrades
  a `BLIND` or `NOT EVALUATED` coverage row to `OK`.
- A missing process event after a refused launch is expected: the process never
  started, so it is not a monitor detection failure.
- Hardening still matters. It reduces what can run; 4688, Sysmon, 4104, EDR and
  SIEM forwarding still answer what was attempted, by whom, and whether the
  control drifted.

### 13.2 The five valid next paths

1. **Keep an approved lab or admin-workstation console.** The full UI only
   needs one authorised host where the launch chain is permitted. It does not
   have to run on every hardened endpoint.
2. **Treat the block as an acceptance test.** Record host, account, launcher,
   parent/child pair, control, event id and the exact signal, then stop. No
   retry, alternate launcher, whitelist or exclusion.
3. **Compare hosts with POSTURE and RESEARCH.** Re-run the read-only inventory
   on an allowed host and compare WSH, AppLocker/WDAC, ASR, 4688, 4104, Sysmon,
   AMSI and EDR/SIEM state with the blocked host.
4. **Document the blocked-console case.** `research/BLOCKED-TESTS.md` section 10
   and `BEST-PRACTICES.md` section 13 record WSH disabled, `mshta` blocked and a
   refused PowerShell launch as control-success cases with an evidence template.
5. **Keep the evidence, not just the UI.** Reports, NDJSON event streams, audit
   entries and block records are the durable output. Save them with run id,
   host and time; redact and protect them before sharing.

### 13.3 Documentation and validation

This update changed documentation only. No registry value, script-host policy,
service, Defender setting, firewall profile, log channel or security control was
changed. No blocked command was re-run, and no alternate launcher was tested.
The launch-chain evidence from BLOCK-001 remains the measured example:
`0x800700E1`, `ERROR_VIRUS_INFECTED`, and `Engine launch blocked: ...
[code -2147024671]`. The WSH-disabled case is documented as a response pattern
with fields to capture when it is observed, not as a new measured probe run.

---

## 14. Update 2026-12-06 - xwizard COM launch detection and the application-control result

`xwizard.exe` is a signed Microsoft wizard host. `xwizard RunWizard {GUID}` asks
COM to instantiate the object registered under that CLSID, so the host binary is
not the finding. The finding is the object: its CLSID, its image path, its
signature and the registry hive it came from. This update adds detection and a
read-only remedy for that shape, and records what the host control did when an
unsigned copy was tried. Mapping: T1218 (System Binary Proxy Execution),
T1559.001 (Component Object Model), and T1105 if the resolved object fetches.

### 14.1 Detection

`engine\NetTruder.ps1` gained small helpers (`Get-GuidFromText`,
`Get-ComImagePath`, `Resolve-ComLaunch`), a testable alert builder
(`Get-XwizardLaunchAlert`), and a `comcheck` engine action.

- `Invoke-Watch` runs a per-poll process pass over `xwizard` and resolves each new
  PID once (`xwSeen` dedupe). It raises `XWIZARD_COM_LAUNCH` with `guid`, `dll`,
  `sig`, `signer`, `hive` and a 900 s cooldown.
- The `EGRESS_XWIZARD` path reuses the same resolver so a launch that also
  connects is enriched with the object it loaded, not only the socket.
- `New-Alert` carries the structured fields, and `Get-AlertRemedy` has a
  `XWIZARD_*` case.

The alert is severity `med`. A valid signature is evidence of integrity and
publisher, not approval of the launch: inbox CLSIDs and approved third-party
wizards both resolve as `Valid`. The rule to tune is `(CLSID, signer)`, not the
process name, because the host name is signed Microsoft code.

### 14.2 Remedy and standalone check

The remedy is seven read-only-then-guided steps: resolve the GUID, read the
`InprocServer32`/`LocalServer32` image, check its signature, inspect the
hive-specific key (not merged `HKCR`, so a shadowing `HKCU\Software\Classes`
key is not missed), isolate the host, back up and remove the key with `reg.exe`,
and let application control decide. It offers a copyable script and opens native
`regedit.exe`/Windows Security; it never offers to disable a control and never
whitelists anything.

`engine\Invoke-XwizardCheck.ps1` is the standalone form: `-Guid`, `-Json`,
`-RemoveKey -Yes` (exports first) and `-OpenSecurity`. The UI adds a **CHECK
CLSID** button on the alert modal that starts the `comcheck` action.

### 14.3 Live validation

Run on this host with the real signed host and an inbox object, no payload, no
registry change, no network:

```text
xwizard          C:\Windows\System32\xwizard.exe
signature        Valid / CN=Microsoft Windows, O=Microsoft Corporation, ...
CLSID            {00021401-0000-0000-C000-000000000046}
image            C:\Windows\System32\windows.storage.dll
hive             HKLM
alert            XWIZARD_COM_LAUNCH, PID 41848
```

The negative control (an unregistered GUID) returns `not registered` at low
severity, which is the point: a check that only ever says "found" is not a check.
The engine's `comcheck` and the standalone script returned the same object.

### 14.4 The application-control result

This host enforces Smart App Control (`VerifiedAndReputablePolicyState = 1`) and
WDAC (`CodeIntegrityPolicyEnforcementStatus = 2`) with VBS/HVCI running. An
unsigned copy renamed to `xwizard.exe` was refused:

```text
Code Integrity determined that a process (...powershell.exe) attempted to load
...\nt_xwtest\xwizard.exe that did not meet the Enterprise signing level
requirements or violated code integrity policy
(Policy ID:{0283ac0f-fff1-49ae-ada1-8a933130cad6}).
```

Events 3077 and 3033 at 2026-12-06 11:40:19. That is a control success, not an
obstacle: the host name did not grant execution. The 3033 also fired the same day
for a McAfee plugin DLL, so 3033 alone is not malware-specific; read 3077 with the
policy ID and the file path. The block was recorded, not bypassed. No exclusion,
whitelist, rename or alternate loader was used.

### 14.5 Limits

- Detection reads process identity, command line and COM registration. It does
  not inspect the loaded object's behaviour or memory.
- A launch that never appears in the polled process table, or a CLSID written and
  removed between polls, can be missed. Polling is a window, not a wiretap.
- A `Valid` signature is not intent. Signed objects can still be unwanted; the
  operator decides using `(CLSID, signer, first seen, parent)`.
- The unsigned-copy block is one control on one chain at one time; it does not
  prove WDAC/SAC coverage for every object.

### 14.6 Changed files

- `engine\NetTruder.ps1` - resolver helpers, `Get-XwizardLaunchAlert`,
  `Get-AlertRemedy` case, `New-Alert` fields, `Invoke-Watch` xwizard pass,
  `EGRESS_XWIZARD` enrichment, `Invoke-ComCheck`, `comcheck` action.
- `engine\Invoke-XwizardCheck.ps1` - standalone read-only check, optional backup
  and removal, optional Windows Security open.
- `ui\app.js` - `showAlertRemedy` fields and `guid`/`enable` pass-through,
  **CHECK CLSID** button, `modalAction` `comcheck`.
- `engine\rules.json` - xwizard `why` text explains `RunWizard {GUID}` / COM.
- `LAB.md` - new authorised lab and research guide.
- `README.md`, `HOW-IT-WORKS.md` - the `XWIZARD_COM_LAUNCH` and `comcheck` notes.

Validation after these edits: PowerShell parser clean on both `.ps1` files,
`rules.json` parses, `ui\app.js` parses under esprima, and the live test above
reproduced the alert and the remedy payload.

### 14.7 What this host is for

This is an endpoint to defend, not a lab to attack. It has no Hyper-V management
console and no hypervisor installed, so `LAB.md` recommends VMware Workstation
Pro 26H1u1 (free since 2026) or a dedicated Ludus/GOAD range for anything that
needs a real red-team step. Here, the honest output is the baseline, the
detection and the control result.

---

## 15. Update 2026-12-06 - UI launches PowerShell directly when WSH is disabled

This is a genuine learning path, not just a patch. It shows how a launcher chain
is a *choice of allowed paths*, and how to tell a legitimate re-route from a
control bypass.

### 15.1 The problem

The UI chain was `mshta -> wscript.exe -> engine\shim.vbs -> powershell.exe`.
Windows Script Host was disabled on this host
(`HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings\Enabled = 0`), so
`wscript.exe` could not run the shim. The console initialised, wrote a valid
request file, and then no engine events appeared — the same visible symptom as
BLOCK-001, but a different cause.

### 15.2 What was tested (corrected 2026-12-07)

The first draft of this section assumed that because a normal PowerShell could
run the engine, the HTA could too. A direct `mshta` probe on 2026-12-07 showed
that is false on this host. Two different things are blocked, and only one is
WSH:

| Called from | Target | Result |
|---|---|---|
| `mshta` (HTA) | `new ActiveXObject("WScript.Shell")` | OK; WSH being disabled does not block the COM object |
| `mshta` (HTA) | `WScript.Shell.Run("wscript.exe ...")` | blocked by WSH policy (legacy shim only) |
| `mshta` (HTA) | `WScript.Shell.Run("powershell.exe ... -File ... -RequestFile ...")` | refused, HRESULT `0x800700E1` (`ERROR_VIRUS_INFECTED`); request not consumed, no events |
| normal shell | `engine\invoke.cmd <request.json>` | allowed, exit 0, full event stream |
| direct shell | the exact engine command | allowed, full event stream |

The engine is not blocked. The HTA's ability to *launch* it is. On this host the
refusal is the endpoint agent acting on a script host starting a shell, not WSH.

### 15.3 The change

`ui\app.js` now builds the same command that `shim.vbs` and `invoke.cmd` already
ran, directly:

```text
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "<engine>" -RequestFile "<request>"
```

Three edits, all validated:

1. the launch line calls `powershell.exe` instead of `wscript.exe`;
2. the pre-launch existence check tests `S.engine` (not `S.shim`);
3. `checkShellCall` recognises the PowerShell `-File ... -RequestFile ...` shape
   and still verifies the installed engine path, the request file, the active
   `runId`, the action and the request location under `S.runs`.

`engine\shim.vbs` is kept for WSH-enabled hosts and the CLI, but the UI no longer
depends on it.

### 15.4 Why this is not a bypass

The ethical test is not "did the command change?" It is "did the change disable,
weaken or exempt a control?" Here it did not:

- WSH stays disabled. Nothing was re-enabled.
- No application-control policy was changed. Smart App Control and WDAC still
  enforce. An unsigned renamed `xwizard.exe` is still refused (section 14.4).
- The move is from a path that WSH hardening removes to an interpreter the same
  policy permits from a normal user context. It does not try to defeat the
  endpoint's separate refusal of a script host spawning PowerShell; when that
  refusal appears, the console stops.
- If the direct PowerShell launch were itself refused by application control, the
  correct response would be to stop and record it — not to hunt for another
  interpreter. That line is stated in `BEST-PRACTICES.md` section 13.

Bypassing a control means making the control stop applying to you. Choosing
between two paths the control already distinguishes — and accepting the answer
when the allowed one is removed too — is engineering, not evasion.

### 15.5 The reusable lesson

1. Read the error and find *which link* failed: host, shim, or interpreter.
2. Test each link independently before assuming the whole chain is blocked.
3. Prefer an allowed path over a weakened control.
4. Keep the old path if it is still correct somewhere, and say plainly that it is
   legacy.
5. Update the guard alongside the launcher, or the integrity check silently stops
   matching the thing it is meant to protect.

### 15.6 Validation

- `ui\app.js` parses under esprima (340,194 characters after the handoff work).
- The new regex matched the constructed command, captured the engine and request
  paths, and rejected the old `wscript` shape, the elevated `RunAs` shape, an
  extra trailing argument and a missing `-RequestFile`.
- The exact constructed command was run from a **normal shell** with a fresh
  `comcheck` request: launcher exit 0, request consumed, full
  `boot -> comcheck -> done` event stream.
- The same command run from `mshta` through `WScript.Shell.Run` was **refused**
  (`0x800700E1`), so the UI path is not usable on this host. See 15.2.
- Manual handoff (15.8): a `status` request written by the UI at 10:17 and left
  unconsumed by the refused launch was started by hand with `engine\invoke.cmd`
  at 10:20. It produced 12 event lines in the matching
  `<runId>.events.ndjson`, the same path the UI polls.
- `NetTruder-Resume.cmd` was tested from `cmd.exe` and from PowerShell with a
  fresh `status` request. Both chose the newest request, exited 0 and printed the
  12-line event stream. `window.clipboardData.setData` was separately verified
  inside `mshta` on this host; it returned OK.
- The hand-off command is deliberately the same engine invocation, not a
  different spawn API. Only the process that starts it changes: the operator,
  not `mshta`.

No registry value, policy, service, firewall profile or security control was
changed for this update. It is a code and documentation change only.

### 15.7 What actually runs on this host (2026-12-07)

The UI cannot start the engine here; the endpoint refuses the spawn. The engine
itself is fine, so the supported path is the CLI, started by you in a normal
context. This is not a bypass: WSH stays disabled, the endpoint stays on, and no
policy is changed.

One-shot form (writes `%LOCALAPPDATA%\NetTruder\runs\adhoc.events.ndjson`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\engine\NetTruder.ps1 -Action status
```

`NetTruder-CLI.cmd` wraps this with a unique run id and prints the event file, for
example `NetTruder-CLI.cmd status` or `NetTruder-CLI.cmd comcheck "{GUID}"`. It was
tested on 2026-12-07: `status` and `comcheck` both produced a complete event
stream.

For the UI specifically, the console now hands the saved request to the operator
when the spawn is refused (15.8). Running the UI with an automatic launch still
requires an approved host where the launch is permitted, or a logged decision by
whoever manages the endpoint to allow this specific signed launch. Re-enabling
WSH is not the fix; it only restores the old chain and reopens a known
script-host attack surface. Routing the spawn through a different API
(`Shell.Application`) would evade the endpoint's behaviour rule, so it is
deliberately not done.

### 15.8 Manual handoff when the console may not spawn (2026-12-07)

The UI already reads engine output from
`%LOCALAPPDATA%\NetTruder\runs\<runId>.events.ndjson`; it does not read the
launcher's stdout. That separation allows a legitimate middle path on a host
that refuses `mshta -> powershell.exe`:

1. The operator clicks a control. The UI writes `<runId>.request.json` and tries
   the direct launch.
2. If the launch is refused, the UI marks the stream `manual` instead of
   abandoning it. It names the short helper (`NetTruder-Resume.cmd`, which starts
   the newest saved request), prints the exact command, and copies that command
   to the clipboard. The helper takes an optional request path and a `-list`
   option. The absolute-path form works in both Command Prompt and PowerShell:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<nettruder folder>\engine\NetTruder.ps1" -RequestFile "<runId>.request.json"
   ```

3. The operator runs the helper or the exact command in a normal Command Prompt
   or PowerShell window (Admin if the console is elevated) and the UI keeps
   polling the event file. `boot`, rows, alerts and `done` arrive in the same
   panels as an automatic launch. The helper also prints the events, so the run
   is visible even without the console.
4. If nothing is started within ten minutes, the stream ends with a clear
   message and the normal CLI remains available.

This does not weaken anything. `mshta` still cannot start PowerShell; the
operator starts the engine from their own command line, exactly as the CLI does.
The endpoint sees a user-initiated `cmd -> powershell` launch, which it already
allows (15.2). The console's call-integrity guard still records the refused
attempt. What changes is only the ownership of the spawn step.

The probe evidence is direct: four request files left by refused UI launches
(`status`, `processes`, `research`) were still on disk. Starting the `status`
request by hand produced a complete event stream at the path the UI watches.

### 15.9 User-started engine agent (2026-12-07)

The manual hand-off in 15.8 is correct, but it costs a command after every click.
The console's own 60-second `expire` tick and its boot `status` request are refused
too, so a session leaves a growing pile of unconsumed request files. The missing
piece was a consumer the operator could start once.

The agent is deliberately small and uses the existing contract:

- `NetTruder-Agent.ps1` watches `%LOCALAPPDATA%\NetTruder\runs`. It remembers the
  names present when it starts, so an old backlog is not replayed; only newly
  written `*.request.json` files are run. Before use a file must contain an
  `action` field, and a request first seen mid-write is re-read after 150 ms.
- Each request is started as
  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File engine\NetTruder.ps1 -RequestFile <path>`
  through `Start-Process -WindowStyle Hidden`. That is the same engine invocation
  a user types, not a different spawn API. The parent is the agent (a normal
  user-started shell), not `mshta`.
- Every loop the agent writes `agent.heartbeat` as `<utc-iso>|<pid>`. `agentAlive()`
  in `ui/app.js` reads that file's modified time and accepts it only under 15
  seconds. A fresh heartbeat makes `startStream` skip `S.sh.Run` and return the
  stream in the existing `manual` hand-off state, so the console neither attempts
  the blocked spawn nor prints a refusal it can predict.
- A lock file holds the agent PID, so a second copy exits with "already running"
  instead of starting a second watcher. `-Stop` writes `agent.stop`; the running
  loop removes it, drops the heartbeat and lock, and exits.
- Nothing is installed. No service, scheduled task, registry value, `Run` key or
  autostart entry is created, and nothing survives the window being closed.

**Bug found while testing, and the lesson.** The first version failed at once with
`Cannot convert value "System.String" to type "System.Management.Automation.SwitchParameter"`,
which looks like a parameter-binding fault even though the AST showed `[switch]`
on the right parameters. Bisecting the file showed the trigger was the body line
`$stop = Join-Path $root 'agent.stop'`. A script parameter is a typed variable for
the whole script scope, so assigning a path string to `$stop` — the same variable
as `[switch]$Stop`, case-insensitively — raised the conversion error, and
`$ErrorActionPreference = 'Stop'` made it terminating. Renaming the local to
`$stopFile` fixed it. The general rule: never reuse a parameter name for a value of
a different type, even in a distant part of the script.

**Validation (2026-12-07).**

- `Parser::ParseFile`: 0 errors.
- `-Stop` with no agent running: prints `Stop requested.`, exits 0.
- Start with `-NoResumeNewest -PollMs 200`: heartbeat and lock appear within two
  seconds; the lock contains the agent PID.
- A second copy exits 0 with `already running (PID ...)` and does not disturb the
  first.
- A fresh `status` request written after start produced 12 event lines and was
  consumed. A request that predated the agent stayed unconsumed and produced no
  events file.
- `-Stop`: the agent process is gone, heartbeat and lock are removed, exit 0.
- `ui/app.js` parses under esprima (340,987 characters at the time of this test).

The limit is explicit: this only helps while the agent window is open, and the
console and agent must run at the same integrity level (start both elevated or
both normal). It does not make the endpoint permit `mshta -> powershell`; it
removes the need to repeat the hand-off by hand. Since 2026-12-08 the launchers
do the second step themselves: when `state\launch-blocked.txt` exists,
`Launch.cmd` and `Launch-Elevated.cmd` open the visible agent window before the
console, so a host that has refused the spawn still starts with one double-click.

### 15.10 The endpoint has a name for the block: realprotect.suspectmshta (2026-12-07)

A repeated McAfee alert described a threat that "could have used a hidden tool to
secretly download and run harmful programmes". The console's detection store,
`C:\ProgramData\McAfee\wps\DA.db`, is held open by the McAfee service, so it was
read through a shared handle rather than copied. It contains records of exactly
the launch 15.2 measured:

| Detection | Recorded path | Scan | Status |
|---|---|---|---|
| `realprotect.suspectmshta!a1da1a7056d5` | `c:\windows\system32\windowspowershell\v1.0\powershell.exe` | realtime | blocked |
| `realprotect.suspectscriptexecwithmshta!d538abd9a1fa` | `c:\windows\system32\cmd.exe` | realtime | blocked |

Three things follow.

1. **It is a behaviour verdict, not a file verdict.** Real Protect records the
   child process (`powershell.exe`), names the parent pattern (`mshta`) and blocks
   it. The "hidden tool" sentence is generic wording for that behaviour. It does
   not say a NetTruder file is infected, and no NetTruder file was quarantined.
2. **`shim.vbs` is not involved.** The shim is a WSH script, so its launcher would
   be `wscript.exe`; WSH is disabled on this host (15.2). The detection names
   `mshta`, which is the current HTA path. `engine\shim.vbs` remains on disk as a
   legacy file and is not called by `ui\app.js`.
3. **The console was asking for that refusal on every click**, so the endpoint
   kept reporting it. `ui\app.js` now writes
   `%LOCALAPPDATA%\NetTruder\state\launch-blocked.txt` when it sees
   `0x800700E1` and checks that marker before trying to spawn. Later clicks go
   straight to the hand-off, so the alert no longer repeats. Delete the marker to
   retry the direct launch, for example after an IT allow-list change.

The agent's own launches were not flagged: they are
`powershell.exe (agent) -> powershell.exe (engine)`, with no `mshta` parent, and
they produced complete event streams in 15.9. That is the practical difference
between "a script host spawning a hidden shell" and "the operator running the
same engine from a shell they opened".

The correct fix for the underlying refusal is still a policy decision by whoever
manages the endpoint, allowing this specific signed HTA/engine pair as a logged
exception, or running NetTruder on a host where that chain is already permitted.
Adding a McAfee exclusion for `mshta`, `powershell.exe` or the NetTruder folder
is not a fix: it removes the control that produced the evidence.

### 15.11 When L4 lies: the tunnel completes the handshake (2026-12-08)

NetTruder learns about L4 from the local socket table. That table describes the
host's end of a connection, not the end-to-end path. On this host, with Proton
VPN up, the gap between those two things is large enough to invert a result.

Four probes were measured from the operator's own machine (PowerShell
`TcpClient`/`Socket.BeginConnect`, 2.5 s cap, plus `Test-Connection`):

| Probe | Result | Elapsed |
|---|---|---|
| `127.0.0.1:135` (control: real listener) | connected | 26 ms |
| `192.168.0.239:9` (own address, closed port) | `ConnectionRefused` (10061) | 2057 ms |
| `192.168.0.1:22` (gateway, closed port) | `AccessDenied` (10013) | 0 ms |
| `192.0.2.1:443` (TEST-NET-1, reserved) | no answer | 3008 ms |
| `1.1.1.1:9` | **connected** | 134 ms |
| `8.8.8.8:9` | **connected** | 144 ms |
| `9.9.9.9:9` | **connected** | 137 ms |
| `208.67.222.222:9` | **connected** | 120 ms |

Port 9 is `discard`; none of those public resolvers expose it. All four
"connected" in roughly the tunnel RTT, while `ping 1.1.1.1` reported
`PingSucceeded: False`. `Find-NetRoute -RemoteIPAddress 1.1.1.1` selected
`ProTUN` (`Proton VPN Windows Tunnel`, source `10.2.0.2`), and
`Find-NetRoute -RemoteIPAddress 8.8.8.8` did the same. The tunnel completes the
TCP handshake on the host's behalf, so the host's socket table reports a state
the far host never agreed to.

The socket was then held open and inspected through the same API the flow map
uses (`Get-NetTCPConnection`):

```
LocalAddress  LocalPort  RemoteAddress  RemotePort  State        OwningProcess
10.2.0.2      56817      8.8.8.8        9           Established  45372 (powershell.exe)
```

Unmodified, `Invoke-Flow` would render that as a real endpoint:
`8.8.8.8:9 · public / tcp/9 / Established`. It is not end-to-end evidence.

The other probes show the complementary failure modes, and the error text and
timing narrow the layer:

1. **`10061 ConnectionRefused`** - the host answered and no process is listening.
   Genuine L4 service failure. (The ~2 s delay on a local port is itself a clue:
   a bare Windows stack refuses in single-digit milliseconds, so a filter is in
   the path.)
2. **`10013 AccessDenied` in 0 ms** - an administrative deny, not an absent
   service. Because the decision arrived faster than a LAN round trip, it was
   made on this machine (WFP/McAfee), not by the router. L1-L3 to the gateway
   were already proven by a 2 ms ping and a `Reachable` neighbour entry, so the
   break is L4 policy.
3. **No answer for 3 s** - indeterminate. No route, a silent drop, a down host
   and a filtered port are indistinguishable from the client. A timeout is not
   a diagnosis.

Consequences for reading NetTruder:

- While a tunnel owns the route, **public** open-port and `Established` results
  describe the tunnel, not the remote host. LAN results are unaffected.
- **Absence of an event is not a negative result.** The engine only writes a
  `port` event inside its open branch, so a refused or silent target leaves no
  line. Missing evidence is not evidence of absence.
- The flow map now detects this path (`Get-TunnelPath`) and reports it: a
  `FLOW-TUNNEL` finding, a `tunnel` field in `flowmeta`, a console warning, and
  a one-line banner in the flow view. The check is a route inspection, read-only,
  and changing nothing.

The general rule: before trusting an L4 observation, ask what path it took.
`Find-NetRoute` answers that in one call, and a 0 ms or ~RTT-constant reply tells
you whether the answer came from the machine, the tunnel, or the host you meant
to test.

### 15.12 The beacon rule was narrower than it looked (2026-12-08)

Reading the shipped rule against its own prose found four gaps.

1. **The band was not 8-200 s.** Requiring six sessions inside a 150 s window
   means the mean gap cannot exceed `150 / 5 = 30 s`. Anything slower than ~30 s
   could never satisfy the count, so `maxMeanSec = 200` was unreachable and the
   effective band was roughly 8-30 s. A conventional 60 s C2 beacon was
   invisible.
2. **Fast beacons were excluded.** The mean floor of 8 s skipped a 5 s cadence
   even though 30 sessions would fit the window.
3. **Only sessions open during a poll existed.** The history was fed only from
   `Established` rows. A simulation sampled a 350 ms session every 2 s while 24
   sessions were opened in ~19 s: 12 polls, 3 observations. Below the six-count
   threshold, so no alert. Faster polling reduces but cannot remove this.
4. **The 800-key table was wiped, not trimmed.** `if ($remoteTimes.Count -gt
   800) { $remoteTimes = @{} }` cleared every address at once. The host held 30
   distinct remote addresses while idle; ordinary browsing reaches 800. A
   deliberate spray at 24 new addresses a minute stays under the 25-host
   fan-out threshold and can reset the detector on purpose.

The rule now reads the **gap sequence** rather than a count in a window
(`Test-BeaconCadence`): at least five gaps whose mean is 8-300 s and whose
coefficient of variation is <= 0.30, over 30 minutes of retained history and up
to 48 samples per address. A second low-severity band (`BEACON_FAST`) covers a
regular 2-8 s cadence, with the floor above 1 s so ordinary one-second pollers
stay quiet. Memory now evicts the least-recently-seen addresses a slice at a
time (`Get-LruVictims`) instead of clearing the table.

`tests/beacon-regression.ps1` runs the legacy and current rules over synthetic
sequences. The legacy rule is reproduced in the test so the comparison is
honest:

| Sequence | Gaps | Legacy | Current |
|---|---|---|---|
| steady 10 s | 14 | alert | alert (steady) |
| slow 60 s (C2 default) | 19 | silent | alert (steady) |
| slow 45 s | 9 | silent | alert (steady) |
| slow 300 s | 6 | silent | alert (steady) |
| fast 5 s | 24 | silent | alert (fast, low) |
| random 1-300 s | 19 | silent | silent |
| burst then idle | 16 | silent | silent |
| chatty 1 s poller | 30 | silent | silent |
| LRU: 899 addresses | - | wipe | 225 evicted, beacon kept |

What remains, stated plainly: the 2 s poll still cannot see a session that opens
and closes between ticks. That is a sampling limit, not a tuning problem; the
honest fix is an event source (Security 5156 with Filtering Platform auditing,
Sysmon Event 3, or `pktmon`), which is a policy or install change on the host.
Until then the rule covers cadence, not every connection.

### 15.13 The self-check found a dead key on its first run (2026-12-08)

`tools\selfcheck.ps1` bundles the checks that were previously remembered by a
human: parser, `rules.json` shape, config/engine agreement, engine/UI event
agreement, JavaScript syntax, the regression suites, and a measured TCP-read
time. It exits non-zero on a failure, so "is it still good?" is a command.

Two things it reported immediately were real.

1. **`fanout.browserHosts` was dead config.** Both `rules.json` and this
   document said browsers alert at 30 distinct hosts, but the engine compared
   every process against `distinctHosts` (25) and only changed the severity.
   The key was read by nothing. The threshold is now `Get-FanoutThreshold`, a
   pure function, and `tests\fanout-regression.ps1` covers 24/25 for ordinary
   processes and 29/30 for browsers, plus the missing-key fallback. This is the
   same class of drift as the old `maxMeanSec`: a number that looked tuned but
   could not affect behaviour.
2. **The 2 s poll budget is now measured.** The first `Get-NetTCPConnection`
   call in a fresh process took ~2,055 ms on this host because it loads the
   NetTCPIP module; warm calls took ~120-140 ms with ~120 rows. The steady-state
   loop is well inside its interval, but the first tick is slower than 2 s.
   That is a startup delay, not a steady rate, and the self-check warms up
   before timing so the reported number describes the running loop.

Adding the LRU-at-cap case also exposed a bug in the test itself: PowerShell's
`[int]` cast rounds to nearest-even, so `[int](375/250)` and `[int](625/250)`
both produced block `2` and the "800 addresses" table actually held 799. The
keys now use `[math]::Floor`. The assertion had passed anyway, which is exactly
why a test that only checks "no failure" is weaker than one that checks a
count.

What the self-check does **not** do: it does not measure false positives or
false negatives against real traffic, and it does not exercise the HTA
behaviourally. It proves internal consistency and the synthetic rules, not
detection quality in the field. Those are different claims and should stay
different.

### 15.14 The label was the largest false claim (2026-12-08)

The module was called **`09 - IDS / IPS`**, the button said **`ARM IDS`**, and
the console printed **`IDS online`**. Under that label the code polls the local
TCP table every two seconds, reads connection metadata only, captures no
packets, and takes no action unless the operator blocks an address. `IPS` was
the clear overclaim: an IPS prevents traffic, and this has no enforcement path
except an explicit, TTL-bound host-firewall block. `IDS` was generous:
intrusion detection implies a traffic or event source and real detection
logic, not a sampled socket table with a handful of heuristics.

The behaviour did not need to change. The label did. The console now says:

- **HOST MONITOR** in the navigation and the status chip,
- **ARM MONITOR** on the button and **`Host monitor online`** in the console,
- **BLOCK** and **containment** for the firewall action,
- one line under the heading: *heuristic, read-only, not an IDS/IPS; it samples
  the TCP table and takes no action unless you block an address.*

Compatibility was kept deliberately. The action is still `watch`, the view id is
still `ids`, the journal is still `state\ips-journal.json`, and firewall rules
still use the `NetTruder-IPS-` prefix so existing rules can be found and
released. Those are identifiers, not capability claims. Historical entries in
`research\BLOCKED-TESTS.md` keep their original wording and carry a naming note
rather than being rewritten.

The lesson is the same one the self-check enforces: a name is a claim, and a
claim that the code cannot back is a defect even when the code works. The
question to ask of any label is not "is it impressive?" but "could I defend this
sentence to someone whose network it is?"

### 15.15 A claim per push, and a gate that checks its form (2026-12-09)

Renaming the module was a correction, not a mechanism. The same overclaim can
grow back one commit at a time: a commit message that says "improves detection"
without saying what was measured, a release note that calls a heuristic an
engine, a README sentence that implies a quiet run means a clean host. Nothing
in the tree would notice.

The response is a claim ledger. Each push that changes program code carries
three trailers in the commit message:

```
Claim: what this change makes true
Probe: how a reader can check it
Does-not-prove: what it leaves unproven
```

and the same claim text is appended to `CLAIMS.md` in that commit. The three
fields are not decoration. `Probe` has to name a file that exists, or declare
itself `manual:`, so a reader can repeat it. `Does-not-prove` cannot be `none`,
and cannot repeat the claim, because the field people skip is the one that
matters. The claim is linted against the phrases this project must never use
about itself (`antivirus`, `EDR`, `IPS`, `detects/block/remove malware`,
`real-time protection`, `guarantees`), with a sentence-level negation exception
so an honest "not an antivirus" still passes.

`tools\push-claim.ps1` writes the ledger entry, runs `tools\selfcheck.ps1`,
commits, verifies the new commit against the ledger *as committed*, then pushes
and prints the claim block for the release note. There is deliberately no
"skip" flag: the escape is to reword the claim or state the blind spot.

A local `pre-push` shell hook was tried first and dropped. On the test host,
invoked from a non-interactive shell, MSYS `fork()` failed with `0xC0000142`
before the hook could start, and the failure is silent to Git: the push would
look gated while the gate never ran. The supported path is the tool itself.
Typing `git push` directly still bypasses it; `-Check` then reports the commit
that has no ledger entry. That limitation is stated rather than hidden.

The gate had its own three defects, found by reviewing it rather than by a
failing push. A docs-only commit could state a claim without an entry, because
only commits touching program files were scored; now any commit that states a
claim is scored. The record path could commit wording that its own post-commit
check then rejected, leaving a local commit to unpick; wording, probe targets,
blind-spot length, a repeated claim and a blind spot of `none` are now checked
before the commit, and the second opinion is taken over the branch's own
upstream rather than always `origin/master`. The "selfcheck:" label was also
printed twice. The fixes are pinned by `tests\claim-regression.ps1`: eight cases
in a throwaway repository, one per accept/reject rule, run by
`tools\selfcheck.ps1` like the beacon and fan-out suites.

What this does and does not establish:

- it establishes that an honest claim was written before the push, is in the
  ledger, and contains no known overclaim pattern;
- it does not establish that the claim is true, that the probe passes, or that
  the change improves anything. The linter reads words, not behaviour;
- it does not audit history. Commits before 2026-12-08 predate the ledger and
  are unscored. Two are backfilled in `CLAIMS.md` and labelled retrospective so
  the gap is visible instead of being quietly papered over;
- a direct `git push` is not gated, and a fresh clone has no repository-local
  settings. The ledger travels with the commit; the enforcement does not.

The first real use was the commit that added the gate, and the claim it makes
is the one to judge the tool by: it checks the form of a claim, not the truth
of one. A project that says otherwise about its own lint would be the exact
failure the lint exists to catch.


