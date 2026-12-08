# NetTruder - How It Works

This document explains what NetTruder does, module by module from `01 SWEEP` to
`17 CLAIM CHECK`, and how the pieces fit together. `README.md` is the launch and
quick-reference guide; `BEST-PRACTICES.md` is the operator guide. This document
is the architecture and behaviour reference.

NetTruder is a defensive Windows evidence console with a read-only browser
extension. It makes local state visible: hosts, connections, processes, source
code, control settings, alert state and telemetry. It does not make an attack
possible, and it does not trade away an existing protection to keep working.

---

## 1. The trust model in one page

Five rules govern every module.

1. **Read-only by default.** Scanning, inventory, flow maps, web checks, source
   review and telemetry readouts do not change the host. Actions that do change
   state are opt-in and named.
2. **Never weaken a control.** NetTruder does not disable or reconfigure
   Defender, firewall profiles, Windows Update, services, drivers, scheduled
   tasks, WSH, AppLocker, WDAC, ASR or logging. It never offers a button that
   turns a protection off.
3. **A block is a result.** If an endpoint product, policy or guardrail refuses
   an action, NetTruder records the product, signal, message and context, then
   stops. It does not retry, re-enable, whitelist, obfuscate or bypass.
4. **Honest labels.** Missing visibility is `NOT EVALUATED` or `NOT RECORDED`,
   never a clean result. A static source hit is `STATIC LEAD / NOT RUNTIME
   VERIFIED`, never proof of exploitability. A blocked test is positive control
   evidence, never a coverage pass.
5. **State plus remediation.** Findings and popup alerts show what was observed
   and what to do next. Suggestions are copyable commands, native Windows UI or
   an elevated shell handoff for review. NetTruder does not auto-run a fix.

### What is opt-in

| Capability | Default | Boundary |
|---|---|---|
| Sweep, inventory, read-only views | On demand | Private targets only in the UI; `-AllowPublic` is CLI-only and never set by the console |
| Host monitor | Off | `ARM MONITOR` polls the local TCP table; no packets captured |
| Temporary firewall block | Off | Explicit `BLOCK`; 10-minute default TTL; destination and count guards; `RELEASE ALL` removes NetTruder rules only |
| Local shell | On demand | `cmd.exe /d /s /c`, 900-second cap, every command line audit-logged |
| Process termination | Off | Confirmation dialog, audit entry and a refusal list for core processes |
| Code Audit raw write | Off | Three confirmations, path guard, backup before save; resets every audit and restart |
| Data purge | Preview only | Deletes only with `-Yes -AckRisk`, only NetTruder-owned files, never personal files |
| Browser history enrichment | Off | Explicit per-run checkbox, read-only databases, bounded A-record lookups |
| Marker probes | Off | Confirmation dialog; four inert scripts write one line each and exit |
| Live network mode | Off | `LIVE 30s` toggles to `LIVE ON`; manual `RUN INVENTORY` stops live mode |

---

## 2. Architecture and message flow

### Components

| Component | Role |
|---|---|
| `Launch.cmd`, `Launch-Elevated.cmd` | Start the console as a standard user or through a UAC prompt. The window badge reads `USER` or `ADMIN`. |
| `NetTruder.hta` | The UI shell. Authored for IE11 document mode 11 and ES5 JScript: no CSS variables, grid, `:is()` or `:where()`. |
| `ui/app.js`, `ui/style.css` | Console logic, event dispatch, views and modals. |
| `engine/shim.vbs` | Legacy WSH shim. Kept for WSH-enabled hosts and the documented CLI path; the UI no longer routes through it. |
| `engine/invoke.cmd` | Command-line launcher that starts the same worker with a request file. |
| `NetTruder-CLI.cmd` | Friendly CLI launcher. Runs the engine in a normal user context with a unique run id, without `mshta` or WSH. |
| `NetTruder-Resume.cmd` | Starts the newest request the console saved (or a named one) and prints its events. Used for the manual hand-off. |
| `NetTruder-Agent.ps1`, `NetTruder-Agent.cmd` | Operator-started request watcher. Runs each new request the console writes and refreshes a heartbeat the console checks. Not a service; runs only while its window is open. |
| `engine/NetTruder.ps1` | The engine. Reads a request, performs one action, writes events to an NDJSON file. |
| `engine/rules.json` | Listener, remote-port and admin-tool egress rules used by the host monitor. |
| `research/` | Defensive catalogs, reports, the source-only HEVD study lab and its helper. |
| `browser-extension/` | Read-only MV3 browser extension. No network code and no automatic bridge. |
| `%LOCALAPPDATA%\NetTruder\` | Runtime data: request files, event streams, stop files, state, audit and lab reports. |

### The UI path

1. The operator clicks a control in the HTA. `ui/app.js` writes a small JSON
   request file under `%LOCALAPPDATA%\NetTruder\runs\<id>.request.json`.
   Keeping arguments in a file avoids cmd quoting problems for target lists and
   terminal commands, and keeps the launcher command line short and constant.
2. The HTA starts one hidden PowerShell worker directly:
   `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File NetTruder.ps1 -RequestFile <file>`.
   It calls `powershell.exe` through `WScript.Shell`, which still works inside
   the HTA even when Windows Script Host is disabled. The earlier chain routed
   through `engine\shim.vbs`, but WSH being disabled blocks `wscript.exe`; so the
   UI uses the direct PowerShell launch. Whether the endpoint permits that spawn
   is a host decision. If it refuses, the console names the short helper
   (`NetTruder-Resume.cmd`), copies the exact engine command, and keeps polling
   the events file, so the operator can start the saved request in a normal
   window and the UI still displays the result. A refusal with `0x800700E1` is
   recorded in `state\launch-blocked.txt`, so later clicks go straight to the
   hand-off instead of tripping the same endpoint rule again. If the operator
   starts `NetTruder-Agent.cmd` once, the console sees its heartbeat and queues
   each request for the agent instead of attempting the refused spawn. On such a
   host `Launch.cmd` starts that visible agent window first, so the operator does
   not have to remember a second file.
   `shim.vbs` remains for WSH-enabled hosts and the CLI. The hidden window and
   per-process execution-policy flag are launch characteristics, not
   machine-wide changes. Disabling WSH or blocking `mshta` is sound host
   hardening and will also stop this chain; that is a valid control result, not
   a reason to weaken the host. See `BEST-PRACTICES.md` section 15.
3. The engine reads the request, deletes the request file, and performs one
   action. It writes ASCII-escaped NDJSON events to
   `%LOCALAPPDATA%\NetTruder\runs\<id>.events.ndjson`: one JSON object per line.
4. The HTA polls that file and dispatches on the `k` field, for example `host`,
   `port`, `alert`, `finding`, `done`. Every emitted kind has a handler; the
   validation harness checks this coverage.
5. `ABORT` or `STOP` writes `<id>.stop`. The engine checks it at safe boundaries
   and ends the run. Expiry of temporary blocks is also checked at engine start,
   on every status call and on a 60-second UI timer, so a crashed console cannot
   leave a permanent block behind.
6. State changes that must outlive a run go to `state\` (block journal, onboarding
   answers, triage decisions). A dated NDJSON file under `audit\` records monitor
   start/stop, alerts, blocks, releases, expiries, scan summaries, posture
   probes, process inventories, terminations, coverage inventories and every
   terminal command line.

### The engine agent

`NetTruder-Agent.ps1` exists for one host situation: the endpoint refuses
`mshta -> powershell.exe`, so the console cannot start its own worker. The agent
is a normal shell the operator starts, and it inherits the request-file contract:

1. The console writes `<id>.request.json`, then asks whether the agent is alive.
   Alive means `%LOCALAPPDATA%\NetTruder\agent.heartbeat` is under 15 seconds old.
2. If it is alive, the console puts the stream in the existing hand-off state
   (the one it uses when it prints the command) and waits, instead of attempting
   the spawn it knows will be refused.
3. The agent notices the new request, starts
   `powershell.exe -File engine\NetTruder.ps1 -RequestFile <id>.request.json`
   hidden, and keeps watching. The console reads the resulting NDJSON as usual.
4. On exit the agent removes its heartbeat and lock file. A second copy exits
   with "already running". `-Stop` writes a stop flag the running agent checks.

The agent holds requests already on disk when it starts, so a stale backlog is
not replayed. Only each newly written request is run, plus (unless
`-NoResumeNewest`) the newest existing one if it is under `-MaxAgeMinutes` old.

It is not a spawn API workaround: the process tree is `explorer/cmd ->
powershell.exe (agent) -> powershell.exe (engine)`, all started by the operator.
No registry key, service, scheduled task or autostart entry is created. See
`RESEARCH.md` 15.9 for the evidence and the one bug found while building it.

### If the launch chain is blocked

Windows Script Host may be disabled, `.hta` may be blocked or unassociated, or a
product may refuse the `mshta -> powershell.exe` chain. The console says so and
does not pretend the engine started. It keeps the request file and offers the
resume helper (`NetTruder-Resume.cmd`, which starts the newest saved request) and
the exact engine command. Run either in a normal Command Prompt or PowerShell
window and the console shows the run, because it reads events from the NDJSON
file rather than from the launch. That is a valid control result. The
operator records the exact message, product and event ID. NetTruder does not
re-enable WSH, change `.hta` associations or add an exclusion to get a window
open.

### The CLI path

The engine works without the UI. Easiest is `NetTruder-CLI.cmd <action> [value]`,
which runs the engine in your normal user context, prints the events and does not
touch WSH or `mshta`. To start a request the console already saved, use
`NetTruder-Resume.cmd` (newest), `NetTruder-Resume.cmd -list`, or
`NetTruder-Resume.cmd "path\to\request.json"`. You can also write a request file and call
`engine\invoke.cmd request.json`, or call `NetTruder.ps1` directly with
parameters such as `-Action status`, `-Action scan -Targets 192.168.1.0/24`,
`-Action codeaudit -Path <folder>`, `-Action codeaudit -Path <folder>
-DeepReview -Description "<program description>"`, `-Action research`,
`-Action webscan -Url <loopback URL>`, `-Action pslog`,
`-Action claimcheck -ClaimText <text>` or `-Action datapurge`. The action list is in
`README.md`. The event stream can be read with `Get-Content ... |
ConvertFrom-Json`, and a run can be stopped by creating its `.stop` file. The
CLI is how the engine is validated without relying on a WSH-launched window.

---

## 3. How defensive review and suggestions work

### The review shape

Every finding, control row, popup alert and modal follows the same shape:

- **State:** what was observed, including `YES`, `NO`, `N/E`, `ON`, `OFF`,
  `UNREADABLE`, `NOT EVALUATED` or `NOT RECORDED` where appropriate.
- **Source of truth:** the API, registry key, log channel, file or event that
  produced the state. Research rows include a `BASIS` line with the exact
  policy readings behind the label.
- **Meaning:** why the state matters, in plain language.
- **Remediation:** what to review or enable, with copyable text where useful.
- **Limit:** what the observation cannot prove.

This is why a silent host is not reported as missing headers, an unreadable log
is not reported as disabled logging, and a regex hit in source is not reported
as a proven bug.

### The suggestion shape

Suggestions are guidance, not automation:

- A **REMEDY** modal shows observed detail and review steps.
- **Copy** puts a command or script on the clipboard for the operator to read.
- **Elevated shell** copies a command for pasting into an administrator shell;
  it does not run it.
- **OPEN** or native-UI buttons launch the relevant Windows tool, such as
  `wf.msc`, Security, Remote settings or BitLocker. NetTruder does not apply the
  change.
- A control that is safer when off is labelled `safer when off`. The modal still
  explains review steps and never turns it off.

Rows about FIDO2 / WebAuthn, Continuous Access Evaluation and Conditional
Access device compliance stay `NOT EVALUATED` unless verified in identity
telemetry. Page-level browser data cannot prove an identity-plane control.

### Blocked actions

If a control blocks a test, the block is recorded with the product, signal and
exact message, and the action stops. Blocks are stored in the endpoint block
register and in `research/BLOCKED-TESTS.md`. No bypass, retry, token capture,
header change, IP change or User-Agent change is attempted.

---

## 4. Module reference

### 01 - SWEEP

Host and service discovery on a network you are authorised to test. Targets can
be `192.168.1.0/24`, a range, a start-end pair, a single IP or a hostname.
`LOCAL SUBNET` and `GATEWAY` fill from the host. Port profiles are `common`
(28 ports), `web`, `remote`, `db` and `mail`; timeout controls connect and ICMP
patience.

Each live host becomes one row with MAC from the ARP/neighbour table, reverse
name, latency, labelled open ports and a rolled-up risk level. A detail strip
opens on click. `ABORT` writes the run's stop file and the engine stops at the
next host boundary.

Guards: sweeps are capped at `/22` (512 hosts), and non-private addresses are
dropped unless the engine is called with `-AllowPublic`. The UI never sets that
flag.

### 02 - PROCESS FLOW

A read-only n8n-style graph of the process tree and TCP flows. Boxes are
processes and remote endpoints; lines are parent links and connections. Filter
by pid, process or path and click a box for its command line. Data comes from
the process and live TCP tables; nothing is started, changed or ended here.
`FINDINGS` flags unusual parent/child shapes and many concurrent flows as
triage context, never as proof of compromise.

The socket table describes this host's end of a connection, not the end-to-end
path. When a VPN or proxy adapter owns the route to public addresses, the
tunnel can complete a TCP handshake on the host's behalf, so an open port or an
`ESTABLISHED` state may describe the tunnel rather than the remote host. The
flow run checks the route (`Get-TunnelPath`) and, when it finds one, reports a
`FLOW-TUNNEL` finding, a console warning and a banner above the graph. It is an
accuracy note, not a finding of compromise, and it changes nothing on the host.

### 03 - WEB RISK

A passive web posture check using GET and OPTIONS only: response headers, TLS,
cookies, forms, HTML comments and unauthenticated exposure paths. No fuzzing,
exploitation, auth bypass or payload. Loopback and private URLs are the normal
targets; a public host needs `ALLOW PUBLIC HOST` in the UI or `-AllowPublic` on
the CLI.

OWASP ZAP commands are shown as copyable recipes; NetTruder never launches ZAP.
The site data-flow graph grows from the observed response, and target cards
expose masked metadata or inline bodies without following links or executing
scripts. Findings carry an OWASP/CWE reference and a fix.

An unreachable target emits only `NT-WEB-000`, grade `n/a`, `answered=False`.
Missing headers on a target that did not answer become `NOT EVALUATED`, not
findings. A silent host is neither clean nor dirty.

`EXTENSION REPORT IMPORT` is a manual paste area. It parses the redacted report
from the extension in memory only, rejects secret-like text without displaying
it, writes no file and calls no network. Identity controls added to the report
remain `NOT EVALUATED`.

### 04 - CODE AUDIT

Static review of a local source folder. Files are read as text and never
executed. Findings carry a rule ID, severity, location, risk explanation, CWE
or OWASP reference and a fix. Secret-like values in findings are masked by
default.

The toolbar filters by severity or text, sorts by severity/file/rule/line,
exports a text report and opens the selected file in an external editor. The
file inspector shows line-numbered masked source, coloured hit rows, gutter
markers, GO LINE, hit tabs, per-file severity counts and a function index.
Copy actions are review-only handoff tools.

**Deep Review** is an optional deterministic text layer inside the same module.
`DEEP REVIEW ON`, or a nonblank description, asks the engine to derive a program
description (supplied text first, then `README.md`, `README.txt`, `DESCRIPTION`,
`package.json`, `pyproject.toml` or `setup.py`) and explain each nonblank line.
The engine emits `codedeepmeta` before `codemeta`, then `codefile`,
`codefinding`, one `codeline` per review row and `done`. Each review row carries
`path`, `line`, masked `text`, `role`, `explanation`, `risk`, `comment`, `claim`,
`claimNote`, `damage`, `avoid` and a fixed
`STATIC TEXT REVIEW / NOT RUNTIME VERIFIED` state.

The line guide in the file inspector shows the selected line's masked text,
role, explanation, comment check, possible damage and how to avoid it, with a
jump index for the rest of the file. A comment that claims `read-only`, `safe`,
`no network` or similar on a medium/high textual-risk line is marked
`POSSIBLE CLAIM MISMATCH`; that is a request to trace the data flow, not a
finding of wrongdoing. The heuristics are not an LLM, compiler or runtime test.
They can miss generated code, indirect data flow and inline comments. Deep
Review never executes source, installs a dependency or opens a network
connection. It is bounded to 800 lines per file and 4,000 review rows per run.
The clickable file list is capped at 120 and, in Deep Review, ordered by
findings plus review rows so review-only files stay navigable when they fit.
With Deep Review off, the original static audit path still runs, including the
three call-integrity rules, but no `codedeepmeta` or `codeline` rows are emitted.

**Call integrity** is split across the same static and runtime surfaces. Three
static rules look for in-process interception: `NT-CODE-029` for a function or
object assigned over an existing property, `NT-CODE-030` for `__proto__` and
shared-prototype writes, and `NT-CODE-031` for a string passed to a timer. Deep
Review gives those lines a high-risk role and adds a principle: verify the object
and the arguments, not just the method name. These are textual leads; they cannot
prove a call was tampered with.

The runtime guard is the deliberate version of the same technique. At startup
`installShellGuard()` saves the real `WScript.Shell` object in a closure, then
replaces `S.sh` with a plain object that has the same `Run` and
`ExpandEnvironmentStrings` methods. JavaScript looks those methods up at call
time, so every shell call passes through the wrapper. For an engine launch the
wrapper requires the exact `powershell -File <engine> -RequestFile <request>`
shape, the installed engine path, an existing request file, and a matching
action and `runId` for the active run. It reads those facts from the request
file written before the launch, so changing the command string, request path or
run id is caught by an independent artifact. A mismatch is blocked with a console reason, counted and logged; the
request is not retried, and the host's own refusal is recorded rather than
bypassed. Editor, explorer and elevated-shell calls are allowed as known shapes;
unknown shapes are allowed with a warning so the guard does not break tooling.
Every call is available in the report's `CALL INTEGRITY // RUNTIME SHELL GUARD`
section with the command masked.

The honest limit is stated in the UI and the docs: the guard is drift and
tamper detection at the call site, not a sandbox. Script already running in the
HTA could rewrite the wrapper, forge the log, or keep its own shell reference.
The wrapper keeps `realSh` private and never exposes it on `S`, but an
in-process attacker with full script control still wins. A persistent note under
the Deep Review toolbar keeps a short version of this visible inside Code Audit,
and the toolbar button **CALL INTEGRITY** opens the full explanation: the
mechanism, explicit **WHY IT IS POWERFUL** and **WHY IT IS DANGEROUS** sections,
the three refusing layers (JavaScript, the COM object and Windows), and an
in-memory demo with a plain object. The demo starts no process and writes no
file.

**Linux execution context** is the next read-only layer in the same module.
Rules `NT-CODE-032`..`040` scan shell scripts, systemd units, Dockerfiles and
similar text for download-to-shell pipes, world-writable modes, disabled SSH
host checks, weakened container isolation, eval on external input, passwordless
sudo, unpinned base images, root starters and credential-path permission
changes. Deep Review gives those lines execution-context roles. The **LINUX
GUIDE** button explains the model. No command is run, no container is opened, and
no file mode is changed.

**PROGRAMMING BASICS** is a separate Code Audit guide for reading unfamiliar
source. It walks through parse, call stack, scope, types, errors, modules,
concurrency and data flow, then maps each one to the reviewer's central question:
which value reached which sink, and what control sat on the path. It is a reading
method, not a language course. It executes, compiles, installs and connects to
nothing, and it states that a static review cannot prove a program safe.

**WORKED EXAMPLE** applies that method to one real finding. It reads the
`NT-CODE-036` match at `setup.sh:5` (`eval "$(cat /tmp/input)"`) from a synthetic
fixture and walks the line: the source-to-sink path, the eight reading questions,
what the rule proves and what it does not, a six-question confirmation checklist,
a fixed `case` action-table rewrite, and the re-audit step. The fixture is
labelled as synthetic and the result as a static lead. The walkthrough reads no
file, runs no shell and cannot confirm runtime reachability; it is reasoning over
text the engine already returned.

`WRITE MODE OFF` is the default and resets on every audit and restart. Turning
it on requires confirmation; fetching raw source requires another confirmation;
SAVE requires a third. Saves pass a path guard, preserve encoding and line
endings, and back up the original under `%LOCALAPPDATA%\NetTruder\state\code-edits\`.
Raw content for an edit session lives in that run's event file, so that run
should be treated as sensitive. No fix is applied automatically.

The HEVD area adds `HEVD SOURCE` (read-only scan), `HEVD REVIEW` (layered
beginner and advanced explanation), `HEVD GUIDE` (safety boundary), `INT WRAP`
(wrapped arithmetic explainer) and `SEND TO RESEARCH` (masked findings into the
research view). See section 6.

### 05 - THREATS

A read-only socket, DNS and listener investigation. It groups live peers,
flows, listening ports and DNS-cache hints for triage. No connection is opened
and no remote host is probed from this view. `TASK MANAGER` and `FIREWALL` open
built-in Windows tools for follow-up; NetTruder does not change a rule.

### 06 - TRIAGE

A local alert board built from an exported JSON or NDJSON alert file. Alerts
are normalised, deduplicated and prioritised, then routed to the relevant
research view for context. Acknowledge, suppress, resolve and reopen decisions
are stored only in `state\triage-decisions.json`. Nothing is pushed upstream
and the source alert system is never changed.

### 07 - EXPOSURE

The endpoint block evidence and control-success register. It records what an
endpoint product blocked, the product and signal, and what could not be
evaluated. A block is a positive defensive result, never a coverage pass and
never an upgrade of a research gap. NetTruder never re-runs a blocked action or
attempts a bypass.

### 08 - DATA

Read-only classification plus an opt-in cleanup. `DATA CHECK` classifies files
under the NetTruder data root and reports secret/PII pattern hits and retention
findings. `PURGE OLD DATA` is a preview by default; it needs both `-Yes` and
`-AckRisk` and is limited to NetTruder-owned runs, snapshots and optionally old
audit files. Personal files are never in scope.

### 09 - HOST MONITOR

`ARM MONITOR` starts a read-only host monitor that polls the local TCP table every two
seconds. It raises alerts for high-risk listeners, established sessions to
flagged ports, beacon-like cadence, fan-out and admin-tool egress. Beacon and
fan-out findings are triage context, not proof of C2; browsers have a higher
fan-out threshold because CDN traffic is expected. Beacon cadence is measured
from the gap sequence over 30 minutes, not from a fixed count in a short window,
so slow and fast regular cadences are both visible; the fast band is low
severity because chatty pollers exist. Admin-tool egress rules are
process-keyed and, when they fire, the engine reads the live command line so the
operator sees context rather than only a socket.

It is not an IDS or IPS: it reads connection metadata, does not capture packets,
and takes no action unless you explicitly block an address.

`xwizard.exe` gets a second, object-aware pass. The host is signed Microsoft
code, so the engine does not alert on the name alone. When a new `xwizard`
process appears it reads the `RunWizard {GUID}` argument, resolves the CLSID
under `HKCU` and `HKLM` (including the WOW64 view) through
`InprocServer32`/`LocalServer32`, and reports the registered image, its
Authenticode status and signer, and the hive. That is `XWIZARD_COM_LAUNCH`.
An egress alert for the same process is enriched with the same detail. The remedy
card resolves the key and offers a copyable read-only script; **CHECK CLSID** runs
the same resolution as the `comcheck` action, and the standalone
`engine\Invoke-XwizardCheck.ps1` does it outside the UI. A valid signature proves
integrity and publisher, not approval, so the tunable unit is `(CLSID, signer)`,
never the signed host name.

Alerts deduplicate on rule, address and process with cooldowns. Each alert can
open a remediation modal, create a temporary block, jump to the owning process,
kill the owning process with confirmation, or open Task Manager. High, medium
and low alerts also appear as dismissible toasts with the same evidence-led
actions. The modal never offers to disable a control.

The REMEDY modal leads with a four-part evidence panel: **WHAT IT IS** says the
row is a local rule match on connection metadata; **WHAT IT SUGGESTS** repeats
the matched condition and the process/peer/time to read together; **WHAT IT
CANNOT PROVE** says an alert is not compromise, no payload or intent is shown,
false positives are possible, and the monitor only saw traffic while armed;
**WHAT TO COLLECT NEXT** asks for the binary and parent, peers and ports, the
same peer in other logs, and preserved evidence. A missing alert is not proof of
absence, and auto-block is containment, not a verdict.

`BLOCK` creates a temporary pair of firewall rules only. `RELEASE ALL` removes
every NetTruder rule; other firewall rules are untouched. `DISARM` stops the
monitor. `AUTO-BLOCK HIGH` is off by default and, when enabled, blocks only
high-severity public peers for 10 minutes.

Blocking refuses local machine, gateway, DNS servers, loopback, multicast,
broadcast, reserved and `0.x` addresses, private peers without explicit
confirmation, and more than 30 simultaneous blocks. TTL is clamped to 1-240
minutes.

### 10 - TERMINAL

A real local shell. Every command runs as `cmd.exe /d /s /c` in the user
context, with the visible working directory passed to the engine. Built-ins
handle `cls`, `help` and `cd`; convenience buttons run common read-only Windows
diagnostics such as `ipconfig /all`, `arp -a`, `netstat -ano`, `tasklist`,
`route print`, `whoami /all`, `systeminfo` and share listings.

`KILL` terminates the running command tree; commands have a 900-second cap and
every command line is audit-logged before it runs. `WRAP`, `FOLLOW`, `PAUSE`,
`COMPACT` and `CLEAR` control rendering only, not execution. The terminal is
local only: no remote shell and no inbound listener. Each command runs in its
own `cmd.exe`, so environment changes do not persist; `cd` does because the
console tracks it.

### 11 - POSTURE

Read-only local checks: Defender real-time status and signature age, firewall
profiles, SMBv1, RDP inbound setting, BitLocker on the OS volume, Windows Update
service state, high-risk services on all interfaces and active NetTruder
blocks. It reports, it does not remediate. A stopped `wuauserv` is `info`
because the service is demand-started by design.

Where a check has a matching Windows tool, the row opens that UI only:
Security, firewall, optional features, Remote settings, BitLocker, Update or
Processes. NetTruder does not apply the change.

**IDENTITY INVENTORY** runs engine action `identity` in the same read-only view.
It reads `Win32_Service`, `Get-ScheduledTask`, the `HKLM`/`HKCU` `Run` and
`RunOnce` keys, and `root\subscription` event filters. The output is capped at
200 rows with per-source budgets (80 services, 60 tasks, 30 Run-key values, 30
WMI filters), so a host with many services still shows tasks and autostarts. A
source that cannot be read logs a warning and the other sources continue. The
rows carry kind, name, account, action/path/detail, source and severity; the
summary is written to the audit log.

This is a census, not a detection. It reads no file signature, task XML,
registry ACL, WMI consumer/binding or event history and changes no service,
task, registry value or WMI subscription. A WMI event filter only selects
events; a consumer binding is what acts. Presence means an entry exists, not
that it is malicious or that it ever ran.

### 12 - PROCESSES

A Task Manager-style, read-only inventory: PID, name, owner, CPU percentage,
working set, listening ports, parent PID, executable path and command line. CPU
is measured from two samples 600 ms apart. `LISTENING` sorts listeners first,
`REFRESH` takes a new snapshot, `FILTER` matches several fields, and native
buttons open Task Manager, Resource Monitor, Services and the firewall.

`KILL` requires confirmation and an audit entry. PID 4 and below, the engine's
own process and core system processes such as `smss`, `csrss`, `wininit`,
`winlogon`, `services`, `lsass`, `svchost`, `MsMpEng` and
`SecurityHealthService` are refused. `LOCATE` opens Explorer with the executable
selected. This is containment for a suspicious user-mode process, not a system
management tool.

### 13 - AUDIT

One NDJSON file per day under `%LOCALAPPDATA%\NetTruder\audit`. The view lists
files, loads the newest 1,500 entries newest-first and can open the folder.
Logged events include monitor start/stop, alerts, blocks, releases, expiries,
scan summaries, posture probes, identity inventories, process inventories,
terminations, coverage inventories and terminal command lines. This is a local
accountability record, not telemetry forwarding.

### 14 - RESEARCH

The coverage lab. It loads four catalogs: Windows LOLBAS, Windows worm-like
propagation, Linux/Unix GTFOBins and HEVD source-study entries. Platform and
group filters keep Windows separate from Linux/Unix and source study separate
from host binaries.

Presence is tri-state: `YES`, `NO` or `N/E`. A Linux entry whose WSL filesystem
is unreadable is `N/E`, never a clean result; NetTruder does not execute a Linux
binary to check it. Gap labels include `OK`, `CONTENT GAP`, `NETWORK GAP`,
`LINUX GAP`, `BLIND` and `NOT EVALUATED`, and each row carries a `BASIS` line
with the readings behind it.

`CONTROL PLANE` inventories command-line auditing, Sysmon, script block
logging, module logging, transcription, AMSI, AppLocker, WDAC, ASR and WSH
state. Every row opens the same remediation modal as a finding. `FINDINGS`
ranks gaps and adds proof cards for 4688, Sysmon 1 and 4104. Clicking a row
opens a four-step event chain: stage, technique, process path, what happens,
which log records it, and a detection sample, plus detection text, ASR
guidance, network ports, observed blocks and remediation.

`RUN INVENTORY` is read-only. `MARKER PROBES` additionally runs four inert
scripts after confirmation; each writes one line to `markers.log` and exits.
Proof counts only events that name one of the four probe hosts or contain the
marker token, so NetTruder's own PowerShell activity or an unrelated 4104 cannot
flip a verdict. The elevation card separates token elevation, Administrators
group membership and Security log readability, including integrity level, UAC
elevation type and `SeSecurityPrivilege`; a filtered token is not misreported as
a log failure or a clean result.

`BLOCKS` opens the observed-block register. `REPORTS` opens the JSON and
Markdown lab reports. The view never changes a security setting.

### 15 - NETWORK

A read-only inventory of traffic to and from this host, split into four boxes:
`NETWORK GRAPH`, `BROWSER NETWORK GRAPH`, `BROWSER WEB FLOWS` and `BACKGROUND
FLOWS`. Browser and background traffic stay in separate tables and separate
graph classes.

`RUN INVENTORY` takes one snapshot. `LIVE 30s` repeats a read-only 30-second
TCP sample until toggled off or stopped; a manual `RUN INVENTORY` also ends
live mode. Each cycle samples every two seconds and replaces the view. The
window never captures packets, payloads or credentials. Names normally come
from the local DNS cache, so a blank name is a visibility gap, not proof of a
direct-IP connection.

The main graph is `THIS HOST -> owning process -> URL / remote endpoint`; the
browser graph is `BROWSER WEB -> browser process -> URL`. Every browser flow
also gets a host-only endpoint labelled `HOST ONLY`; it is inferred from the
socket and DNS cache and never claims a full visited path. `READ BROWSER
HISTORY` is an explicit per-run opt-in that opens local history databases
read-only and may supply a full URL labelled `HISTORY`, with up to 24 bounded
A-record lookups when DNS-over-HTTPS leaves the Windows cache empty. No profile
file is copied, changed or deleted and no DNS setting is modified.

Findings and detail are modal buttons with state and remediation: broad
listeners, RDP exposure, handler-style egress, unusual background egress,
direct-IP traffic without a cached name, private peers on management ports and
sockets whose owner the token cannot read. Every flow detail leads with a
four-part evidence panel: **WHAT IT IS** (endpoints, protocol, owner and state
from the local connection table), **WHAT IT SUGGESTS** (inbound acceptance,
listener exposure, a UDP bind, a closing socket or egress to compare with the
baseline), **WHAT IT CANNOT PROVE** (socket metadata is not payload; cached names
can be stale; a blank name is a visibility gap; a host-only URL is a guess; UDP
has no state), and **WHAT TO COLLECT NEXT** (PID, process tree, signed binary,
first/last seen, peer resolution, baseline comparison and preserved evidence).
`PATHS / ROUTES` lists interfaces, gateways, DNS servers, MAC addresses and the
IPv4 route table. `PKTMON RECIPE` is copyable guidance for an administrator;
NetTruder never launches pktmon or reads an ETL. UDP endpoints appear as local
binds because UDP has no connection state.

### 16 - PS LOGGING

A read-only PowerShell telemetry readout. `READ PS LOG` checks the documented
policy key for `EnableScriptBlockLogging=1` and samples Event ID 4104 from the
`Microsoft-Windows-PowerShell/Operational` log for the last seven days. Each
masked sample shows the `WHO`, `WHAT` and `WHERE` fields present in the event:
account or SID where recorded, script-block ID and message part, plus host,
process, thread and path. Absent fields are `NOT RECORDED`.

The same run queries explicit block or prevention events involving PowerShell
from AppLocker, WDAC/Code Integrity and Defender operational channels. They
appear in a separate `BLOCKED / PREVENTED POWERSHELL` pane with attribution and
detail. The summary reports how many block sources were readable; an unreadable
or unconfigured channel is `NOT EVALUATED`. Windows has no single generic
"blocked PowerShell" channel, so NetTruder reports only explicit control events
it can read and does not infer a block from 4104.

NetTruder never enables, disables or clears a log, never changes a policy key,
never re-runs a blocked command and never executes a captured script block. If
logging is off, inaccessible or empty, the UI shows the Group Policy path and
forwarding advice. A captured line or block event is defensive evidence, not a
verdict about intent.

### 17 - CLAIM CHECK

A local-only information-integrity view. `CHECK CLAIM` sends pasted text through
the same request/event path as other modules. The engine splits it into sentence
or line rows and applies local regular expressions for urgency or sharing
pressure, absent source markers, absolute certainty, inflammatory wording,
shortened links, all-caps emphasis and absent date markers. The text is not
fetched from anywhere, no URL is opened, no history is read, and no DNS, host,
browser, policy or security-control state is changed.

Rows show masked excerpts and indicator labels. The excerpt masks emails, URLs,
digits and credential-like assignments before it is written to the local event
stream. Hiding a row adds its index to an in-memory list in this panel only;
`SHOW HIDDEN` reveals those rows and `RESTORE ALL` clears the list. A new check
starts with an empty hide list. There is no blocklist export, no page alteration
and no automatic censorship.

Findings carry state plus a verification checklist: primary source, publication
date, lateral reading, original context and explicit uncertainty. This is an
awareness aid, not a truth service. Indicators appear in accurate reporting and
false claims alike, so a match is not proof of falsehood and no match is not a
clean result.

---

## 5. Browser extension and manual handoff

`browser-extension/` contains **NetTruder Site Posture** v1.4.0, a read-only
MV3 extension for Chromium-based browsers. It uses `activeTab`, `scripting`,
`storage`, `webRequest` and optional per-origin host permission. It has no
network code, no history or bookmarks access, no cookie values, no form values
and no tabs scraping. URLs in findings and reports have query strings and
fragments removed.

The popup reports HTTPS state, mixed-content references, form and password
field context, visible cookie names, passive login indicators and, after an
explicit per-origin grant and reload, security headers and redirect hosts.
Headers are observed, never rewritten, and requests are never blocked. Without
the grant, header rows stay `NOT EVALUATED`. Browser internal pages,
`view-source:`, extension pages and `file:` pages are also `NOT EVALUATED`.

A CAPTCHA or bot check is a site-side control result. The operator selects the
type and outcome and records the encounter; NetTruder does not solve it, pick
images, capture tokens, retry, change headers, IP or User-Agent. The extension
is a passive indicator tool, not an AiTM or exploit detector.

There is no automatic bridge. `COPY REPORT` places a redacted report on the
clipboard; the operator pastes it into `WEB RISK > EXTENSION REPORT IMPORT`.
There is no native messaging, localhost listener, fixed-folder file drop,
hidden pipe or WSH re-enable. If a browser policy blocks the extension, that is
a valid control result and the operator follows the software approval process.

---

## 6. Static kernel source study (HEVD)

`research/hevd-source/` is a trimmed, source-only copy of HEVD with its original
GPL-3.0 license and attribution. It is study material, not an installation
kit. NetTruder does not build, sign, install, load or run the driver, and does
not provide a device request, size value, payload or bypass.

`CODE AUDIT` can scan that folder read-only. Rules such as `NT-C-INIT` and
`NT-C-INT-WRAP` produce masked findings with an evidence line, a plain-language
reason, a fix, reach context and a five-step authorised-lab verification
checklist. `NT-C-INT-WRAP` flags size arithmetic inside a bound comparison:
the addition itself can wrap a fixed-width value, so the comparison reads a
small number while the real requirement is large. The `INT WRAP` modal explains
that mechanism without supplying a trigger.

Every such finding stays `STATIC LEAD / NOT RUNTIME VERIFIED`. That is both a
boundary and a capability statement: the engine is a regex-based reader, so it
cannot prove reachability or exploitability, and even a compiler would not make
a source pattern a runtime proof. The tool highlights the bug class and stops
short of proof, triggering or enabling it.

`HEVD-RESEARCH.md` documents the rules and the safety boundary;
`hevd-catalog.json` carries detection and hardening guidance;
`hevd-scenarios.json` holds beginner and advanced source-review exercises,
including `B7 - Read a wrapped-size finding`. The helper in
`research/hevd-source/tools/hevd_lab.py` only reads local JSON and text.

---

## 7. Data locations and privacy

```
%LOCALAPPDATA%\NetTruder\
  runs\   <id>.request.json  <id>.events.ndjson  <id>.stop  <id>.pid
  state\  ips-journal.json  onboarding.json  triage-decisions.json
  audit\  audit-YYYYMMDD.ndjson
  lab\    lolbas-posture-*.json / .md  markers.log
```

The request file is written by the console and deleted by the engine. The event
stream is ASCII-escaped so it can be read with a plain ASCII file read. Before
version 1.1.0 the root was `%LOCALAPPDATA%\NetWatch`; state, audit and lab files
are copied forward only when the destination file is missing, and the old root
is never deleted.

NetTruder never reads browser profiles by default, never sends data anywhere,
and never reads form or cookie values. Raw source for an enabled code-edit
session and captured PowerShell text are sensitive local artifacts; handle the
corresponding run files accordingly. To remove all traces, release all blocks
and delete `%LOCALAPPDATA%\NetTruder`. Personal files, Downloads, Documents and
browser profiles are never deleted by this tool.

---

## 8. Validation and known limits

The local validation harness checks PowerShell AST parse, CSS brace balance and
absence of modern CSS constructs, ASCII-only code/UI sources, and engine/UI
event kind coverage. Catalog JSON is parsed and the HEVD helper's `check` action
verifies its entries and scenarios. Browser-side JavaScript is parse-checked
with a local Node executable supplied by the test host, and the real HTA is
exercised with temporary mshta harnesses. The engine can also be exercised
through its CLI without the HTA.

Known limits:

- The HTA launch may be blocked on a hardened host; that is a recorded
  control result, not a defect, and no bypass is attempted.
- The static engine matches text patterns. It has no compiler, type analysis or
  data-flow engine and cannot prove exploitability.
- The call-integrity guard is drift detection at the `S.sh` call site, not a
  security boundary. Code already running in the HTA can rewrite the wrapper or
  forge its log; the guard cannot contain a hostile in-process script.
- NetTruder sees local Windows sources only. It cannot see EDR telemetry, SIEM
  forwarding or network sensors, so `BLIND` does not mean undetected.
- Real unpacked browser loading and live browser permission scenarios have not
  been performed in this environment.
- The catalogs are a starting point, not a complete inventory of every public
  technique.
- CLAIM CHECK uses wording heuristics. It cannot verify truth, detect every
  manipulated item or replace primary-source research.

---

## 9. Repository notes

NetTruder code is MIT licensed; see `LICENSE`. Attribution for the trimmed HEVD
source copy, public catalog references and research citations is in
`THIRD-PARTY-NOTICES.md`. Runtime data and the local Python environment are
excluded by `.gitignore`; the copy-only mirror workflow never uses `robocopy
/MIR`.

NetTruder is authored and maintained by the repository owner. Development and
documentation assistance was provided by OpenCode AI (Big Pickle model); it is
a contributor, not the owner or author of record.
