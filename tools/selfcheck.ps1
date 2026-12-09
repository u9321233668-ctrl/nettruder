# Self-check for NetTruder.
#
# One command answers "is the tree still internally consistent?" It runs only
# local, read-only checks: PowerShell parsing, rules.json shape, config/engine
# agreement, engine/UI event agreement, JavaScript syntax, and the beacon
# regression suite. It starts no monitor and touches no network.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\selfcheck.ps1
#
# Exit 0 means no failures (warnings are allowed and reported). Exit 1 means at
# least one check failed.

$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$root = Split-Path -Parent $here
if (-not (Test-Path -LiteralPath (Join-Path $root 'engine\NetTruder.ps1'))) {
    throw "selfcheck must live in <repo>\tools\ (could not find engine under $root)"
}

$script:rows = New-Object System.Collections.Generic.List[object]
$script:fails = 0
$script:warns = 0
$script:skips = 0

function Add-Result {
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('PASS', 'FAIL', 'WARN', 'SKIP')][string]$Status,
        [string]$Detail = ''
    )
    $script:rows.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
    switch ($Status) {
        'FAIL' { $script:fails++ }
        'WARN' { $script:warns++ }
        'SKIP' { $script:skips++ }
    }
}

function Read-Text {
    param([Parameter(Mandatory)][string]$Path)
    return [IO.File]::ReadAllText($Path)
}

function Get-PropertyNames {
    param($Object)
    if ($null -eq $Object) { return @() }
    return @($Object.PSObject.Properties | ForEach-Object { $_.Name })
}

function Test-Property {
    param($Object, [string]$Name)
    return ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name])
}

function Join-List {
    param($Items)
    $list = @($Items)
    if ($list.Count -eq 0) { return '(none)' }
    return ($list -join ', ')
}

# Run a child process and capture stdout/stderr as strings. The checks above
# run with $ErrorActionPreference = 'Stop'; a native command writing to stderr
# would otherwise abort the whole self-check instead of being reported.
function Invoke-Child {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [Parameter(Mandatory)][string[]]$Arguments
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $captured = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{
        Code   = $code
        Output = @($captured | ForEach-Object { [string]$_ })
    }
}

# --- 1. every shipped PowerShell file parses -------------------------------
$targets = New-Object System.Collections.Generic.List[string]
foreach ($rel in @('engine\NetTruder.ps1', 'NetTruder-Agent.ps1', 'NetTruder-CLI.ps1', 'engine\Invoke-XwizardCheck.ps1')) {
    $p = Join-Path $root $rel
    if (Test-Path -LiteralPath $p) { $targets.Add($p) }
}
foreach ($dir in @('tests', 'tools')) {
    $d = Join-Path $root $dir
    if (Test-Path -LiteralPath $d) {
        Get-ChildItem -LiteralPath $d -Filter '*.ps1' -File | ForEach-Object { $targets.Add($_.FullName) }
    }
}
foreach ($p in ($targets | Sort-Object -Unique)) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tokens, [ref]$errors)
    $label = 'parse: ' + $p.Substring($root.Length).TrimStart('\')
    if (@($errors).Count -eq 0) {
        Add-Result $label 'PASS'
    } else {
        $first = (@($errors) | Select-Object -First 2 | ForEach-Object { $_.Message }) -join ' | '
        Add-Result $label 'FAIL' ("{0} error(s): {1}" -f @($errors).Count, $first)
    }
}

# --- 2. rules.json is valid and complete ------------------------------------
$rulesPath = Join-Path $root 'engine\rules.json'
$rules = $null
try {
    $rules = Read-Text $rulesPath | ConvertFrom-Json
    Add-Result 'rules.json: valid JSON' 'PASS'
} catch {
    Add-Result 'rules.json: valid JSON' 'FAIL' $_.Exception.Message
}

if ($rules) {
    $requiredTop = @('version', 'listenPorts', 'remotePorts', 'egressWatch', 'beacon', 'fanout')
    $missingTop = @($requiredTop | Where-Object { -not (Test-Property $rules $_) })
    if ($missingTop.Count) {
        Add-Result 'rules.json: top-level keys' 'FAIL' ('missing: ' + (Join-List $missingTop))
    } else {
        Add-Result 'rules.json: top-level keys' 'PASS' (Join-List $requiredTop)
    }

    # The README carries a copy of the version. If the two drift, the docs are
    # describing a ruleset that is not the one being shipped.
    $readmePath = Join-Path $root 'README.md'
    if (Test-Path -LiteralPath $readmePath) {
        $m = [regex]::Match((Read-Text $readmePath), '"version"\s*:\s*"([^"]+)"')
        if (-not $m.Success) {
            Add-Result 'rules.json: version matches README' 'SKIP' 'README has no version example'
        } elseif ($rules.version -and $m.Groups[1].Value -eq [string]$rules.version) {
            Add-Result 'rules.json: version matches README' 'PASS' ([string]$rules.version)
        } else {
            Add-Result 'rules.json: version matches README' 'FAIL' ("README says {0}, rules.json is {1}" -f $m.Groups[1].Value, [string]$rules.version)
        }
    }

    # Entry shape, so a hand edit cannot silently drop a field the engine needs.
    $shapeBad = New-Object System.Collections.Generic.List[string]
    $i = 0
    foreach ($e in @($rules.listenPorts)) {
        $i++
        if (-not (Test-Property $e 'port') -or -not (Test-Property $e 'sev')) { $shapeBad.Add("listenPorts[$i] needs port+sev") }
    }
    $i = 0
    foreach ($e in @($rules.remotePorts)) {
        $i++
        if (-not (Test-Property $e 'port') -or -not (Test-Property $e 'sev')) { $shapeBad.Add("remotePorts[$i] needs port+sev") }
    }
    $i = 0
    foreach ($e in @($rules.egressWatch)) {
        $i++
        if (-not (Test-Property $e 'process') -or -not (Test-Property $e 'ports')) { $shapeBad.Add("egressWatch[$i] needs process+ports") }
    }
    if ($shapeBad.Count) {
        Add-Result 'rules.json: rule entries' 'FAIL' (Join-List $shapeBad)
    } else {
        Add-Result 'rules.json: rule entries' 'PASS' ("{0} listeners, {1} remote ports, {2} egress rules" -f @($rules.listenPorts).Count, @($rules.remotePorts).Count, @($rules.egressWatch).Count)
    }
}

# --- 3. the engine reads only keys that exist ------------------------------
$enginePath = Join-Path $root 'engine\NetTruder.ps1'
$engineSrc = Read-Text $enginePath

function Test-ConfigAgreement {
    param([string]$Var, $Config)
    $label = "config: `$$Var keys vs engine"
    if ($null -eq $Config) {
        Add-Result $label 'SKIP' 'block missing from rules.json'
        return
    }
    $cfgKeys = @(Get-PropertyNames $Config)
    $refs = @([regex]::Matches($engineSrc, ('\$' + $Var + '\.([A-Za-z][A-Za-z0-9]*)')) |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $missing = @($refs | Where-Object { $cfgKeys -notcontains $_ })
    $unused = @($cfgKeys | Where-Object { $refs -notcontains $_ })
    if ($missing.Count -gt 0) {
        $detail = 'referenced but absent from rules.json: ' + (Join-List $missing)
        if ($unused.Count -gt 0) { $detail += '; never read: ' + (Join-List $unused) }
        Add-Result $label 'FAIL' $detail
    } elseif ($unused.Count -gt 0) {
        Add-Result $label 'WARN' ('declared but never read by the engine: ' + (Join-List $unused))
    } else {
        Add-Result $label 'PASS' ("{0} key(s), all read" -f $cfgKeys.Count)
    }
}

if ($rules) {
    Test-ConfigAgreement 'beacon' $rules.beacon
    Test-ConfigAgreement 'fanout' $rules.fanout
}

# The built-in fallback (used when rules.json is missing or broken) must carry
# every key the file does, or behaviour silently changes on a bad parse.
function Test-FallbackAgreement {
    param([string]$Var, $Config)
    if ($null -eq $Config) { return }
    $label = "fallback: $Var keys match rules.json"
    $m = [regex]::Match($engineSrc, ('(?s)\b' + $Var + '\s*=\s*\[pscustomobject\]@\{(.*?)\}'))
    if (-not $m.Success) {
        Add-Result $label 'SKIP' 'fallback object not found in engine'
        return
    }
    $fbKeys = @([regex]::Matches($m.Groups[1].Value, '([A-Za-z][A-Za-z0-9]*)\s*=') |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $cfgKeys = @(Get-PropertyNames $Config)
    $missing = @($cfgKeys | Where-Object { $fbKeys -notcontains $_ })
    $extra = @($fbKeys | Where-Object { $cfgKeys -notcontains $_ })
    if ($missing.Count) {
        Add-Result $label 'FAIL' ('fallback is missing: ' + (Join-List $missing))
    } elseif ($extra.Count) {
        Add-Result $label 'WARN' ('fallback has keys not in rules.json: ' + (Join-List $extra))
    } else {
        Add-Result $label 'PASS' ("{0} key(s)" -f $cfgKeys.Count)
    }
}

if ($rules) {
    Test-FallbackAgreement 'beacon' $rules.beacon
    Test-FallbackAgreement 'fanout' $rules.fanout
}

# --- 4. the beacon bands are actually reachable ----------------------------
# A band that the retention window cannot cover is dead config: it looks tuned
# but can never fire. This is the check that would have caught maxMeanSec=200
# under the old six-in-150s rule.
if ($rules -and $rules.beacon) {
    $b = $rules.beacon
    $problems = New-Object System.Collections.Generic.List[string]
    if ([double]$b.minGaps -lt 1) { $problems.Add('minGaps must be >= 1') }
    if ([double]$b.historySec -le 0) { $problems.Add('historySec must be > 0') }
    if ([double]$b.maxSamples -lt ([double]$b.minGaps + 1)) { $problems.Add('maxSamples must exceed minGaps (one stamp per gap plus one)') }
    if ([double]$b.maxAddresses -le 0) { $problems.Add('maxAddresses must be > 0') }
    if (([double]$b.maxMeanSec * [double]$b.minGaps) -gt [double]$b.historySec) {
        $problems.Add(("slow band needs {0}s of history but only {1}s is retained" -f ([double]$b.maxMeanSec * [double]$b.minGaps), [double]$b.historySec))
    }
    if ([double]$b.minMeanSec -ge [double]$b.maxMeanSec) { $problems.Add('minMeanSec must be below maxMeanSec') }
    if ([double]$b.fastMaxMeanSec -gt [double]$b.minMeanSec) { $problems.Add('fast band overlaps the slow band (fastMaxMeanSec > minMeanSec)') }
    if ([double]$b.fastMinMeanSec -lt 1) { $problems.Add('fastMinMeanSec must stay at or above 1s so ordinary 1s pollers are not flagged') }
    if ([double]$b.fastMinGaps -lt 1) { $problems.Add('fastMinGaps must be >= 1') }
    foreach ($j in @('maxJitter', 'fastMaxJitter')) {
        $v = [double]$b.$j
        if ($v -le 0 -or $v -ge 1) { $problems.Add("$j must be between 0 and 1") }
    }
    if ($problems.Count) {
        Add-Result 'beacon: bands reachable' 'FAIL' (Join-List $problems)
    } else {
        $margin = [double]$b.historySec - ([double]$b.maxMeanSec * [double]$b.minGaps)
        Add-Result 'beacon: bands reachable' 'PASS' ("slow <= {0}s x {1} gaps, {2}s margin; fast {3}-{4}s" -f $b.maxMeanSec, $b.minGaps, $margin, $b.fastMinMeanSec, $b.fastMaxMeanSec)
    }
}

# --- 5. ui/app.js parses ---------------------------------------------------
$appPath = Join-Path $root 'ui\app.js'
$jsParsed = $false
if (Test-Path -LiteralPath $appPath) {
    $node = Get-Command node -ErrorAction SilentlyContinue
    if ($node) {
        $probe = @'
try { require('esprima').parseScript(require('fs').readFileSync(process.argv[1], 'utf8')); console.log('OK'); }
catch (e) { console.error(e.message); process.exit(1); }
'@
        $ran = Invoke-Child $node.Source @('-e', $probe, $appPath)
        if ($ran.Code -eq 0) {
            Add-Result 'ui/app.js: parses' 'PASS' 'node + esprima'
            $jsParsed = $true
        } elseif (($ran.Output -join "`n") -match "Cannot find module 'esprima'") {
            # fall through to the python probe
        } else {
            Add-Result 'ui/app.js: parses' 'FAIL' ((@($ran.Output) | Select-Object -First 2) -join ' / ')
            $jsParsed = $true
        }
    }
    if (-not $jsParsed) {
        $py = Get-Command python -ErrorAction SilentlyContinue
        if ($py) {
            $pyCode = "import esprima,sys; esprima.parseScript(open(sys.argv[1],encoding='utf-8').read()); print('OK')"
            $ran = Invoke-Child $py.Source @('-c', $pyCode, $appPath)
            if ($ran.Code -eq 0) {
                Add-Result 'ui/app.js: parses' 'PASS' 'python + esprima'
                $jsParsed = $true
            } elseif (($ran.Output -join "`n") -match 'No module named esprima|ModuleNotFoundError') {
                # fall through to skip
            } else {
                Add-Result 'ui/app.js: parses' 'FAIL' ((@($ran.Output) | Select-Object -Last 3) -join ' / ')
                $jsParsed = $true
            }
        }
    }
    if (-not $jsParsed) {
        Add-Result 'ui/app.js: parses' 'SKIP' 'no esprima available (node or python)'
    }
}

# --- 6. engine and UI agree on event kinds --------------------------------
# An engine event the UI ignores is usually deliberate (CLI-only actions). A UI
# case the engine never emits is dead code and suggests the two drifted.
$cliOnlyKinds = @('comcheck')
$jsSrc = Read-Text $appPath
$swStart = $jsSrc.IndexOf('switch (e.k)')
$swEnd = -1
if ($swStart -ge 0) { $swEnd = $jsSrc.IndexOf('default:', $swStart) }
if ($swStart -lt 0 -or $swEnd -lt 0) {
    Add-Result 'events: engine/UI agreement' 'FAIL' 'could not locate switch (e.k) in ui/app.js'
} else {
    $evtBody = $jsSrc.Substring($swStart, $swEnd - $swStart)
    $uiKinds = @([regex]::Matches($evtBody, "case\s+'([A-Za-z][A-Za-z0-9]*)'\s*:") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $engineKinds = @([regex]::Matches($engineSrc, "Write-Evt\s+'([A-Za-z][A-Za-z0-9]*)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $uiOnly = @($uiKinds | Where-Object { $engineKinds -notcontains $_ })
    $engineOnly = @($engineKinds | Where-Object { $uiKinds -notcontains $_ })
    $unexpected = @($engineOnly | Where-Object { $cliOnlyKinds -notcontains $_ })
    if ($uiOnly.Count) {
        Add-Result 'events: engine/UI agreement' 'FAIL' ('UI handles kinds the engine never emits: ' + (Join-List $uiOnly))
    } elseif ($unexpected.Count) {
        Add-Result 'events: engine/UI agreement' 'WARN' ('engine emits kinds the UI ignores: ' + (Join-List $unexpected))
    } elseif ($engineOnly.Count) {
        Add-Result 'events: engine/UI agreement' 'PASS' ("{0} shared kinds; CLI-only: {1}" -f $uiKinds.Count, (Join-List $engineOnly))
    } else {
        Add-Result 'events: engine/UI agreement' 'PASS' ("{0} kinds on both sides" -f $engineKinds.Count)
    }
}

# --- 7. every regression suite still passes -------------------------------
$testDir = Join-Path $root 'tests'
$suites = @()
if (Test-Path -LiteralPath $testDir) {
    $suites = @(Get-ChildItem -LiteralPath $testDir -Filter '*-regression.ps1' -File | Sort-Object Name)
}
if ($suites.Count -eq 0) {
    Add-Result 'tests: regression suites' 'FAIL' 'no tests\*-regression.ps1 found'
} else {
    foreach ($suite in $suites) {
        $label = 'tests: ' + $suite.BaseName
        $ran = Invoke-Child 'powershell.exe' @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $suite.FullName)
        if ($ran.Code -eq 0) {
            $last = @($ran.Output | Where-Object { $_ -match 'RESULT:' } | Select-Object -Last 1)
            Add-Result $label 'PASS' (($last -join ' ') -replace '\s+', ' ')
        } else {
            $tail = (@($ran.Output | Select-Object -Last 4) -join ' / ') -replace '\s+', ' '
            Add-Result $label 'FAIL' ("exit {0}: {1}" -f $ran.Code, $tail)
        }
    }
}

# --- 8. the 2 s poll budget is a measured number --------------------------
# The watch loop calls this once per tick. The first call in a fresh process
# also loads the NetTCPIP module (seconds), so warm up before timing or the
# number describes module loading rather than the running loop.
$tcpOk = $true
try { $null = @(Get-NetTCPConnection -ErrorAction Stop) } catch { $tcpOk = $false }
if (-not $tcpOk) {
    Add-Result 'poll: TCP table read' 'SKIP' 'Get-NetTCPConnection unavailable'
} else {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $tcpRows = 0
    try { $tcpRows = @(Get-NetTCPConnection -ErrorAction Stop).Count } catch { $tcpOk = $false }
    $sw.Stop()
    if (-not $tcpOk) {
        Add-Result 'poll: TCP table read' 'SKIP' 'Get-NetTCPConnection failed on the timed call'
    } else {
        $ms = [int]$sw.Elapsed.TotalMilliseconds
        if ($ms -gt 2000) {
            Add-Result 'poll: TCP table read' 'WARN' ("$ms ms exceeds the 2000 ms interval ($tcpRows rows, warm)")
        } else {
            Add-Result 'poll: TCP table read' 'PASS' ("$ms ms per read, $tcpRows rows (interval 2000 ms)")
        }
    }
}

# --- 9. the claim ledger stays well formed ---------------------------------
# The push gate checks commits; this checks the file those commits point at, so
# a hand edit that drops "Does not prove" is caught by the same command as a
# broken rule.
$ledgerPath = Join-Path $root 'CLAIMS.md'
if (-not (Test-Path -LiteralPath $ledgerPath)) {
    Add-Result 'claims: ledger' 'FAIL' 'CLAIMS.md is missing'
} else {
    $ledgerSrc = Read-Text $ledgerPath
    if ($ledgerSrc -notmatch '(?m)^# Claim ledger\s*$') {
        Add-Result 'claims: ledger' 'FAIL' 'CLAIMS.md does not start with "# Claim ledger"'
    } else {
        $entries = @([regex]::Split($ledgerSrc, '(?m)^## ') | Select-Object -Skip 1)
        if ($entries.Count -eq 0) {
            Add-Result 'claims: ledger' 'FAIL' 'CLAIMS.md has no entries'
        } else {
            $problems = New-Object System.Collections.Generic.List[string]
            $n = 0
            foreach ($entry in $entries) {
                $n++
                $title = (($entry -split "`r?`n") | Select-Object -First 1).Trim()
                foreach ($field in @('Claim', 'Probe', 'Does not prove')) {
                    if ($entry -notmatch ('(?m)^- \*\*' + [regex]::Escape($field) + ':\*\* \S')) {
                        $problems.Add(('#{0} "{1}" has no {2} field' -f $n, $title, $field))
                    }
                }
            }
            if ($problems.Count) {
                Add-Result 'claims: ledger' 'FAIL' (($problems | Select-Object -First 4) -join '; ')
            } else {
                Add-Result 'claims: ledger' 'PASS' ("{0} entries, each with claim, probe and blind spot" -f $n)
            }
        }
    }
}

# --- report ---------------------------------------------------------------
''
foreach ($r in $script:rows) {
    '{0,-4}  {1,-46}  {2}' -f $r.Status, $r.Check, $r.Detail
}
''
$passCount = @($script:rows | Where-Object { $_.Status -eq 'PASS' }).Count
$total = $script:rows.Count
'selfcheck: {0}/{1} passed, {2} warn, {3} skipped, {4} failed' -f $passCount, $total, $script:warns, $script:skips, $script:fails
if ($script:fails -gt 0) { exit 1 }
exit 0
