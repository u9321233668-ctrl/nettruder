# Push claim check for NetTruder.
#
# NetTruder is a triage sensor, not a detector of malware. The cheapest honest
# act available to a project like this is to say, in the same commit, what a
# change makes true, how a reader can check it, and what it leaves unproven.
# This tool makes that a gate instead of a habit.
#
#   Check (default) - verify the commits that are about to be pushed
#
#     powershell -NoProfile -ExecutionPolicy Bypass -File tools\push-claim.ps1
#     powershell ... -File tools\push-claim.ps1 -Range origin/master..HEAD
#
#   Lint one sentence - test wording before it reaches a commit
#
#     powershell ... -File tools\push-claim.ps1 -Lint "NetTruder detects all malware"
#
#   Record and push - ledger entry, commit, verification and push in one command
#
#     powershell ... -File tools\push-claim.ps1 `
#       -Subject "..." -Claim "..." -Probe "..." -DoesNotProve "..."
#
#     add -Body "..." for a longer commit body, -NoPush to stop before the push,
#     or -SkipSelfcheck to skip the tree check (printed as a warning).
#
# Every commit that changes program code carries three trailers:
#
#   Claim: <what this change makes true>
#   Probe: <how a reader can check it, or "manual: ...">
#   Does-not-prove: <what the change does not establish>
#
# and the same Claim text appears in CLAIMS.md in that commit.
#
# This is a gate on the form of a claim, not a proof. A green run means an
# honest claim was written down, it is in the ledger, and it contains no known
# overclaim pattern. It does not mean the claim is true, the change works, or
# the tool detects anything. Do not confuse it with the CLAIM CHECK view in the
# console, which scores wording in text the operator pastes.

[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(ParameterSetName = 'Check')]
    [switch]$Check,

    [Parameter(ParameterSetName = 'Check')]
    [string]$Range = '',

    [Parameter(ParameterSetName = 'Lint', Mandatory = $true)]
    [string]$Lint,

    [Parameter(ParameterSetName = 'Push', Mandatory = $true)]
    [string]$Subject,

    [Parameter(ParameterSetName = 'Push', Mandatory = $true)]
    [string]$Claim,

    [Parameter(ParameterSetName = 'Push', Mandatory = $true)]
    [string]$Probe,

    [Parameter(ParameterSetName = 'Push', Mandatory = $true)]
    [string]$DoesNotProve,

    [Parameter(ParameterSetName = 'Push')]
    [string]$Body = '',

    [Parameter(ParameterSetName = 'Push')]
    [string]$Remote = 'origin',

    [Parameter(ParameterSetName = 'Push')]
    [switch]$NoPush,

    [Parameter(ParameterSetName = 'Push')]
    [switch]$SkipSelfcheck
)

$ErrorActionPreference = 'Stop'

$script:here = $PSScriptRoot
if (-not $script:here) { $script:here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$script:root = Split-Path -Parent $script:here
$script:fails = 0
$script:warns = 0

if (-not (Test-Path -LiteralPath (Join-Path $script:root 'engine\NetTruder.ps1'))) {
    throw "push-claim must live in <repo>\tools\ (no engine under $script:root)"
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [Parameter(Mandatory)][string[]]$Arguments
    )
    # A native command that writes to stderr is a normal result here (a missing
    # path in "git show", for example). With ErrorActionPreference = Stop that
    # stderr text becomes a terminating error, so relax it for the call only.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ Code = $code; Output = @($out | ForEach-Object { [string]$_ }) }
}

function Invoke-Git {
    param([Parameter(Mandatory)][string[]]$Arguments)
    return Invoke-Native 'git' (@('-C', $script:root) + $Arguments)
}

function Get-Lines {
    param($Text)
    return @(([string]$Text) -split "`r?`n")
}

function Get-Trailer {
    param([string[]]$Lines, [Parameter(Mandatory)][string]$Key)
    $pattern = '^' + [regex]::Escape($Key) + ':\s*(.+)$'
    foreach ($line in $Lines) {
        $m = [regex]::Match($line.TrimEnd(), $pattern, 'IgnoreCase')
        if ($m.Success) { return $m.Groups[1].Value.Trim() }
    }
    return ''
}

# The patterns below are the claims this project must never make about itself.
# Negation is read per sentence, so "not an antivirus" passes while a bare
# "blocks malware" does not. A sentence that says "not X and does Y" can still
# slip through; the note in the output says this lints words, not truth. Write
# one claim per sentence.
function Get-OverclaimHits {
    param([Parameter(Mandatory)][string]$Text)
    $patterns = @(
        @{ Re = '\b(anti-?virus|anti-?malware)\b'; Label = 'antivirus/antimalware claim' },
        @{ Re = '\b(AV|EDR|XDR|IPS)\b'; Label = 'product-category claim (AV/EDR/XDR/IPS)' },
        @{ Re = '\b(detect|detects|detected|detecting|identif(y|ies))\b[^.!?;:]{0,40}\bmalware\b'; Label = 'malware detection claim' },
        @{ Re = '\b(block|blocks|blocked|prevent|prevents|prevented|stop|stops|stopped|remove|removes|removed|clean|cleans)\b[^.!?;:]{0,40}\b(malware|ransomware|virus|viruses|threat|threats)\b'; Label = 'malware blocking/removal claim' },
        @{ Re = '\bmalware detection\b'; Label = 'malware detection claim' },
        @{ Re = '\bintrusion[- ](detection|prevention)\b'; Label = 'intrusion-detection/prevention claim' },
        @{ Re = '\b(full|network)\s+ids\b'; Label = 'full IDS claim' },
        @{ Re = '\breal-?time protection\b'; Label = 'real-time protection claim' },
        @{ Re = '\bguarantee(s|d)?\b'; Label = 'guarantee' },
        @{ Re = '\b100%'; Label = '100% claim' },
        @{ Re = '\b(keeps?|makes?)\b[^.!?;:]{0,25}\b(host|system|network)\b[^.!?;:]{0,15}\b(safe|clean|secure)\b'; Label = 'host-safety claim' },
        @{ Re = '\bproves?\b[^.!?;:]{0,30}\b(clean|safe)\b'; Label = 'host-safety claim' }
    )
    $negation = '\b(not|no|never|cannot|can''t|doesn''t|does not|isn''t|neither|nor|without|fails? to)\b'
    $hits = @()
    foreach ($sentence in @($Text -split '(?<=[.!?;:])\s+')) {
        if ([regex]::IsMatch($sentence, $negation, 'IgnoreCase')) { continue }
        foreach ($p in $patterns) {
            if ([regex]::IsMatch($sentence, $p.Re, 'IgnoreCase')) {
                $hits += ('{0} in "{1}"' -f $p.Label, $sentence.Trim())
            }
        }
    }
    return $hits
}

# Words that sound like a result without being one. They are warnings, not
# failures: sometimes the word is accurate and the probe carries the weight.
function Get-SoftHits {
    param([Parameter(Mandatory)][string]$Text)
    $patterns = @(
        '\bimprove', '\bbetter\b', '\benhanc', '\brobust\b', '\bsafer\b',
        'more secure', '\bhardened\b', '\bstronger\b', '\bcleaner\b'
    )
    $hits = @()
    foreach ($p in $patterns) {
        $m = [regex]::Match($Text, $p, 'IgnoreCase')
        if ($m.Success) {
            if ($hits -notcontains $m.Value) { $hits += $m.Value }
        }
    }
    return $hits
}

function Test-ProductFile {
    param([string]$Path)
    $p = ($Path -replace '\\', '/').Trim()
    if ($p -match '^(engine|ui|tests|tools)/') { return $true }
    if ($p -match '^research/.+\.(ps1|cmd|py)$') { return $true }
    if ($p -match '^[^/]+\.(hta|cmd|ps1)$') { return $true }
    return $false
}

# A probe is only checkable if it names something that exists, or declares
# itself manual. A missing path is a broken promise, so it fails.
function Get-ProbeProblems {
    param([string]$Text)
    $problems = @()
    $notes = @()
    if ($Text.Length -lt 15) { $problems += 'probe is too short to repeat' }
    if ($Text -match '(?i)^manual:') {
        $notes += 'manual probe - repeatable, but not a command'
        return [pscustomobject]@{ Problems = $problems; Notes = $notes }
    }
    $refs = [regex]::Matches($Text, '(?i)([A-Za-z0-9_.\-]*[\\/][A-Za-z0-9_.\-\\/]+\.(ps1|cmd|js|json|hta))')
    $seen = $false
    foreach ($m in $refs) {
        $rel = $m.Groups[1].Value -replace '/', '\'
        if ($rel -match '\.\.') { continue }
        $seen = $true
        if (-not (Test-Path -LiteralPath (Join-Path $script:root $rel))) {
            $problems += ('probe names a missing file: ' + $rel)
        }
    }
    if (-not $seen) {
        $notes += 'probe names no repo file; prefix a manual step with "manual:"'
    }
    return [pscustomobject]@{ Problems = $problems; Notes = $notes }
}

function Test-Commit {
    param([Parameter(Mandatory)][string]$Sha)

    $short = $Sha.Substring(0, 7)
    $subject = ((Invoke-Git -Arguments @('log', '-1', '--format=%s', $Sha)).Output -join ' ').Trim()
    $body = Get-Lines ((Invoke-Git -Arguments @('log', '-1', '--format=%b', $Sha)).Output -join "`n")
    $files = @((Invoke-Git -Arguments @('show', '--name-only', '--format=', '--no-renames', $Sha)).Output |
        Where-Object { $_ -and $_.Trim() })

    $claim = Get-Trailer $body 'Claim'
    $probe = Get-Trailer $body 'Probe'
    $doesNotProve = Get-Trailer $body 'Does-not-prove'
    $product = @($files | Where-Object { Test-ProductFile $_ }).Count -gt 0

    if (-not $product -and -not $claim) {
        Write-Host ("PASS  {0}  docs only, not scored  {1}" -f $short, $subject)
        return
    }

    # A commit that states a claim is scored even when it only touches docs:
    # otherwise a claim could be made in a commit the ledger never sees.
    $scored = ($product -or $claim)
    $problems = @()
    $notes = @()

    if ($scored) {
        if (-not $claim) { $problems += 'missing "Claim:" trailer' }
        if (-not $probe) { $problems += 'missing "Probe:" trailer' }
        if (-not $doesNotProve) { $problems += 'missing "Does-not-prove:" trailer' }
    }
    if ($claim) {
        if ($claim.Length -gt 400) { $problems += 'claim is longer than 400 characters; split the change' }
        $problems += @(Get-OverclaimHits $claim)
        $notes += @(Get-SoftHits $claim | ForEach-Object { 'soft wording: ' + $_ })
    }
    if ($doesNotProve) {
        if ($doesNotProve -match '(?i)^(n/?a|none|nothing|nobody|no one)\.?$') {
            $problems += '"Does not prove" says nothing; name the blind spot'
        } elseif ($doesNotProve.Length -lt 20) {
            $problems += '"Does not prove" is too short to be a blind spot'
        } elseif ($claim -and $doesNotProve.Trim() -eq $claim.Trim()) {
            $problems += '"Does not prove" repeats the claim'
        }
    }
    if ($probe) {
        $pp = Get-ProbeProblems $probe
        $problems += @($pp.Problems)
        $notes += @($pp.Notes)
    }

    # The ledger is checked in the commit itself, not the working tree, so a
    # claim cannot pass because of an uncommitted edit.
    if ($claim) {
        $ledger = Invoke-Git -Arguments @('show', ($Sha + ':CLAIMS.md'))
        if ($ledger.Code -ne 0) {
            $problems += 'CLAIMS.md is not in this commit'
        } elseif (-not (($ledger.Output -join "`n").Contains($claim))) {
            $problems += 'the claim is not in CLAIMS.md in this commit'
        }
    }

    if ($problems.Count) {
        $script:fails++
        Write-Host ("FAIL  {0}  {1}" -f $short, $subject)
        foreach ($p in $problems) { Write-Host ('      ' + $p) }
        Write-Host '      required: Claim: / Probe: / Does-not-prove:'
        return
    }
    if ($notes.Count) {
        $script:warns++
        Write-Host ("WARN  {0}  {1}" -f $short, $subject)
        foreach ($n in $notes) { Write-Host ('      ' + $n) }
        return
    }
    Write-Host ("PASS  {0}  {1}" -f $short, $subject)
}

function Invoke-Check {
    param([string]$RangeText)

    $range = $RangeText
    if (-not $range) {
        # Prefer the branch's own upstream; fall back to origin/master, then to
        # the single commit, so a feature branch is not checked against master.
        $range = ''
        $up = Invoke-Git -Arguments @('rev-parse', '--verify', '--quiet', '@{upstream}^{commit}')
        if ($up.Code -eq 0) {
            $range = '@{upstream}..HEAD'
        } else {
            $om = Invoke-Git -Arguments @('rev-parse', '--verify', '--quiet', 'origin/master^{commit}')
            if ($om.Code -eq 0) { $range = 'origin/master..HEAD' } else { $range = 'HEAD' }
        }
    }

    $rev = Invoke-Git -Arguments @('rev-list', '--reverse', $range)
    if ($rev.Code -ne 0) {
        $script:fails++
        Write-Host ("FAIL  range {0} could not be read" -f $range)
        return
    }
    $shas = @($rev.Output | Where-Object { $_ -match '^[0-9a-f]{7,40}$' })
    Write-Host ("push-claim: range {0} ({1} commit(s))" -f $range, $shas.Count)
    if ($shas.Count -eq 0) {
        Write-Host 'PASS  nothing to push'
        return
    }
    $before = $script:fails
    foreach ($sha in $shas) { Test-Commit -Sha $sha }
    Write-Host ("push-claim: {0} commit(s), {1} failed, {2} warned" -f $shas.Count, ($script:fails - $before), $script:warns)
}

function Add-LedgerEntry {
    param(
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$Claim,
        [Parameter(Mandatory)][string]$Probe,
        [Parameter(Mandatory)][string]$DoesNotProve,
        [string]$Note
    )
    $path = Join-Path $script:root 'CLAIMS.md'
    if (-not (Test-Path -LiteralPath $path)) { throw 'CLAIMS.md is missing at the repo root' }
    $text = [IO.File]::ReadAllText($path)
    if ($text.Contains($Claim.Trim())) {
        Write-Host 'note: this claim is already in CLAIMS.md; not appended twice'
        return
    }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('')
    $lines.Add(('## {0} - {1}' -f $stamp, $Subject))
    $lines.Add('')
    $lines.Add('- **Commit:** the commit that contains this entry')
    $lines.Add(('- **Claim:** {0}' -f $Claim))
    $lines.Add(('- **Probe:** {0}' -f $Probe))
    $lines.Add(('- **Does not prove:** {0}' -f $DoesNotProve))
    if ($Note) { $lines.Add(('- **Note:** {0}' -f $Note)) }
    $lines.Add('')
    $out = $text.TrimEnd() + "`r`n" + ($lines -join "`r`n")
    [IO.File]::WriteAllText($path, $out, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host 'ledger: entry appended to CLAIMS.md'
}

function Invoke-Lint {
    param([string]$Text)
    $hits = @(Get-OverclaimHits $Text)
    $soft = @(Get-SoftHits $Text)
    if ($hits.Count) {
        $script:fails++
        Write-Host 'FAIL  overclaim pattern(s):'
        foreach ($h in $hits) { Write-Host ('      ' + $h) }
        Write-Host '      A claim says what changed, not what the tool guarantees.'
        Write-Host '      If this is the legacy NetTruder-IPS- rule prefix, say that it is an identifier, not a capability.'
    } else {
        Write-Host 'PASS  no known overclaim pattern'
    }
    if ($soft.Count) {
        $script:warns++
        Write-Host ('WARN  soft wording: ' + ($soft -join ', ') + ' - name the measurable change instead')
    }
    Write-Host 'note: this lints words, not truth. The claim still has to be right.'
}

function Invoke-PushFlow {
    $branchR = Invoke-Git -Arguments @('rev-parse', '--abbrev-ref', 'HEAD')
    if ($branchR.Code -ne 0) { throw 'HEAD does not resolve; is this a git repository with a commit?' }
    $branch = (($branchR.Output -join '').Trim())

    # Wording first: do not spend a selfcheck on a claim that cannot ship.
    Invoke-Lint $Claim
    if ($script:fails -gt 0) { throw 'claim wording rejected; nothing was committed' }
    # Same order as Test-Commit: report "says nothing" before "too short" so the
    # operator is told what is actually wrong with the field.
    if ($DoesNotProve -match '(?i)^(n/?a|none|nothing|nobody|no one)\.?$') {
        throw '"Does not prove" says nothing; nothing was committed'
    }
    if ($DoesNotProve.Length -lt 20) {
        throw '"Does not prove" is too short to be a blind spot; nothing was committed'
    }
    if ($DoesNotProve.Trim() -eq $Claim.Trim()) {
        throw '"Does not prove" repeats the claim; nothing was committed'
    }
    $pp = Get-ProbeProblems $Probe
    if ($pp.Problems.Count) {
        foreach ($p in $pp.Problems) { Write-Host ('FAIL  ' + $p) }
        throw 'probe rejected; nothing was committed'
    }
    foreach ($n in $pp.Notes) { Write-Host ('WARN  ' + $n) }

    if (-not $SkipSelfcheck) {
        $sc = Join-Path $script:here 'selfcheck.ps1'
        if (-not (Test-Path -LiteralPath $sc)) {
            throw 'tools\selfcheck.ps1 is missing; pass -SkipSelfcheck only if you know why'
        }
        Write-Host 'selfcheck: running'
        $r = Invoke-Native 'powershell.exe' @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $sc)
        if ($r.Code -ne 0) {
            foreach ($line in $r.Output) { Write-Host $line }
            throw 'selfcheck failed; nothing was committed'
        }
        $summary = @($r.Output | Where-Object { $_ -match '^selfcheck:' } | Select-Object -Last 1)
        Write-Host ($summary -join '')
    } else {
        Write-Host 'WARN  selfcheck skipped (-SkipSelfcheck)'
        $script:warns++
    }

    Add-LedgerEntry -Subject $Subject -Claim $Claim -Probe $Probe -DoesNotProve $DoesNotProve

    $null = Invoke-Git -Arguments @('add', '-A')
    $names = @((Invoke-Git -Arguments @('diff', '--cached', '--name-only')).Output | Where-Object { $_ })
    if ($names.Count -eq 0) { throw 'nothing to commit (working tree already clean)' }
    Write-Host ('staged {0} file(s):' -f $names.Count)
    $show = @($names)
    if ($show.Count -gt 30) { $show = @($show[0..29]) + ('... and {0} more' -f ($names.Count - 30)) }
    foreach ($n in $show) { Write-Host ('  ' + $n) }

    $message = $Subject
    if ($Body) { $message += "`n`n" + $Body }
    $message += "`n`n" + 'Claim: ' + $Claim + "`n" + 'Probe: ' + $Probe + "`n" + 'Does-not-prove: ' + $DoesNotProve

    $commit = Invoke-Git -Arguments @('commit', '-m', $message)
    if ($commit.Code -ne 0) { throw ('git commit failed: ' + ($commit.Output -join ' ')) }
    $line = @($commit.Output | Where-Object { $_ -match '^\[' } | Select-Object -First 1)
    Write-Host ('committed: ' + ($line -join ''))

    $before = $script:fails
    Invoke-Check -RangeText ''
    if ($script:fails -gt $before) {
        throw 'the new commit is local and was not pushed. Fix the message with "git commit --amend", then push.'
    }

    if ($NoPush) {
        Write-Host 'not pushed (-NoPush)'
    } else {
        Write-Host ('pushing {0} to {1}' -f $branch, $Remote)
        $push = Invoke-Git -Arguments @('push', $Remote, $branch)
        foreach ($l in @($push.Output)) { Write-Host $l }
        if ($push.Code -ne 0) {
            throw 'git push failed; the commit and ledger entry exist locally'
        }
    }

    Write-Host ''
    Write-Host 'claim block (paste into the release note or pull-request description):'
    Write-Host ('  Claim: ' + $Claim)
    Write-Host ('  Probe: ' + $Probe)
    Write-Host ('  Does not prove: ' + $DoesNotProve)
}

switch ($PSCmdlet.ParameterSetName) {
    'Check' { Invoke-Check -RangeText $Range }
    'Lint' { Invoke-Lint $Lint }
    'Push' { Invoke-PushFlow }
}

if ($script:warns -gt 0) { Write-Host ('warnings: {0}' -f $script:warns) }
if ($script:fails -gt 0) { exit 1 }
exit 0
