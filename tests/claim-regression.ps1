# Regression test for the push claim gate.
#
# tools\push-claim.ps1 is part of the honesty claim this project makes, so it
# gets the same treatment as the beacon and fan-out rules: a synthetic repo
# where each failing case is reproduced and the expected verdict is pinned.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\claim-regression.ps1
#
# Exit 0 means every case returned the verdict the README describes. Exit 1
# means the gate drifted from its own document. The test writes only inside one
# temp folder and removes it. It starts no engine and touches no network.

$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$tool = Join-Path $root 'tools\push-claim.ps1'
if (-not (Test-Path -LiteralPath $tool)) { throw "push-claim.ps1 not found at $tool" }

$script:repo = Join-Path $env:TEMP ('nt-claim-regression-' + $PID)
$script:rows = New-Object System.Collections.Generic.List[object]
$script:fail = 0

function Invoke-TestGit {
    param([Parameter(Mandatory)][string[]]$Arguments)
    # Same trap as the tool: a native command that writes to stderr becomes a
    # terminating error under ErrorActionPreference = Stop.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & git -C $script:repo @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ Code = $code; Output = @($out | ForEach-Object { [string]$_ }) }
}

function Invoke-Tool {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $script:repo 'tools\push-claim.ps1') @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ Code = $code; Output = (@($out | ForEach-Object { [string]$_ }) -join "`n") }
}

function Add-Case {
    param(
        [string]$Name,
        $Run,
        [int]$ExpectCode,
        [string]$ExpectPattern
    )
    $okCode = ($Run.Code -eq $ExpectCode)
    $okText = $true
    if ($ExpectPattern) { $okText = [bool]($Run.Output -match $ExpectPattern) }
    $ok = ($okCode -and $okText)
    if (-not $ok) { $script:fail++ }
    $detail = (($Run.Output -split "`n") | Select-Object -First 4) -join ' / '
    $script:rows.Add([pscustomobject]@{
        Case     = $Name
        Exit     = $Run.Code
        Expected = $ExpectCode
        Text     = $(if ($okText) { 'ok' } else { 'MISS' })
        Result   = $(if ($ok) { 'ok' } else { 'FAIL' })
        Detail   = $detail
    })
}

function New-RepoFile {
    param([string]$Rel, [string]$Text)
    $p = Join-Path $script:repo $Rel
    $dir = Split-Path -Parent $p
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Set-Content -LiteralPath $p -Value $Text -Encoding ASCII
}

function Commit-All {
    param([string]$Message)
    $null = Invoke-TestGit @('add', '-A')
    $c = Invoke-TestGit @('commit', '-q', '-m', $Message)
    if ($c.Code -ne 0) { throw ('test setup commit failed: ' + ($c.Output -join ' ')) }
}

function Add-Ledger {
    param([string]$Claim, [string]$Probe, [string]$DoesNotProve)
    $block = @"

## test entry

- **Commit:** test
- **Claim:** $Claim
- **Probe:** $Probe
- **Does not prove:** $DoesNotProve
"@
    Add-Content -LiteralPath (Join-Path $script:repo 'CLAIMS.md') -Value $block -Encoding ASCII
}

function New-ClaimMessage {
    param([string]$Subject, [string]$Claim, [string]$Probe, [string]$DoesNotProve)
    return ($Subject + "`n`nClaim: " + $Claim + "`nProbe: " + $Probe + "`nDoes-not-prove: " + $DoesNotProve)
}

# --- setup ----------------------------------------------------------------
if (Test-Path -LiteralPath $script:repo) { Remove-Item -LiteralPath $script:repo -Recurse -Force }
New-Item -ItemType Directory -Path $script:repo | Out-Null
$null = Invoke-TestGit @('init', '-q')
$null = Invoke-TestGit @('config', 'user.email', 'test@example.invalid')
$null = Invoke-TestGit @('config', 'user.name', 'Claim Test')
New-RepoFile 'engine\NetTruder.ps1' '# stub for the claim gate test'
New-RepoFile 'tools\push-claim.ps1' (Get-Content -LiteralPath $tool -Raw)
New-RepoFile 'CLAIMS.md' "# Claim ledger`n"
Commit-All 'base'

$probeOk = 'tools\push-claim.ps1 -Check'
$dnpOk = 'That the claim is true or that any detection exists.'

try {
    # 1. a product commit with no trailers
    New-RepoFile 'engine\a.ps1' 'Write-Host a'
    Commit-All 'Change without a claim'
    Add-Case 'product commit, no trailers' (Invoke-Tool @('-Check', '-Range', 'HEAD^..HEAD')) 1 'missing "Claim:"'

    # 2. a complete claim that is in the ledger
    $claimOk = 'The engine writes one test line to the console.'
    Add-Ledger $claimOk $probeOk $dnpOk
    New-RepoFile 'engine\b.ps1' 'Write-Host b'
    Commit-All (New-ClaimMessage 'Add a complete claim' $claimOk $probeOk $dnpOk)
    Add-Case 'complete claim in the ledger' (Invoke-Tool @('-Check', '-Range', 'HEAD^..HEAD')) 0 'PASS'

    # 3. a docs-only commit that states a claim the ledger never sees
    New-RepoFile 'NOTES.md' 'notes'
    Commit-All (New-ClaimMessage 'Claim something in docs' 'The notes now explain the test flow.' 'manual: read NOTES.md' 'That anyone reads them or that they are accurate.')
    Add-Case 'docs claim outside the ledger' (Invoke-Tool @('-Check', '-Range', 'HEAD^..HEAD')) 1 'not in CLAIMS.md'

    # 4. a probe that names a missing file
    $claimMissing = 'The probe points at a suite that does not exist.'
    Add-Ledger $claimMissing 'tools\missing-suite.ps1' $dnpOk
    New-RepoFile 'engine\c.ps1' 'Write-Host c'
    Commit-All (New-ClaimMessage 'Add a broken probe' $claimMissing 'tools\missing-suite.ps1' $dnpOk)
    Add-Case 'probe names a missing file' (Invoke-Tool @('-Check', '-Range', 'HEAD^..HEAD')) 1 'missing file'

    # 5. a blind spot that says nothing
    $claimNoBlind = 'The engine writes another test line.'
    Add-Ledger $claimNoBlind $probeOk 'none'
    New-RepoFile 'engine\d.ps1' 'Write-Host d'
    Commit-All (New-ClaimMessage 'Add a claim with no blind spot' $claimNoBlind $probeOk 'none')
    Add-Case 'does-not-prove says none' (Invoke-Tool @('-Check', '-Range', 'HEAD^..HEAD')) 1 'says nothing'

    # 6. a known overclaim pattern
    $claimBad = 'The engine detects all malware on the host.'
    Add-Ledger $claimBad $probeOk $dnpOk
    New-RepoFile 'engine\e.ps1' 'Write-Host e'
    Commit-All (New-ClaimMessage 'Add an overclaim' $claimBad $probeOk $dnpOk)
    Add-Case 'overclaim pattern' (Invoke-Tool @('-Check', '-Range', 'HEAD^..HEAD')) 1 'malware detection claim'

    # The record path checks every unpushed commit, so give the repo an upstream
    # first; otherwise the deliberately bad commits above are in range.
    $bare = Join-Path $env:TEMP ('nt-claim-regression-' + $PID + '.git')
    if (Test-Path -LiteralPath $bare) { Remove-Item -LiteralPath $bare -Recurse -Force }
    $null = & git init --bare -q $bare
    $null = Invoke-TestGit @('remote', 'add', 'origin', $bare)
    $null = Invoke-TestGit @('push', '-q', '-u', 'origin', 'HEAD')

    # 7. the full record path, without a push. The product file is staged by the
    # tool's own "git add -A", so the commit it verifies is a real product commit.
    New-RepoFile 'engine\f.ps1' 'Write-Host f'
    $claimRecord = 'The gate accepts a claim it writes into the ledger itself.'
    $recordRun = Invoke-Tool @(
        '-Subject', 'Exercise the record path', '-Claim', $claimRecord,
        '-Probe', $probeOk, '-DoesNotProve', 'That the ledger entry is read by anyone.',
        '-SkipSelfcheck', '-NoPush'
    )
    Add-Case 'record path commits and verifies' $recordRun 0 'not pushed'
    $log = Invoke-TestGit @('log', '-1', '--format=%B')
    $ledger = Get-Content -LiteralPath (Join-Path $script:repo 'CLAIMS.md') -Raw
    $trailerOk = (($log.Output -join "`n") -match 'Does-not-prove:') -and $ledger.Contains($claimRecord)
    if (-not $trailerOk) { $script:fail++ }
    $script:rows.Add([pscustomobject]@{
        Case = 'record path writes trailer and ledger'; Exit = 0; Expected = 0
        Text = $(if ($trailerOk) { 'ok' } else { 'MISS' })
        Result = $(if ($trailerOk) { 'ok' } else { 'FAIL' })
        Detail = $(if ($trailerOk) { 'trailer and ledger text present' } else { 'trailer or ledger text missing' })
    })

    # 8. the record path refuses a blind spot of "none"
    $before = (Invoke-TestGit @('rev-list', '--count', 'HEAD')).Output -join ''
    New-RepoFile 'engine\g.ps1' 'Write-Host g'
    $noneRun = Invoke-Tool @(
        '-Subject', 'Try a claim with no blind spot', '-Claim', 'The engine writes one more line.',
        '-Probe', $probeOk, '-DoesNotProve', 'none', '-SkipSelfcheck', '-NoPush'
    )
    Add-Case 'record path refuses none' $noneRun 1 'says nothing'
    $after = (Invoke-TestGit @('rev-list', '--count', 'HEAD')).Output -join ''
    if ($before -ne $after) {
        $script:fail++
        $script:rows.Add([pscustomobject]@{
            Case = 'refused claim makes no commit'; Exit = 0; Expected = 0
            Text = 'MISS'; Result = 'FAIL'; Detail = ('commits {0} -> {1}' -f $before, $after)
        })
    }
}
finally {
    if (Test-Path -LiteralPath $script:repo) { Remove-Item -LiteralPath $script:repo -Recurse -Force -ErrorAction SilentlyContinue }
    $bare = Join-Path $env:TEMP ('nt-claim-regression-' + $PID + '.git')
    if (Test-Path -LiteralPath $bare) { Remove-Item -LiteralPath $bare -Recurse -Force -ErrorAction SilentlyContinue }
}

$script:rows | Format-Table -AutoSize Case, Exit, Expected, Text, Result

if ($script:fail -gt 0) {
    ''
    $script:rows | Where-Object { $_.Result -ne 'ok' } | ForEach-Object { 'FAILED {0}: {1}' -f $_.Case, $_.Detail }
    ''
    'RESULT: {0} check(s) failed.' -f $script:fail
    exit 1
}
''
'RESULT: all checks passed.'
exit 0
