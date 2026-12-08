# Regression test for the host monitor fan-out threshold.
#
# The engine gives browsers a higher distinct-host count because CDN, update and
# telemetry traffic is expected. That rule used to be documented but not read:
# every process shared distinctHosts and only severity differed. This test pins
# the behaviour so the config key cannot go dead again.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\fanout-regression.ps1
#
# Exit code 0 means the thresholds are what rules.json and the README say.
# Exit code 1 means a regression.

$ErrorActionPreference = 'Stop'

$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$engine = Join-Path (Split-Path -Parent $here) 'engine\NetTruder.ps1'
if (-not (Test-Path -LiteralPath $engine)) { throw "engine not found at $engine" }

# Pull the pure threshold function out of the engine. The fanout-math fence
# keeps this in sync with the shipped code.
$src = Get-Content -LiteralPath $engine -Raw
$m = [regex]::Match($src, '(?s)# region fanout-math\s*(.*?)\s*# endregion fanout-math')
if (-not $m.Success) { throw 'fanout-math region not found in engine\NetTruder.ps1' }
Invoke-Expression $m.Groups[1].Value

# Add-Case pins the threshold the engine would use. The alert fires when the
# distinct-host count is >= Threshold, so the number itself is the contract.
$rows = New-Object System.Collections.Generic.List[object]
$script:fail = 0

function Add-Case {
    param(
        [string]$Name,
        [bool]$IsBrowser,
        [int]$Distinct,
        [int]$Browser,
        [int]$Expect,
        [string]$Note
    )
    $got = Get-FanoutThreshold -IsBrowser $IsBrowser -DistinctHosts $Distinct -BrowserHosts $Browser
    $ok = ($got -eq $Expect)
    if (-not $ok) { $script:fail++ }
    $script:rows.Add([pscustomobject]@{
        Case       = $Name
        Browser    = $IsBrowser
        Distinct   = $Distinct
        BrowserMin = $Browser
        Threshold  = $got
        Expected   = $Expect
        Result     = $(if ($ok) { 'ok' } else { 'FAIL' })
        Note       = $Note
    })
}

# Defaults from engine\rules.json: distinctHosts 25, browserHosts 30.
Add-Case 'non-browser 24'      $false 25 30 25 'one below distinctHosts stays silent'
Add-Case 'non-browser 25'      $false 25 30 25 'at distinctHosts it fires'
Add-Case 'browser 29'          $true  25 30 30 'one below browserHosts stays silent'
Add-Case 'browser 30'          $true  25 30 30 'at browserHosts the low-severity alert fires'
Add-Case 'browser, no browserHosts' $true 25 0 25 'missing/zero key falls back to distinctHosts'
Add-Case 'browser, custom 14'  $true  10 14 14 'custom values are honoured'
Add-Case 'non-browser ignores browserHosts' $false 10 14 10 'browserHosts does not affect other processes'

$script:rows | Format-Table -AutoSize Case, Browser, Distinct, BrowserMin, Threshold, Expected, Result

if ($script:fail -gt 0) {
    ''
    'RESULT: {0} check(s) failed.' -f $script:fail
    exit 1
}
''
'RESULT: all checks passed.'
exit 0
