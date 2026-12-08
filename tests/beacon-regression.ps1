# Regression test for the host monitor beacon heuristic.
#
# Compares the legacy rule (>=6 sessions inside 150 s) with the gap-based rule
# in engine\NetTruder.ps1 against synthetic sequences. Read-only: it starts no
# monitor and touches no network. Run it with:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\beacon-regression.ps1
#
# Exit code 0 means every sequence landed where the rules.json comment says it
# should. Exit code 1 means a regression.

$ErrorActionPreference = 'Stop'

$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$engine = Join-Path (Split-Path -Parent $here) 'engine\NetTruder.ps1'
if (-not (Test-Path -LiteralPath $engine)) { throw "engine not found at $engine" }

# Pull only the pure functions out of the engine. They are fenced with the
# beacon-math markers so this stays in sync with the shipped code.
$src = Get-Content -LiteralPath $engine -Raw
$m = [regex]::Match($src, '(?s)# region beacon-math\s*(.*?)\s*# endregion beacon-math')
if (-not $m.Success) { throw 'beacon-math region not found in engine\NetTruder.ps1' }
Invoke-Expression $m.Groups[1].Value

# The previous rule, reproduced faithfully: keep the stamps inside a 150 s
# window ending at the newest stamp, require six, then test mean and jitter.
function Test-BeaconLegacy {
    param(
        [object[]]$Stamps,
        [int]$WindowSec = 150,
        [int]$MinConnections = 6,
        [double]$MinMeanSec = 8,
        [double]$MaxMeanSec = 200,
        [double]$MaxJitter = 0.30
    )
    $all = @($Stamps | Sort-Object)
    if ($all.Count -lt $MinConnections) { return $null }
    $now = [datetime]$all[$all.Count - 1]
    $kept = @($all | Where-Object { ($now - [datetime]$_).TotalSeconds -le $WindowSec })
    if ($kept.Count -lt $MinConnections) { return $null }
    $gaps = New-Object System.Collections.Generic.List[double]
    for ($i = 1; $i -lt $kept.Count; $i++) {
        $gaps.Add(([datetime]$kept[$i] - [datetime]$kept[$i - 1]).TotalSeconds)
    }
    if ($gaps.Count -lt 3) { return $null }
    $mean = ($gaps | Measure-Object -Average).Average
    if ($mean -lt $MinMeanSec -or $mean -gt $MaxMeanSec) { return $null }
    $var = 0.0
    foreach ($g in $gaps) { $var += [Math]::Pow(($g - $mean), 2) }
    $sd = [Math]::Sqrt($var / $gaps.Count)
    $cv = $sd / $mean
    if ($cv -gt $MaxJitter) { return $null }
    return [pscustomobject]@{ Sessions = $kept.Count; MeanSec = [Math]::Round($mean, 1); Cv = [Math]::Round($cv, 3) }
}

function New-Seq([double[]]$Gaps) {
    $t = [datetime]'2026-12-08T00:00:00'
    $out = New-Object System.Collections.Generic.List[datetime]
    $out.Add($t)
    foreach ($g in $Gaps) { $t = $t.AddSeconds($g); $out.Add($t) }
    return $out.ToArray()
}

# Deterministic pseudo-random gaps so the result is reproducible.
$rnd = New-Object System.Random(42)
$randomGaps = @(1..19 | ForEach-Object { [double](1 + $rnd.NextDouble() * 299) })

# Coefficient-of-variation boundaries. Alternating gaps of 71/129 give a mean
# of 100 and a population sigma of 29, so CV = 0.29 (inside the 0.30 ceiling).
# 69/131 gives CV = 0.31 (outside it). Both stay well clear of the fast band.
$cvInside = @(1..8 | ForEach-Object { if ($_ % 2) { 71.0 } else { 129.0 } })
$cvOutside = @(1..8 | ForEach-Object { if ($_ % 2) { 69.0 } else { 131.0 } })

# A beacon that skips every fourth beat looks jittery: three 10 s gaps then a
# 20 s gap gives mean 12.5 and CV ~0.35, which is above the ceiling. This case
# is encoded as "silent" on purpose so the fragility stays visible.
$skippedFourth = @()
1..3 | ForEach-Object { $skippedFourth += @(10.0, 10.0, 10.0, 20.0) }

$cases = @(
    @{ Name = 'steady 10 s';      Gaps = @(1..14 | ForEach-Object { 10.0 });              Expect = 'steady'; Note = 'control: both rules should fire' }
    @{ Name = 'slow 60 s (C2)';   Gaps = @(1..19 | ForEach-Object { if ($_ % 2) { 58.0 } else { 62.0 } }); Expect = 'steady'; Note = 'real C2 default: old rule cannot see it' }
    @{ Name = 'slow 90 s';        Gaps = @(1..19 | ForEach-Object { if ($_ % 2) { 88.0 } else { 92.0 } }); Expect = 'steady'; Note = 'slow, regular cadence still inside the band' }
    @{ Name = 'slow 45 s';        Gaps = @(1..9  | ForEach-Object { 45.0 });              Expect = 'steady'; Note = 'slow but still regular' }
    @{ Name = 'slow 300 s';       Gaps = @(1..6  | ForEach-Object { 300.0 });             Expect = 'steady'; Note = 'one connection every five minutes' }
    @{ Name = 'fast 5 s';         Gaps = @(1..24 | ForEach-Object { 5.0 + (($_ % 3) - 1) * 0.2 }); Expect = 'fast'; Note = 'old mean floor of 8 s excluded it' }
    @{ Name = 'CV 0.29 (inside)'; Gaps = $cvInside;                                      Expect = 'steady'; Note = 'just inside the 0.30 ceiling' }
    @{ Name = 'CV 0.31 (outside)'; Gaps = $cvOutside;                                    Expect = 'none';   Note = 'just outside the ceiling: threshold, not accident' }
    @{ Name = 'skipped 4th beat'; Gaps = $skippedFourth;                                 Expect = 'none';   Note = 'known fragility: a skipped beat pushes CV over 0.30' }
    @{ Name = 'random 1-300 s';   Gaps = $randomGaps;                                    Expect = 'none';   Note = 'false-positive control: jitter must keep it quiet' }
    @{ Name = 'burst then idle';  Gaps = @((1..15 | ForEach-Object { 0.2 }) + 600.0);     Expect = 'none';   Note = 'false-positive control: browser-like burst' }
    @{ Name = 'chatty 1 s poller'; Gaps = @(1..30 | ForEach-Object { 1.0 });              Expect = 'none';   Note = 'false-positive control: below the fast band floor' }
)

$rows = New-Object System.Collections.Generic.List[object]
$fail = 0

foreach ($c in $cases) {
    $stamps = New-Seq $c.Gaps

    $legacy = Test-BeaconLegacy -Stamps $stamps

    $steady = Test-BeaconCadence -Stamps $stamps -MinGaps 5 -MinMeanSec 8 -MaxMeanSec 300 -MaxJitter 0.30
    $fast = $null
    if (-not $steady) {
        $fast = Test-BeaconCadence -Stamps $stamps -MinGaps 20 -MinMeanSec 2 -MaxMeanSec 8 -MaxJitter 0.25
    }

    $new = 'none'
    if ($steady) { $new = 'steady' } elseif ($fast) { $new = 'fast' }

    $ok = ($new -eq $c.Expect)
    if (-not $ok) { $fail++ }

    $rows.Add([pscustomobject]@{
        Sequence = $c.Name
        Gaps     = $c.Gaps.Count
        Legacy   = $(if ($legacy) { 'ALERT' } else { 'silent' })
        New      = $(if ($new -eq 'none') { 'silent' } else { 'ALERT/' + $new })
        Expected = $c.Expect
        Result   = $(if ($ok) { 'ok' } else { 'FAIL' })
        Note     = $c.Note
    })
}

$rows | Format-Table -AutoSize Sequence, Gaps, Legacy, New, Expected, Result

# --- LRU eviction: a beacon must survive a spray above the cap ---
$last = @{}
$base = [datetime]'2026-12-08T00:00:00'
for ($i = 1; $i -le 899; $i++) {
    $last[('10.0.{0}.{1}' -f [int][math]::Floor($i / 250), ($i % 250))] = $base.AddSeconds($i)
}
$beaconIp = '203.0.113.9'
$last[$beaconIp] = $base.AddSeconds(5000)   # newest: the one that must not be evicted

$victims = @(Get-LruVictims -Last $last -Cap 800)
$survives = -not ($victims -contains $beaconIp)
$remaining = $last.Count - $victims.Count
$lruOk = $survives -and ($remaining -le 800) -and ($victims.Count -lt $last.Count)
if (-not $lruOk) { $fail++ }

""
"LRU eviction: {0} addresses, {1} evicted, {2} remain, beacon kept: {3}  [{4}]" -f `
    $last.Count, $victims.Count, $remaining, $survives, $(if ($lruOk) { 'ok' } else { 'FAIL' })

# --- LRU at exactly the cap: nothing should be evicted ---
$capLast = @{}
for ($i = 1; $i -le 800; $i++) {
    $capLast[('10.1.{0}.{1}' -f [int][math]::Floor(($i - 1) / 250), (($i - 1) % 250))] = $base.AddSeconds($i)
}
$capVictims = @(Get-LruVictims -Last $capLast -Cap 800)
$capOk = ($capVictims.Count -eq 0) -and ($capLast.Count -eq 800)
if (-not $capOk) { $fail++ }

"LRU at cap:   {0} addresses, {1} evicted (expected 0)  [{2}]" -f `
    $capLast.Count, $capVictims.Count, $(if ($capOk) { 'ok' } else { 'FAIL' })

""
if ($fail -gt 0) {
    "RESULT: $fail check(s) failed."
    exit 1
}
"RESULT: all checks passed."
exit 0
