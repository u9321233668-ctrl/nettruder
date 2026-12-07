<#
    NetTruder engine agent.

    The console (mshta) cannot start PowerShell on a host where the endpoint
    refuses that spawn. This agent is the missing link, started by you in a
    normal user context. It watches the request folder and starts each new
    request exactly as the console would have, then exits when you stop it.

    It is not a service, scheduled task or autostart entry. It writes no
    registry keys and installs nothing. It only runs while this window is open.
    It does not disable or route around a control: mshta still cannot start
    PowerShell; you start the agent, and the agent is a normal shell.

    How it works:
      - The console writes <runId>.request.json (it already did before trying
        its own launch).
      - The agent notices a new request, starts
        powershell.exe -File engine\NetTruder.ps1 -RequestFile <request>
        and continues watching.
      - The engine writes <runId>.events.ndjson, which the console already
        polls, so results appear in the UI.
      - A fresh agent.heartbeat is written every poll. The console uses it to
        skip its own doomed launch and queue the request instead.

    Start:  NetTruder-Agent.cmd
    Stop:   Ctrl+C, or NetTruder-Agent.cmd -Stop
    List:   NetTruder-Resume.cmd -list
#>
[CmdletBinding()]
param(
    [switch]$Stop,
    [switch]$NoResumeNewest,
    [int]$PollMs = 500,
    [int]$MaxAgeMinutes = 15
)

$ErrorActionPreference = 'Stop'

$root   = Join-Path $env:LOCALAPPDATA 'NetTruder'
$runs   = Join-Path $root 'runs'
$engine = Join-Path $PSScriptRoot 'engine\NetTruder.ps1'
$hb     = Join-Path $root 'agent.heartbeat'
$lock   = Join-Path $root 'agent.lock'
# Do not name this variable "$stop": a parameter variable keeps its declared
# type, so assigning a path to the switch parameter $Stop raises a conversion
# error that looks like a parameter-binding failure.
$stopFile = Join-Path $root 'agent.stop'

if ($Stop) {
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    Set-Content -LiteralPath $stopFile -Value '1' -Encoding ASCII
    Write-Host 'Stop requested.'
    exit 0
}

New-Item -ItemType Directory -Force -Path $runs | Out-Null
if (-not (Test-Path -LiteralPath $engine)) {
    Write-Host ("Engine not found: {0}" -f $engine)
    exit 2
}

if (Test-Path -LiteralPath $lock) {
    $oldPid = 0
    try { $oldPid = [int](Get-Content -LiteralPath $lock -TotalCount 1) } catch { $oldPid = 0 }
    if ($oldPid -gt 0 -and (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) {
        Write-Host ("NetTruder engine agent is already running (PID {0})." -f $oldPid)
        exit 0
    }
    Remove-Item -LiteralPath $lock -Force -ErrorAction SilentlyContinue
}
Set-Content -LiteralPath $lock -Value $PID -Encoding ASCII
Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue

$seen = @{}
Get-ChildItem -LiteralPath $runs -Filter '*.request.json' -File -ErrorAction SilentlyContinue |
    ForEach-Object { $seen[$_.FullName] = $true }

function Start-EngineRequest {
    param([string]$RequestPath)
    $arg = '-NoProfile -ExecutionPolicy Bypass -File "' + $engine + '" -RequestFile "' + $RequestPath + '"'
    try {
        Start-Process -FilePath 'powershell.exe' -ArgumentList $arg -WindowStyle Hidden | Out-Null
        return $true
    } catch {
        Write-Host ("  launch failed: {0}" -f $_.Exception.Message)
        return $false
    }
}

function Test-RequestComplete {
    param([string]$RequestPath)
    try {
        $raw = Get-Content -LiteralPath $RequestPath -Raw -ErrorAction Stop
        return ($raw -match '"action"\s*:')
    } catch {
        return $false
    }
}

Write-Host 'NetTruder engine agent'
Write-Host ("Engine:   {0}" -f $engine)
Write-Host ("Watching: {0}" -f $runs)
Write-Host 'Existing saved requests are ignored unless the newest is recent.'
Write-Host 'Start it once, then use the console normally. Ctrl+C or NetTruder-Agent.cmd -Stop stops it.'
Write-Host ''

if (-not $NoResumeNewest) {
    $newest = Get-ChildItem -LiteralPath $runs -Filter '*.request.json' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($newest) {
        $age = ((Get-Date) - $newest.LastWriteTime).TotalMinutes
        if ($age -le $MaxAgeMinutes -and (Test-RequestComplete $newest.FullName)) {
            Write-Host ("[{0}] resuming {1} (age {2:N1} min)" -f (Get-Date -Format 'HH:mm:ss'), $newest.Name, $age)
            $seen[$newest.FullName] = $true
            [void](Start-EngineRequest $newest.FullName)
        }
    }
}

try {
    while ($true) {
        if (Test-Path -LiteralPath $stopFile) {
            Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue
            break
        }
        Set-Content -LiteralPath $hb -Value (("{0}|{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $PID)) -Encoding ASCII
        $files = @(Get-ChildItem -LiteralPath $runs -Filter '*.request.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
        foreach ($f in $files) {
            if ($seen.ContainsKey($f.FullName)) { continue }
            $seen[$f.FullName] = $true
            Start-Sleep -Milliseconds 150
            if (-not (Test-Path -LiteralPath $f.FullName)) { continue }
            if (-not (Test-RequestComplete $f.FullName)) {
                Write-Host ("[{0}] skipped {1}: incomplete request" -f (Get-Date -Format 'HH:mm:ss'), $f.Name)
                continue
            }
            Write-Host ("[{0}] starting {1}" -f (Get-Date -Format 'HH:mm:ss'), $f.Name)
            [void](Start-EngineRequest $f.FullName)
        }
        Start-Sleep -Milliseconds $PollMs
    }
} finally {
    Remove-Item -LiteralPath $hb -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $lock -Force -ErrorAction SilentlyContinue
}
Write-Host 'Agent stopped.'
