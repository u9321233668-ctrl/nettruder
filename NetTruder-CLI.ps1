<#
    NetTruder CLI launcher.
    Runs engine\NetTruder.ps1 in a normal user context, without mshta.exe and
    without Windows Script Host. Use this when the endpoint refuses the UI's
    mshta -> powershell launch, or when you want the engine without the UI.

    Examples:
      .\NetTruder-CLI.cmd
      .\NetTruder-CLI.cmd status
      .\NetTruder-CLI.cmd processes
      .\NetTruder-CLI.cmd scan 192.168.0.0/24
      .\NetTruder-CLI.cmd codeaudit "C:\path\to\project"
      .\NetTruder-CLI.cmd comcheck "{00021401-0000-0000-C000-000000000046}"
      .\NetTruder-CLI.cmd webscan http://127.0.0.1:8080
      .\NetTruder-CLI.cmd shell "ipconfig /all"

    This does not disable a control and does not route around one. It simply
    starts the engine the way a normal user command does.
#>
[CmdletBinding()]
param(
    [string]$Action = 'status',
    [string]$Value = ''
)

$ErrorActionPreference = 'Stop'

$engine = Join-Path $PSScriptRoot 'engine\NetTruder.ps1'
if (-not (Test-Path -LiteralPath $engine)) {
    Write-Error "Engine not found: $engine"
    exit 2
}

$runId = 'cli-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + (Get-Random -Maximum 9999)
$runs = Join-Path $env:LOCALAPPDATA 'NetTruder\runs'
New-Item -ItemType Directory -Force -Path $runs | Out-Null
$events = Join-Path $runs ("{0}.events.ndjson" -f $runId)

$engineParams = @{ Action = $Action; RunId = $runId }
switch ($Action.ToLowerInvariant()) {
    'scan'       { $engineParams.Targets   = $Value }
    'codeaudit'  { $engineParams.Path      = $Value }
    'coderead'   { $engineParams.Path      = $Value }
    'codewrite'  { $engineParams.Path      = $Value }
    'comcheck'   { $engineParams.Guid      = $Value }
    'webscan'    { $engineParams.Url       = $Value }
    'shell'      { $engineParams.CmdLine   = $Value }
    'claimcheck' { $engineParams.ClaimText = $Value }
    'block'      { $engineParams.RemoteIp  = $Value }
    'unblock'    { $engineParams.RemoteIp  = $Value }
    'release'    { $engineParams.RemoteIp  = $Value }
    'watch'      { if ($Value) { $engineParams.RemoteIp = $Value } }
    'triage'     { if ($Value) { $engineParams.ItemId = $Value } }
    default      { }
}

& $engine @engineParams

Write-Host ''
Write-Host ("Events: {0}" -f $events)
if (Test-Path -LiteralPath $events) {
    Get-Content -LiteralPath $events
} else {
    Write-Host 'No event file was written.'
}
