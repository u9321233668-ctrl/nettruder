<#
    Invoke-XwizardCheck.ps1
    Read-only CLSID resolution for an xwizard.exe "RunWizard {GUID}" launch.

    What it does
    ------------
    * Resolves the CLSID the way COM does for the current user: HKCU first,
      then HKLM, then the 32-bit Wow6432Node view.
    * Prints the InprocServer32 / LocalServer32 image path, whether the file
      exists, and the Authenticode status and signer.
    * Reports a verdict. It never loads the COM object and, by default, never
      changes the registry.

    What it does not do
    -------------------
    * It does not prove the CLSID is malicious. A valid Microsoft signature on
      an inbox DLL is normal; the signal is that xwizard was used to reach it.
    * -RemoveKey is opt-in, requires -Yes and elevation, exports a backup first,
      and deletes only the named CLSID key. It does not touch files.

    Usage
    -----
      powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-XwizardCheck.ps1 -Guid "{00000000-0000-0000-0000-000000000000}"
      powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-XwizardCheck.ps1 -Guid "{...}" -Json
      powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-XwizardCheck.ps1 -Guid "{...}" -RemoveKey -Yes

    Run only on a host you are authorised to inspect.
#>
[CmdletBinding()]
param(
    [string]$Guid = '',
    [switch]$RemoveKey,
    [switch]$Yes,
    [switch]$OpenSecurity,
    [switch]$Json
)

$ErrorActionPreference = 'Continue'

function Get-GuidFromText {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $m = [regex]::Match($Text, '(?i)\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}')
    if ($m.Success) { return $m.Value.ToUpperInvariant() }
    $m = [regex]::Match($Text, '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b')
    if ($m.Success) { return ('{' + $m.Value.ToUpperInvariant() + '}') }
    return ''
}

function Get-ComImagePath {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $v = $Value.Trim()
    if ($v.StartsWith('"')) {
        $end = $v.IndexOf('"', 1)
        if ($end -gt 1) { $v = $v.Substring(1, $end - 1) }
    } else {
        $m = [regex]::Match($v, '(?i)^(.+?\.(?:exe|dll))(?=\s|,|$)')
        if ($m.Success) { $v = $m.Groups[1].Value } else { $v = ($v -split '\s+')[0] }
    }
    return [Environment]::ExpandEnvironmentVariables($v)
}

function Test-Elevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# If no GUID was supplied, read it from a live xwizard command line. This is a
# convenience for the moment of triage, not a background monitor.
if (-not $Guid) {
    $seen = @()
    foreach ($p in @(Get-Process -Name 'xwizard' -ErrorAction SilentlyContinue)) {
        $cmd = ''
        try {
            $c = Get-CimInstance Win32_Process -Filter ("ProcessId=" + $p.Id) -ErrorAction Stop
            if ($c) { $cmd = [string]$c.CommandLine }
        } catch { }
        $g = Get-GuidFromText $cmd
        if ($g -and ($seen -notcontains $g)) { $seen += $g }
    }
    if ($seen.Count -eq 1) { $Guid = $seen[0] }
    elseif ($seen.Count -gt 1) {
        Write-Host 'More than one xwizard CLSID is present. Re-run with -Guid for the one you are triaging:' -ForegroundColor Yellow
        $seen | ForEach-Object { Write-Host ('  ' + $_) }
        exit 1
    } else {
        Write-Host 'No xwizard process and no -Guid was supplied.' -ForegroundColor Yellow
        Write-Host 'Usage: Invoke-XwizardCheck.ps1 -Guid "{8-4-4-4-12}"'
        exit 1
    }
}

$g = Get-GuidFromText $Guid
if (-not $g) {
    Write-Host ('Not a GUID: ' + $Guid) -ForegroundColor Red
    exit 1
}

$roots = @(
    [pscustomobject]@{ hive = 'HKCU'; reg = ('HKCU\Software\Classes\CLSID\' + $g); path = ('Registry::HKEY_CURRENT_USER\Software\Classes\CLSID\' + $g) },
    [pscustomobject]@{ hive = 'HKLM'; reg = ('HKLM\Software\Classes\CLSID\' + $g); path = ('Registry::HKEY_LOCAL_MACHINE\Software\Classes\CLSID\' + $g) },
    [pscustomobject]@{ hive = 'HKLM-Wow64'; reg = ('HKLM\Software\Wow6432Node\Classes\CLSID\' + $g); path = ('Registry::HKEY_LOCAL_MACHINE\Software\Wow6432Node\Classes\CLSID\' + $g) }
)

$servers = @()
foreach ($root in $roots) {
    foreach ($kind in @('InprocServer32', 'LocalServer32')) {
        $key = $root.path + '\' + $kind
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $raw = ''
        try {
            $item = Get-Item -LiteralPath $key -ErrorAction Stop
            $raw = [string]$item.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } catch { }
        $img = Get-ComImagePath $raw
        $exists = $false
        if ($img) { try { $exists = Test-Path -LiteralPath $img -PathType Leaf } catch { } }
        $sig = 'Not checked'
        $signer = ''
        $sigOk = $false
        if ($exists) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $img -ErrorAction Stop
                $sig = [string]$s.Status
                if ($s.SignerCertificate) { $signer = [string]$s.SignerCertificate.Subject }
                $sigOk = ($sig -eq 'Valid')
            } catch { $sig = 'Unreadable' }
        } elseif ($img) { $sig = 'File missing' }
        $servers += [pscustomobject]@{
            hive = $root.hive
            kind = $kind
            reg = ($root.reg + '\' + $kind)
            raw = $raw
            path = $img
            exists = $exists
            signature = $sig
            signer = $signer
            signedOk = $sigOk
        }
    }
}

$sev = 'med'
if ($servers.Count -eq 0) {
    $verdict = 'CLSID is not registered under HKCU or HKLM. The launch cannot create the object; the key may already be removed or the GUID is being probed.'
    $sev = 'low'
} elseif (@($servers | Where-Object { -not $_.exists -or -not $_.signedOk }).Count -gt 0) {
    $verdict = 'Registered, but at least one image is missing, unsigned or has an invalid signature. Treat the host as suspicious until the object is identified.'
    $sev = 'high'
} else {
    $verdict = 'Registered and every image is signed. A valid signature proves the file is intact and names a publisher; it does not prove this CLSID is approved or expected.'
}
$ms = @($servers | Where-Object { $_.signedOk -and $_.signer -match '(?i)Microsoft' })
if ($ms.Count -gt 0) {
    $verdict = $verdict + ' At least one image carries a Microsoft signature, so start from "inbox component used oddly" rather than "malware file".'
}

$report = [pscustomobject]@{
    guid = $g
    found = ($servers.Count -gt 0)
    severity = $sev
    verdict = $verdict
    servers = @($servers)
    checkedAt = (Get-Date).ToString('o')
}

if ($Json) {
    $report | ConvertTo-Json -Depth 6
} else {
    Write-Host ''
    Write-Host ('CLSID ' + $g) -ForegroundColor Cyan
    Write-Host 'Read-only: the COM object is not loaded.' -ForegroundColor DarkGray
    Write-Host ''
    if ($servers.Count -eq 0) {
        Write-Host '  not registered in HKCU, HKLM or HKLM\Wow6432Node' -ForegroundColor Yellow
    } else {
        $servers | Format-Table hive, kind, exists, signature, path -AutoSize | Out-String -Width 240 | Write-Host
        foreach ($s in $servers) {
            if ($s.signer) { Write-Host ('  signer: ' + $s.signer) -ForegroundColor DarkGray }
            Write-Host ('  key   : ' + $s.reg) -ForegroundColor DarkGray
        }
    }
    $colour = 'Gray'
    if ($sev -eq 'high') { $colour = 'Red' } elseif ($sev -eq 'low') { $colour = 'Yellow' }
    Write-Host ''
    Write-Host ('VERDICT (' + $sev + '): ' + $verdict) -ForegroundColor $colour
    Write-Host 'Isolate the host before removing anything. Preserve the command line, image hash and key export.' -ForegroundColor DarkGray
}

if ($OpenSecurity) {
    try { Start-Process 'windowsdefender://appbrowser' | Out-Null } catch { Write-Host ('Could not open Windows Security: ' + $_.Exception.Message) -ForegroundColor Yellow }
}

if ($RemoveKey) {
    if (-not $Yes) {
        Write-Host ''
        Write-Host 'Refusing to delete: -RemoveKey requires -Yes. Export and review the key first.' -ForegroundColor Yellow
        exit 2
    }
    if (-not (Test-Elevated)) {
        Write-Host ''
        Write-Host 'Refusing to delete: this session is not elevated. Re-run from an elevated PowerShell.' -ForegroundColor Yellow
        exit 2
    }
    if ($servers.Count -eq 0) {
        Write-Host 'Nothing to remove: the CLSID is not registered.' -ForegroundColor Yellow
        exit 0
    }
    $backupDir = Join-Path $env:LOCALAPPDATA 'NetTruder\backups'
    try { New-Item -ItemType Directory -Path $backupDir -Force -ErrorAction Stop | Out-Null } catch { }
    $targets = @($servers | ForEach-Object { $_.hive } | Select-Object -Unique)
    foreach ($h in $targets) {
        $root = @($roots | Where-Object { $_.hive -eq $h })[0]
        $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $file = Join-Path $backupDir ('clsid-' + $g + '-' + $stamp + '.reg')
        & reg.exe export $root.reg $file /y | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host ('Export failed for ' + $root.reg + '; not deleting.') -ForegroundColor Red
            continue
        }
        Write-Host ('Backed up ' + $root.reg + ' -> ' + $file) -ForegroundColor DarkGray
        & reg.exe delete $root.reg /f | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host ('Removed ' + $root.reg) -ForegroundColor Green
        } else {
            Write-Host ('Delete failed for ' + $root.reg) -ForegroundColor Red
        }
    }
    Write-Host ''
    Write-Host 'Re-run without -RemoveKey to confirm the key is gone. If it returns, find the recreating process.' -ForegroundColor Yellow
    Write-Host 'Enable app control: Windows Security > App & browser control, or a WDAC/AppLocker policy.' -ForegroundColor Yellow
}
