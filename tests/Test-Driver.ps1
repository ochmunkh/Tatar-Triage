<#
    TATAR Triage Toolkit - kernel driver location unit tests (Windows only).

    The drivers module reads where every running and auto-start driver lives
    and whether it is signed. Get-DriverLocationRisk turns a path into a risk
    word: 'user-writable' (a profile, a temp folder, the Recycle Bin), 'shared'
    (ProgramData outside Microsoft's own folder) or '' for an ordinary place.
    It is pure, so the rule is tested without a driver. One live check runs on
    Windows: no driver on a stock system path is called risky.

    Run from the repo root: powershell -NoProfile -File tests\Test-Driver.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
foreach ($fn in 'function Get-DriverImagePath', 'function Get-DriverLocationRisk') {
    $st = $src.IndexOf($fn)
    if ($st -lt 0) { Write-Host "FAIL  '$fn' not found" -ForegroundColor Red; exit 1 }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    Invoke-Expression $src.Substring($st, $i - $st + 1)
}
Write-Host ("Lifted Get-DriverImagePath and Get-DriverLocationRisk from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$D = '')
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  $D" -ForegroundColor Red } }
$cases = @(
    @('C:\Windows\system32\drivers\acpi.sys',                                             '',              'an inbox driver'),
    @('C:\Windows\System32\DriverStore\FileRepository\nv.inf_amd64_1\nvlddmkm.sys',        '',              'a driver from the driver store'),
    @('C:\Program Files\VMware\VMware Tools\vmci.sys',                                     '',              'a vendor driver in Program Files'),
    @('C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\Drivers\WdFilter.sys',    '',              "Defender's own driver folder"),
    @('C:\ProgramData\Vendor\drv.sys',                                                     'shared',        'ProgramData outside Microsoft'),
    @('C:\Users\bob\AppData\Local\Temp\rtcore64.sys',                                      'user-writable', 'a user temp folder'),
    @('C:\Windows\Temp\gdrv.sys',                                                          'user-writable', 'Windows temp'),
    @('C:\Users\Public\x.sys',                                                             'user-writable', 'the public profile'),
    @('C:\$Recycle.Bin\S-1-5-21-1\$R1.sys',                                                'user-writable', 'the Recycle Bin'),
    @('D:\Temp\drv.sys',                                                                   'user-writable', 'a Temp folder on another drive'),
    @('',                                                                                  '',              'no path is not a risk')
)
foreach ($c in $cases) {
    $got = Get-DriverLocationRisk $c[0]
    Check ("{0,-14} {1}" -f $(if ($c[1]) { $c[1] } else { '(ordinary)' }), $c[2]) ($got -eq $c[1]) "got '$got'"
}
$root = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
$env:SystemRoot = $root
Check 'NT form \??\C:\... becomes a path'       ((Get-DriverImagePath '\??\C:\Users\Public\x.sys') -eq 'C:\Users\Public\x.sys')
Check '\SystemRoot\ becomes the Windows folder'  ((Get-DriverImagePath '\SystemRoot\System32\drivers\a.sys') -eq (Join-Path $root 'System32\drivers\a.sys'))
Check 'a path relative to the Windows folder'     ((Get-DriverImagePath 'System32\drivers\b.sys') -eq (Join-Path $root 'System32\drivers\b.sys'))
Check 'quotes are removed'                        ((Get-DriverImagePath '"C:\Program Files\V\c.sys"') -eq 'C:\Program Files\V\c.sys')
Check 'an ordinary path is kept'                  ((Get-DriverImagePath 'C:\Windows\system32\drivers\acpi.sys') -eq 'C:\Windows\system32\drivers\acpi.sys')
Check 'no path is empty'                          ((Get-DriverImagePath '') -eq '')
Check 'the NT form is judged by where it points'  ((Get-DriverLocationRisk (Get-DriverImagePath '\??\C:\Users\Public\x.sys')) -eq 'user-writable')
if ($env:OS -eq 'Windows_NT') {
    $risky = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.PathName -match '(?i)\\Windows\\system32\\drivers\\' -and (Get-DriverLocationRisk $_.PathName) })
    Check 'no driver in system32\drivers is called risky on this host' ($risky.Count -eq 0) ("{0} called risky" -f $risky.Count)
}
Write-Host ''
Write-Host ("driver locations: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
