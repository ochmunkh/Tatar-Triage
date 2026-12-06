<#
    TATAR Triage Toolkit - IFEO number unit tests (Windows only).

    The persistence module reports a SilentProcessExit monitor as armed when
    the program's IFEO GlobalFlag has 0x200 and ReportingMode has bit 1.
    Both values are found as a DWORD and as a string, in decimal or 0x hex;
    Get-IfeoNumber reads all three and gives 0 for anything else, so a value
    it cannot read never arms a monitor by accident.

    Run from the repo root: powershell -NoProfile -File tests\Test-IfeoNumber.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-IfeoNumber')
if ($st -lt 0) { Write-Host 'FAIL  Get-IfeoNumber not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-IfeoNumber from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

Check 'a DWORD'                          (Get-IfeoNumber ([int]512))   512
Check 'a decimal string'                 (Get-IfeoNumber '512')        512
Check 'a hex string'                     (Get-IfeoNumber '0x200')      512
Check 'hex with capitals and spaces'     (Get-IfeoNumber ' 0X200 ')    512
Check 'no value'                         (Get-IfeoNumber $null)        0
Check 'an empty string'                  (Get-IfeoNumber '')           0
Check 'text is 0, not an error'          (Get-IfeoNumber 'enabled')    0
Check 'a negative number is not read'    (Get-IfeoNumber '-1')         0
Check '0x200 has the monitor bit'        (((Get-IfeoNumber '0x200') -band 0x200) -ne 0) $true
Check '0x100 does not'                   (((Get-IfeoNumber '0x100') -band 0x200) -ne 0) $false

Write-Host ''
Write-Host ("Get-IfeoNumber: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
