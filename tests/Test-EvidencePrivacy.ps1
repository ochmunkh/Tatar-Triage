<#
    TATAR Triage Toolkit - evidence folder privacy unit tests (Windows only).

    The collector makes its evidence folder private with an ACL. FAT32 and
    exFAT have no ACL, and a Set-Acl that throws leaves the folder as it was;
    both used to pass in silence. Get-EvidencePrivacyNote turns either into a
    note for the run, and NTFS with no error into ''. The Linux edition's check
    is held to the same idea in tests/test-evidence-private.sh.

    Run from the repo root: powershell -NoProfile -File tests\Test-EvidencePrivacy.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-EvidencePrivacyNote')
if ($st -lt 0) { Write-Host 'FAIL  Get-EvidencePrivacyNote not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-EvidencePrivacyNote from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$Got)
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  got [$Got]" -ForegroundColor Red } }

$n = Get-EvidencePrivacyNote -FileSystem 'NTFS' -AclError ''
Check 'NTFS, ACL applied: no note' ($n -eq '') $n
$n = Get-EvidencePrivacyNote -FileSystem 'ReFS' -AclError ''
Check 'ReFS, ACL applied: no note' ($n -eq '') $n
foreach ($fs in 'FAT32', 'exFAT', 'FAT', 'FAT16') {
    $n = Get-EvidencePrivacyNote -FileSystem $fs -AclError ''
    Check "$fs : a note, even though Set-Acl raised nothing" ($n -match 'could NOT be made private' -and $n -match [regex]::Escape($fs) -and $n -match 'no access control list') $n
}
$n = Get-EvidencePrivacyNote -FileSystem '' -AclError 'Access is denied'
Check 'unknown volume (a share), Set-Acl threw: a note with the error' ($n -match 'could NOT be made private' -and $n -match 'Access is denied' -and $n -notmatch 'on this') $n
$n = Get-EvidencePrivacyNote -FileSystem 'NTFS' -AclError 'Some error'
Check 'NTFS but Set-Acl threw: a note naming the volume' ($n -match 'on this NTFS volume' -and $n -match 'Some error') $n
$n = Get-EvidencePrivacyNote -FileSystem 'fat32' -AclError ''
Check 'file system names compare without case' ($n -match 'could NOT be made private') $n

Write-Host ''
Write-Host ("evidence privacy: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
