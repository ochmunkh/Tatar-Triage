<#
    TATAR Triage Toolkit - where a WSL distribution is kept (Test-WslUsualPath).
    A distribution imported into a shared or temporary folder is a lead; one in
    the user's own folders or where the Store puts it is not. Lifted out of the
    collector by text.

    Run from the repo root:  powershell -NoProfile -File tests\Test-Wsl.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Test-WslUsualPath')
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
. ([scriptblock]::Create($src.Substring($st, $i - $st + 1)))
$lad = 'C:\Users\alice\AppData\Local'; $prof = 'C:\Users\alice'
function Check([string]$Name, [string]$Base, [bool]$Want) {
    $got = Test-WslUsualPath -BasePath $Base -LocalAppData $lad -UserProfile $prof
    if ($got -eq $Want) { $script:pass++; Write-Host "  PASS  $Name" } else { $script:fail++; Write-Host "  FAIL  $Name (got $got)" -ForegroundColor Red }
}
Check 'Store package folder is usual'           'C:\Users\alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState' $true
Check 'the \\?\ prefix is ignored'              '\\?\C:\Users\alice\AppData\Local\Packages\X\LocalState' $true
Check 'wsl --install folder is usual'           'C:\Users\alice\AppData\Local\wsl\{0123}' $true
Check 'an import under the profile is usual'    'C:\Users\alice\WSL\kali' $true
Check 'an import under Temp is a lead'          'C:\Users\alice\AppData\Local\Temp\d' $false
Check 'ProgramData is a lead'                   'C:\ProgramData\svc\distro' $false
Check 'Users\Public is a lead'                  'C:\Users\Public\Libraries\l' $false
Check 'another user''s profile is a lead'        'C:\Users\bob\WSL\x' $false
Check 'a name that only starts like the profile' 'C:\Users\alice2\WSL\x' $false
Check 'an empty path is not judged'             '' $true
Write-Host ("wsl: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
