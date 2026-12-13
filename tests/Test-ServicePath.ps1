<#
    TATAR Triage Toolkit - service ImagePath unit tests (Windows edition).

    A service ImagePath is a COMMAND LINE, not a path:
    'C:\Windows\system32\svchost.exe -k netsvcs' is the normal form. Three
    checks depend on pulling the executable back out of it - the SHA-256 feed
    in `hashes`, and the unquoted-path and user-writable-location findings in
    `privesc` - and all three were wrong in the same way, because stripping
    surrounding quotes leaves the arguments attached.

    The contract tests in Invoke-Tests.ps1 cannot see this: the modules that
    use it need Win32_Service and so never run off Windows. These tests call
    the parser itself against a table, so a regression names the exact case.

    Get-ServiceImagePath is lifted out of the collector by text rather than dot
    sourcing it: dot sourcing Tatar.ps1 would run a collection.

    Run from the repo root:
        pwsh -NoProfile -File tests/Test-ServicePath.ps1

    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\service-path-cases.tsv')
)

$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0

# ---- lift Get-ServiceImagePath out of the collector -------------------------
$src   = [IO.File]::ReadAllText($Collector)
$start = $src.IndexOf('function Get-ServiceImagePath')
if ($start -lt 0) { Write-Host 'FAIL  Get-ServiceImagePath not found in the collector' -ForegroundColor Red; exit 1 }

$depth = 0; $i = $src.IndexOf('{', $start); $open = $i
while ($i -lt $src.Length) {
    if     ($src[$i] -eq '{') { $depth++ }
    elseif ($src[$i] -eq '}') { $depth--; if ($depth -eq 0) { break } }
    $i++
}
if ($depth -ne 0) { Write-Host 'FAIL  could not delimit Get-ServiceImagePath' -ForegroundColor Red; exit 1 }
Invoke-Expression $src.Substring($start, $i - $start + 1)
Write-Host ("Lifted Get-ServiceImagePath from {0} ({1} chars)" -f (Split-Path $Collector -Leaf), ($i - $open))
Write-Host ''

# ---- run the case table -----------------------------------------------------
foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if ($line -match '^\s*#' -or $line.Trim() -eq '') { continue }
    $f = $line -split "`t"
    if ($f.Count -lt 2) { continue }
    $pathName = $f[0]; $expect = $f[1]
    $note     = if ($f.Count -gt 2) { $f[2] } else { '' }

    $got = Get-ServiceImagePath $pathName
    $shown = if ($null -eq $got) { '(none)' } else { $got }

    if ($shown -ceq $expect) {
        $pass++
        Write-Host ("  PASS  {0}" -f $pathName) -ForegroundColor Green
    } else {
        $fail++
        Write-Host ("  FAIL  {0}" -f $pathName) -ForegroundColor Red
        Write-Host ("        expected [{0}], got [{1}]  --  {2}" -f $expect, $shown, $note) -ForegroundColor Red
    }
}

# ---- degenerate input the table cannot express ------------------------------
# Win32_Service.PathName is null for a service whose registration is damaged,
# and the callers pipe it in unguarded.
foreach ($case in @(@{ N = 'null PathName'; V = $null }, @{ N = 'empty PathName'; V = '' }, @{ N = 'whitespace PathName'; V = '   ' })) {
    $got = Get-ServiceImagePath $case.V
    if ($null -eq $got) {
        $pass++
        Write-Host ("  PASS  {0} returns null" -f $case.N) -ForegroundColor Green
    } else {
        $fail++
        Write-Host ("  FAIL  {0} returns null  got [{1}]" -f $case.N, $got) -ForegroundColor Red
    }
}

# ---- the unusual-path rule reads the exe, not the arguments (#12) -----------
# The indicators module matches 'temp|appdata|\programdata\...|\users\'. Run
# against the whole ImagePath it flagged a service whose binary is in Program
# Files because an ARGUMENT named a temp path: SQL Server's
# MSSQLLaunchpad$SQLEXPRESS was an "unusual binary path" on every run of a
# developer PC. The rule now runs on Get-ServiceImagePath's output.
Write-Host ''
Write-Host 'Unusual binary path: the rule reads the executable only'
$oddRx = 'temp|appdata|\\programdata\\[^\\]+\.exe|\\users\\'
function Test-Odd { param([string]$L, [string]$ImagePath, [bool]$Want)
    $exe = Get-ServiceImagePath $ImagePath
    $got = [bool]($exe -and ($exe -imatch $oddRx))
    if ($got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$got]" -ForegroundColor Red } }

$launchpad = '"C:\Program Files\Microsoft SQL Server\MSSQL17.SQLEXPRESS\MSSQL\Binn\launchpad.exe" -launcher ExtHost -pipename sqlsatellitelaunch -timeout 600000 -logPath "C:\Program Files\Microsoft SQL Server\MSSQL17.SQLEXPRESS\MSSQL\Log\ExtensibilityLog" -workingDir "C:\Windows\Temp\SQLSatellite"'
Test-Odd 'Launchpad: a temp path in the ARGUMENTS does not flag it' $launchpad $false
Test-Odd 'a binary really under Temp still flags' '"C:\Windows\Temp\evil.exe" -run' $true
Test-Odd 'a binary under a user profile still flags' 'C:\Users\bob\AppData\Local\x.exe' $true
Test-Odd 'svchost with arguments does not flag' 'C:\Windows\system32\svchost.exe -k netsvcs' $false
Test-Odd 'an ordinary Program Files service does not flag' '"C:\Program Files\App\app.exe" -service' $false
Test-Odd 'ProgramData directly under the root still flags' 'C:\ProgramData\thing.exe' $true
# The regression this guards: judged on the whole command line, Launchpad WOULD
# have been flagged. If that stops being true the test above proves nothing.
if ($launchpad -imatch $oddRx) {
    $pass++; Write-Host '  PASS  the whole-ImagePath rule would indeed have flagged Launchpad' -ForegroundColor Green
} else {
    $fail++; Write-Host '  FAIL  the Launchpad fixture no longer reproduces the old false positive' -ForegroundColor Red
}

# ---- service SIDs in event 4732 (roadmap 1.17.4 #13) ------------------------
# A member added to a local group is logged by SID. A service SID read like an
# unknown principal: SQL Server adding NT SERVICE\MSSQL$SQLEXPRESS to Backup
# Operators came out as a bare S-1-5-80-3880718306-... Only S-1-5-80 and the
# built-in S-1-5-{18,19,20} are translated, and a domain SID never is, because
# translating one would send a lookup to a domain controller.
$sidStart = $src.IndexOf('function Resolve-ServiceSid')
if ($sidStart -lt 0) {
    Write-Host 'FAIL  Resolve-ServiceSid not found in the collector' -ForegroundColor Red; exit 1
}
$depth = 0; $i = $src.IndexOf('{', $sidStart)
while ($i -lt $src.Length) {
    if     ($src[$i] -eq '{') { $depth++ }
    elseif ($src[$i] -eq '}') { $depth--; if ($depth -eq 0) { break } }
    $i++
}
Invoke-Expression $src.Substring($sidStart, $i - $sidStart + 1)
Write-Host ''
Write-Host 'Resolve-ServiceSid'
function Test-Sid { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

Test-Sid 'a domain SID is never translated (no DC lookup)' (Resolve-ServiceSid 'S-1-5-21-1-2-3-1001') ''
Test-Sid 'a built-in group SID is not a service SID'       (Resolve-ServiceSid 'S-1-5-32-544') ''
Test-Sid 'text that is not a SID'                          (Resolve-ServiceSid 'not-a-sid') ''
Test-Sid 'an empty value'                                  (Resolve-ServiceSid '') ''
Test-Sid 'a well-formed but unknown service SID'           (Resolve-ServiceSid 'S-1-5-80-1-2-3-4-5') ''
Test-Sid 'LocalSystem resolves'                            (Resolve-ServiceSid 'S-1-5-18') 'NT AUTHORITY\SYSTEM'
# A real service SID from this host, so the test does not hard-code a value
# that differs per machine. TrustedInstaller exists on every supported Windows.
try {
    $tiSid = (New-Object Security.Principal.NTAccount('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value
    Test-Sid 'a real service SID becomes NT SERVICE\name'  (Resolve-ServiceSid $tiSid) 'NT SERVICE\TrustedInstaller'
    Test-Sid 'that SID really is an S-1-5-80 one'          ($tiSid -like 'S-1-5-80-*') $true
} catch {
    Write-Host '  SKIP  TrustedInstaller has no service SID on this host' -ForegroundColor Yellow
}

Write-Host ''
Write-Host ("Service ImagePath: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
