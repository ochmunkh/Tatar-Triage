<#
    TATAR Triage Toolkit - unit tests for the Windows-only module fixes that
    have a Linux-testable surface.

    The modules those fixes live in need Win32_*, Get-WinEvent and the registry
    providers, so they never execute off Windows and the contract tests in
    Invoke-Tests.ps1 cannot see any of this. What CAN be tested here is the part
    of each fix that is pure: a classification function that only reads an
    ErrorRecord, and a list literal.

    Covered:
      SE-2  Test-NoMatchingEvents - a Get-WinEvent failure is either "the filter
            matched nothing", which is a CLEAN result, or "the log could not be
            read". Reporting both as "not available / access denied" sent an
            operator on a quiet host off to re-run the collection elevated for
            nothing. Driven from fixtures/winevent-error-cases.tsv.
      PE-3  Collect-Persistence's $runKeys - Run and RunOnce under both hives and
            under the 32-bit Wow6432Node view. HKCU RunOnce and the 32-bit
            RunOnce were missing, so two standard persistence locations produced
            no line in the report, which reads as "nothing there".

    Both are lifted out of the collector by text rather than dot sourcing it:
    dot sourcing Tatar.ps1 would run a collection.

    Run from the repo root:
        pwsh -NoProfile -File tests/Test-StaticReviewFixes.ps1

    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\winevent-error-cases.tsv')
)

$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0

$src = [IO.File]::ReadAllText($Collector)

# ---- lift a named function out of the collector -----------------------------
# Returns the source text; the caller runs Invoke-Expression at SCRIPT scope,
# because a function defined inside a helper function dies with that helper.
function Get-CollectorFunction {
    param([string]$Name)
    $start = $src.IndexOf("function $Name")
    if ($start -lt 0) { Write-Host ("FAIL  {0} not found in the collector" -f $Name) -ForegroundColor Red; exit 1 }
    $depth = 0; $i = $src.IndexOf('{', $start)
    while ($i -lt $src.Length) {
        if     ($src[$i] -eq '{') { $depth++ }
        elseif ($src[$i] -eq '}') { $depth--; if ($depth -eq 0) { break } }
        $i++
    }
    if ($depth -ne 0) { Write-Host ("FAIL  could not delimit {0}" -f $Name) -ForegroundColor Red; exit 1 }
    return $src.Substring($start, $i - $start + 1)
}

Invoke-Expression (Get-CollectorFunction 'Test-NoMatchingEvents')
Write-Host ("Lifted Test-NoMatchingEvents from {0}" -f (Split-Path $Collector -Leaf))
Write-Host ''

# ---- SE-2: Get-WinEvent failure classification ------------------------------
# A real Get-WinEvent ErrorRecord cannot be produced here, so one is built with
# the same two fields the function reads. Constructed without invocation info,
# FullyQualifiedErrorId is exactly the errorId passed in.
function New-TestErrorRecord {
    param([string]$ErrorId, [string]$Message)
    New-Object System.Management.Automation.ErrorRecord(
        (New-Object System.Exception($Message)),
        $ErrorId,
        [System.Management.Automation.ErrorCategory]::ObjectNotFound,
        $null)
}

Write-Host 'SE-2  Get-WinEvent failure: empty log vs unreadable log'
foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if ($line -match '^\s*#' -or $line.Trim() -eq '') { continue }
    $f = $line -split "`t"
    if ($f.Count -lt 3) { continue }
    $fqeid  = if ($f[0] -eq '(empty)') { '' } else { $f[0] }
    $msg    = if ($f[1] -eq '(empty)') { '' } else { $f[1] }
    $expect = [bool]($f[2] -eq 'true')
    $note   = if ($f.Count -gt 3) { $f[3] } else { '' }

    $got = [bool](Test-NoMatchingEvents (New-TestErrorRecord -ErrorId $fqeid -Message $msg))
    $label = if ($fqeid) { $fqeid } else { $msg }
    if ($got -eq $expect) {
        $pass++
        Write-Host ("  PASS  {0}" -f $label) -ForegroundColor Green
    } else {
        $fail++
        Write-Host ("  FAIL  {0}" -f $label) -ForegroundColor Red
        Write-Host ("        expected [{0}], got [{1}]  --  {2}" -f $expect, $got, $note) -ForegroundColor Red
    }
}

# A null ErrorRecord is not reachable from the catch block, but the function is
# a predicate other code may reuse and must not throw on one.
if (-not (Test-NoMatchingEvents $null)) {
    $pass++; Write-Host '  PASS  a null ErrorRecord classifies as a real failure' -ForegroundColor Green
} else {
    $fail++; Write-Host '  FAIL  a null ErrorRecord classifies as a real failure' -ForegroundColor Red
}

# ---- PE-3: Run-key coverage -------------------------------------------------
# The list is a literal inside Collect-Persistence, so it is read out of the
# source rather than lifted as a function.
Write-Host ''
Write-Host 'PE-3  Run/RunOnce ASEP coverage in Collect-Persistence'
$m = [regex]::Match($src, '\$runKeys\s*=\s*@\((?<body>[^)]*)\)')
if (-not $m.Success) {
    $fail++; Write-Host '  FAIL  $runKeys literal not found in Collect-Persistence' -ForegroundColor Red
} else {
    $body = $m.Groups['body'].Value
    $required = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($k in $required) {
        # Quoted and comma/paren-terminated, so 'Run' cannot be satisfied by the
        # 'RunOnce' entry that contains it as a prefix.
        if ($body -match ("'" + [regex]::Escape($k) + "'")) {
            $pass++; Write-Host ("  PASS  {0}" -f $k) -ForegroundColor Green
        } else {
            $fail++; Write-Host ("  FAIL  {0} is not collected" -f $k) -ForegroundColor Red
        }
    }
}

# Collect-Sessions: quser.exe is absent on Windows Home. An unguarded call threw
# CommandNotFound and the catch skipped net session and the 4624/4625 queries.
Write-Host ''
Write-Host 'quser is guarded so Windows Home keeps the logon events'
$m = [regex]::Match($src, '(?s)function Collect-Sessions \{.*?\n\}')
if ($m.Success -and $m.Value -match "Get-Command 'quser\.exe'" -and $m.Value -notmatch '(?m)^\s{8}\(quser 2>&1\)') {
    $pass++; Write-Host '  PASS  quser is called only when it exists' -ForegroundColor Green
} else {
    $fail++; Write-Host '  FAIL  quser is called unguarded in Collect-Sessions' -ForegroundColor Red
}
# Collect-EventLogs: PowerShell logs the collector's own code to 4104 even with
# script-block logging off. Exported unfiltered, an IOC feed matched it and the
# run reported itself. Its own blocks must be left out before the export.
Write-Host ''
Write-Host 'the collector leaves its own 4104 script blocks out'
$m = [regex]::Match($src, '(?s)function Collect-EventLogs \{.*?\n\}')
if ($m.Success -and $m.Value -match '\$ownCode\.Contains\(' -and $m.Value -match 'ReadAllText\(\$PSCommandPath\)') {
    $pass++; Write-Host '  PASS  own script blocks are filtered before evt_4104.csv is written' -ForegroundColor Green
} else {
    $fail++; Write-Host '  FAIL  Collect-EventLogs exports 4104 without removing the collector''s own code' -ForegroundColor Red
}
# Test-SelfCopy: only a byte-identical copy of the running collector is skipped
# by obfscan and motw; a renamed or older script is still reported.
Write-Host ''
Write-Host 'only an identical copy of the running collector counts as the collector'
$st = $src.IndexOf('function Test-SelfCopy')
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('tatar-selfcopy-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$self = Join-Path $tmp 'Tatar.ps1'; [IO.File]::WriteAllText($self, 'Write-Output collector-v1')
$copy = Join-Path $tmp 'copy.ps1'; [IO.File]::WriteAllText($copy, 'Write-Output collector-v1')
$same = Join-Path $tmp 'same-length.ps1'; [IO.File]::WriteAllText($same, 'Write-Output collector-v2')
$other = Join-Path $tmp 'other\Tatar.ps1'; New-Item -ItemType Directory -Path (Split-Path $other) | Out-Null; [IO.File]::WriteAllText($other, 'Invoke-Expression evil')
$script:SelfPath = $self; $script:SelfLen = $null
foreach ($c in @(@($copy, $true, 'an identical copy is the collector'), @($same, $false, 'same length, different bytes is not'), @($other, $false, 'another script named Tatar.ps1 is not'))) {
    $got = Test-SelfCopy $c[0] (Get-Item $c[0]).Length
    if ($got -eq $c[1]) { $pass++; Write-Host ('  PASS  ' + $c[2]) -ForegroundColor Green } else { $fail++; Write-Host ('  FAIL  ' + $c[2]) -ForegroundColor Red }
}
Remove-Item -Recurse -Force $tmp

# Collect-Process: the encoded-command switch is PowerShell's; wsl -e or docker -e is not it.
Write-Host ''
Write-Host 'the encoded-command pattern is applied to PowerShell only'
$m = [regex]::Match($src, '(?s)function Collect-Process \{.*?\n\}')
if ($m.Success -and $m.Value -match 'EncArgPattern -and \$p\.Name -notmatch') {
    $pass++; Write-Host '  PASS  -e on a non-PowerShell command line is not an encoded command' -ForegroundColor Green
} else {
    $fail++; Write-Host '  FAIL  Collect-Process applies the encoded-command pattern to every program' -ForegroundColor Red
}
# Resolve-SystemTool: a bare program name runs from the system directory, so a
# net.exe planted in the folder the collector was started from, or early in
# PATH, is not the one that runs. A path is left exactly as given.
Write-Host ''
Write-Host 'Resolve-SystemTool  bare names run from the system directory'
Invoke-Expression (Get-CollectorFunction 'Resolve-SystemTool')
$sys = [Environment]::SystemDirectory
$want = if ($sys -and (Test-Path -LiteralPath (Join-Path $sys 'net.exe'))) { Join-Path $sys 'net.exe' } else { 'net.exe' }
$toolCases = @(
    @('net.exe', $want, 'a bare name in the system directory runs from there'),
    @('C:\Tools\winpmem.exe', 'C:\Tools\winpmem.exe', 'a full path is left as given'),
    @('.\net.exe', '.\net.exe', 'a relative path is left as given'),
    @('no-such-tool-4711.exe', 'no-such-tool-4711.exe', 'a name that is not in the system directory is left as given'),
    @('', '', 'an empty name stays empty')
)
foreach ($c in $toolCases) {
    $got = Resolve-SystemTool $c[0]
    if ($got -eq $c[1]) { $pass++; Write-Host ("  PASS  {0}" -f $c[2]) -ForegroundColor Green }
    else { $fail++; Write-Host ("  FAIL  {0}: got '{1}', expected '{2}'" -f $c[2], $got, $c[1]) -ForegroundColor Red }
}
foreach ($fn in 'Invoke-Bounded', 'Invoke-Ext') {
    if ((Get-CollectorFunction $fn) -match '\$File = Resolve-SystemTool \$File') { $pass++; Write-Host ("  PASS  {0} resolves the program first" -f $fn) -ForegroundColor Green }
    else { $fail++; Write-Host ("  FAIL  {0} does not call Resolve-SystemTool" -f $fn) -ForegroundColor Red }
}

# An IOC hit raises a finding to High, and a High is never usually normal: the
# escalation must clear usuallyNormal, or an RMM tool that an indicator names
# is listed under 'usually normal' in the summary (found in the 1.24.2 review).
$iocBlock = $src.Substring($src.IndexOf("`$f.iocMatch = `$true; `$f.suppressed = `$false"), 400)
if ($iocBlock -match '\$f\.usuallyNormal = \$false') { $pass++; Write-Host '  PASS  an IOC hit clears usuallyNormal' -ForegroundColor Green }
else { $fail++; Write-Host '  FAIL  an IOC hit leaves usuallyNormal set' -ForegroundColor Red }

Write-Host ''
Write-Host ("Static-review fixes: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
