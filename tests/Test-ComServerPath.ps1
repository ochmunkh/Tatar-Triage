<#
    TATAR Triage Toolkit - COM server path unit tests (Windows only).

    The persistence module raises a COM hijack only when the per-user (HKCU)
    registration of a CLSID names a different server from the machine-wide
    (HKLM) one. Get-ComServerPath reduces both values to the file they name:
    environment variables expanded, quotes and arguments removed, lower case.
    Found in a pilot: Java 8 wrote ~4,400 CLSIDs to both hives naming the same
    DLL, and each one was a High until the two values were compared.

    Run from the repo root: powershell -NoProfile -File tests\Test-ComServerPath.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-ComServerPath')
if ($st -lt 0) { Write-Host 'FAIL  Get-ComServerPath not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-ComServerPath from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }
function Same { param($A, $B) (Get-ComServerPath $A) -eq (Get-ComServerPath $B) }

$java = 'C:\Program Files\Java\jre1.8.0_481\bin\jp2iexp.dll'
Check 'the Java case: identical values are the same'          (Same $java $java) $true
Check 'case does not matter'                                   (Same $java $java.ToUpperInvariant()) $true
Check 'quotes do not matter'                                   (Same ('"' + $java + '"') $java) $true
Check 'arguments after a quoted server are dropped'            (Same '"C:\Program Files\App\app.exe" /automation' 'C:\Program Files\App\app.exe') $true
Check 'arguments after an unquoted server are dropped'         (Same 'C:\Windows\System32\x.exe -Embedding' 'C:\Windows\System32\x.exe') $true
Check 'environment variables are expanded'                     (Same '%SystemRoot%\System32\shell32.dll' ($env:SystemRoot + '\System32\shell32.dll')) $true
Check 'a different DLL is not the same (the hijack)'           (Same 'C:\Users\Public\evil.dll' 'C:\Windows\System32\shell32.dll') $false
Check 'a server under the profile is not the system one'       (Same ($env:APPDATA + '\x\shell32.dll') 'C:\Windows\System32\shell32.dll') $false
Check 'an empty HKLM value is not the same as a real server'   (Same 'C:\Users\Public\evil.dll' $null) $false
Check 'an empty value reduces to an empty string'              (Get-ComServerPath $null) ''
Check 'surrounding spaces are trimmed'                         (Get-ComServerPath '  C:\A\b.dll  ') 'c:\a\b.dll'

Write-Host ''
Write-Host ("Get-ComServerPath: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
