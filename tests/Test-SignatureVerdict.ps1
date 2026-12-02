<#
    TATAR Triage Toolkit - signature verdict unit tests (Windows only).

    The indicators module checks binaries in user folders with
    Get-AuthenticodeSignature and reports those that are unsigned, self-signed,
    untrusted, or whose signature no longer matches the file.
    Get-SignatureVerdict turns a status and the certificate names into those
    words; it is pure, so the rule is tested here without a signed or unsigned
    file in the repository. One live check runs on Windows: a system binary
    must come out with nothing to say.

    Run from the repo root: powershell -NoProfile -File tests\Test-SignatureVerdict.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-SignatureVerdict')
if ($st -lt 0) { Write-Host 'FAIL  Get-SignatureVerdict not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-SignatureVerdict from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$D = '')
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  $D" -ForegroundColor Red } }

$cases = @(
    @('Valid',        'CN=Vendor', 'CN=CA',     '',                                  'a valid signature says nothing'),
    @('NotSigned',    '',          '',          'unsigned',                          'no signature'),
    @('HashMismatch', 'CN=Vendor', 'CN=CA',     'signature does not match the file', 'the file changed after signing'),
    @('NotTrusted',   'CN=Me',     'CN=Me',     'self-signed',                       'a certificate that names itself as issuer'),
    @('UnknownError', 'CN=Me',     'CN=Me',     'self-signed',                       'self-signed, as PowerShell 5.1 reports an untrusted root'),
    @('UnknownError', 'CN=Vendor', 'CN=Old CA', 'signature not trusted',             'a chain that does not end in a trusted root'),
    @('NotTrusted',   '',          '',          'signature not trusted',             'no certificate names: not called self-signed'),
    @('UnknownError', '',          '',          'no readable signature',             'a file PowerShell cannot read a signature from'),
    @('Incompatible', 'CN=Vendor', 'CN=CA',     '',                                  'a status this rule does not know says nothing')
)
foreach ($c in $cases) {
    $got = Get-SignatureVerdict $c[0] $c[1] $c[2]
    Check ("{0,-13} {1}" -f $c[0], $c[4]) ($got -eq $c[3]) "got '$got'"
}
if ($env:OS -eq 'Windows_NT' -and (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
    $sys = Join-Path $env:SystemRoot 'System32\kernel32.dll'
    $sg = Get-AuthenticodeSignature -LiteralPath $sys
    $subj = ''; $iss = ''
    if ($sg.SignerCertificate) { $subj = $sg.SignerCertificate.Subject; $iss = $sg.SignerCertificate.Issuer }
    Check 'kernel32.dll comes out with nothing to say' ((Get-SignatureVerdict ([string]$sg.Status) $subj $iss) -eq '') "status $($sg.Status)"
}
Write-Host ''
Write-Host ("signature verdicts: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
