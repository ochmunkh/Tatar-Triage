<#
    TATAR Triage Toolkit - account and domain attacks read from event logs
    (Get-AccountAttackSpecs): Zerologon, Netlogon failures, DCSync,
    Kerberoasting, AS-REP roasting, password spraying and Remote Desktop from a
    public address. The functions are lifted out of the collector by text and
    fed synthetic event records from tests/fixtures/account-attack-cases.json,
    so nothing reads a real event log.

    Run from the repo root:  powershell -NoProfile -File tests\Test-AccountAttack.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
      [string]$Cases = (Join-Path $PSScriptRoot 'fixtures\account-attack-cases.json'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
function Get-Lifted([string]$Name) {
    $st = $src.IndexOf("function $Name")
    if ($st -lt 0) { throw "$Name not found" }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1)
}
$m = [regex]::Match($src, '(?s)\$script:DcReplicationRights = @\(.*?\n\)')
. ([scriptblock]::Create($m.Value))
foreach ($n in 'Test-PublicAddress', 'Get-EvtIp', 'Get-AccountAttackSpecs') { . ([scriptblock]::Create((Get-Lifted $n))) }
$all = Get-Content -LiteralPath $Cases -Raw | ConvertFrom-Json
foreach ($c in $all) {
    $recs = @(foreach ($e in @($c.events)) {
        $h = @{}; foreach ($p in $e.Data.PSObject.Properties) { $h[$p.Name] = [string]$p.Value }
        [pscustomobject]@{ Id = [int]$e.Id; Time = [datetime]::Parse($e.Time).ToUniversalTime(); Provider = ''; Data = $h }
    })
    $got = @(Get-AccountAttackSpecs -Events $recs)
    $want = @($c.expect)
    $ok = ($got.Count -eq $want.Count)
    if ($ok) {
        for ($k = 0; $k -lt $want.Count; $k++) {
            $w = $want[$k]
            $hit = @($got | Where-Object { $_.RuleId -eq $w[0] -and $_.Severity -eq $w[1] -and ([string]$_.Message).Contains($w[2]) })
            if ($hit.Count -ne 1) { $ok = $false }
        }
    }
    if ($ok) { $pass++; Write-Host ("  PASS  {0}" -f $c.name) }
    else { $fail++; Write-Host ("  FAIL  {0}  got: {1}" -f $c.name, (($got | ForEach-Object { '{0}/{1}: {2}' -f $_.RuleId, $_.Severity, $_.Message }) -join ' || ')) -ForegroundColor Red }
}
Write-Host ("account attacks: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
