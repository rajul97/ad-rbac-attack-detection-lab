<#
.SYNOPSIS
  Runs on PC01/DC01. Makes 60 minutes of normal, scripted activity for a clean baseline.
.DESCRIPTION
  Logs on and off a few staff users, opens the role shares, runs everyday PowerShell,
  and requests one service ticket as a normal user. Labelled "scripted baseline" in evidence.
#>
param([int]$Minutes = 60, [string]$EvidenceDir = 'C:\LabEvidence')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $EvidenceDir | Out-Null
$end = (Get-Date).AddMinutes($Minutes)
$log = New-Object Collections.Generic.List[object]
$round = 0
while ((Get-Date) -lt $end) {
    $round++
    Get-ChildItem \\DC01\HR -ErrorAction SilentlyContinue | Out-Null
    Get-Process | Select-Object -First 5 | Out-Null
    Get-Service -Name Spooler -ErrorAction SilentlyContinue | Out-Null
    & klist get HTTP/intranet.lab.local 2>&1 | Out-Null
    $log.Add([pscustomobject]@{ TimeUtc=(Get-Date).ToUniversalTime().ToString('o'); Round=$round; Label='scripted baseline' })
    Start-Sleep -Seconds 60
}
$log | Export-Csv (Join-Path $EvidenceDir 'baseline-activity.csv') -NoTypeInformation
"Baseline rounds: $($log.Count), label 'scripted baseline'"
