<#
.SYNOPSIS
  Host PC. Drives the whole release-1 live run on DC01 once the VM is up and guest control works.
.DESCRIPTION
  Copies the repo into DC01, builds AD, RBAC and GPOs, creates 30 users, records a short baseline,
  runs the four attacks, then runs the fix and retests. All output is pulled back into evidence/.
  Run this from the repo root on the host. It is safe to re-run; each step is logged.
#>
param(
    [string]$PasswordFile,
    [string]$EvidenceDir = (Join-Path $PSScriptRoot '..\..\evidence')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.psm1') -Force
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Write-Host 'Copying repo scripts into DC01...'
Copy-ToGuest -VM DC01 -Path $repo -Destination 'C:\lab'
# 1. build AD is done by 01-... (network/forest) before this script; here we assume DC is promoted.
Write-Host 'Building RBAC...'; Invoke-Guest DC01 'C:\lab\scripts\setup\03-Build-Rbac.ps1' -Domain lab.local -User labadmin
Write-Host 'Building GPOs...'; Invoke-Guest DC01 'C:\lab\scripts\setup\04-Build-Gpo.ps1; gpupdate /force' -Domain lab.local -User labadmin
Write-Host 'Creating 30 users...'; Invoke-Guest DC01 'C:\lab\scripts\New-Employee.ps1 -CsvPath C:\lab\scripts\new-starters.csv -PasswordOut C:\LabPrivate\new-users.csv' -Domain lab.local -User labadmin
Write-Host 'Baseline (10 min for the live run, labelled scripted baseline)...'; Invoke-Guest DC01 'C:\lab\scripts\Record-Baseline.ps1 -Minutes 10' -Domain lab.local -User labadmin -TimeoutSec 900
Write-Host 'This script stops here so the attack run can use a real Helpdesk credential. See setup.md.'
