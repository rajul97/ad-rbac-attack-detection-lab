<#
.SYNOPSIS
  Runs on DC01. Fixes the incident and removes the planted weakness.
.DESCRIPTION
  1. Disable the attacker account.  2. Remove it from GG_Server_Admin.
  3. Reset its password.  4. Remove the Helpdesk write right on GG_Server_Admin.
  Everything is logged. Pass -WhatIf to see the plan without changing anything.
#>
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$AttackerSam, [string]$EvidenceDir = 'C:\LabEvidence')
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$dn = (Get-ADDomain).DistinguishedName
$nb = (Get-ADDomain).NetBIOSName
New-Item -ItemType Directory -Force $EvidenceDir | Out-Null
$steps = New-Object Collections.Generic.List[object]
function Do-Step([string]$What, [scriptblock]$Action) {
    if ($PSCmdlet.ShouldProcess($What)) { & $Action; $steps.Add([pscustomobject]@{ TimeUtc=(Get-Date).ToUniversalTime().ToString('o'); Step=$What; Done=$true }) }
}
Do-Step "Disable $AttackerSam" { Disable-ADAccount -Identity $AttackerSam }
Do-Step "Remove $AttackerSam from GG_Server_Admin" { if ((Get-ADGroupMember GG_Server_Admin).SamAccountName -contains $AttackerSam) { Remove-ADGroupMember GG_Server_Admin -Members $AttackerSam -Confirm:$false } }
Do-Step "Reset password for $AttackerSam" {
    $pw = 'Aa7-' + ([guid]::NewGuid().ToString('N'))
    Set-ADAccountPassword -Identity $AttackerSam -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Reset
    # clear PasswordNeverExpires first, otherwise ChangePasswordAtLogon is rejected
    Set-ADUser -Identity $AttackerSam -PasswordNeverExpires $false
    Set-ADUser -Identity $AttackerSam -ChangePasswordAtLogon $true
}
Do-Step "Remove Helpdesk write right on GG_Server_Admin (the planted weakness)" {
    dsacls "CN=GG_Server_Admin,OU=Groups,$dn" /R "$nb\GG_Helpdesk" | Out-Null
    if ($LASTEXITCODE) { throw 'dsacls remove failed' }
}
if (-not $WhatIfPreference) { $steps | Export-Csv (Join-Path $EvidenceDir 'response-actions.csv') -Append -NoTypeInformation }
$steps | Format-Table TimeUtc, Step -Auto
