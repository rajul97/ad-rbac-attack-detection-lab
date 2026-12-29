<#
.SYNOPSIS
  Grants time-limited group membership that expires on its own.
.DESCRIPTION
  Adds a user to a group for a set number of hours using the Active Directory
  feature "Temporal Group Memberships" (a time-to-live on the membership link).
  When the time is up, Active Directory removes the membership automatically, so a
  temporary admin right cannot be left on by mistake. This needs the Privileged
  Access Management optional feature, which the script enables once if needed.
  Use -Revoke to end an active temporary membership early.
.EXAMPLE
  .\Grant-TemporaryAccess.ps1 -SamAccountName a.bell -Group GG_Server_Admin -Hours 4 -Reason "CHG123 patch window" -WhatIf
.EXAMPLE
  .\Grant-TemporaryAccess.ps1 -SamAccountName a.bell -Group GG_Server_Admin -Revoke
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [Parameter(Mandatory)][string]$Group,
    [int]$Hours = 4,
    [string]$Reason = '',
    [switch]$Revoke,
    [string]$AuditLog = 'C:\LabLogs\temp-access-audit.csv'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$forest = Get-ADForest

function Write-Audit([string]$Action, [string]$User, [string]$Detail) {
    if ($WhatIfPreference) { return }
    New-Item -ItemType Directory -Force (Split-Path $AuditLog) | Out-Null
    [pscustomobject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); RunBy = "$env:USERDOMAIN\$env:USERNAME"; Action = $Action; User = $User; Detail = $Detail } |
        Export-Csv $AuditLog -Append -NoTypeInformation
}

# Confirm the user and group exist
$null = Get-ADUser -Identity $SamAccountName
$null = Get-ADGroup -Identity $Group

if ($Revoke) {
    if ($PSCmdlet.ShouldProcess($SamAccountName, "Revoke temporary membership of $Group now")) {
        Remove-ADGroupMember -Identity $Group -Members $SamAccountName -Confirm:$false
        Write-Audit 'TEMP-REVOKE' $SamAccountName "Removed from $Group early. Reason: $Reason"
        [pscustomobject]@{ User = $SamAccountName; Group = $Group; Action = 'revoked' }
    }
    return
}

# Privileged Access Management feature is needed for a membership time-to-live
$pam = Get-ADOptionalFeature -Filter "Name -eq 'Privileged Access Management Feature'"
if ($pam -and -not $pam.EnabledScopes) {
    if ($PSCmdlet.ShouldProcess($forest.Name, 'Enable Privileged Access Management optional feature (one time)')) {
        Enable-ADOptionalFeature -Identity $pam -Scope ForestOrConfigurationSet -Target $forest.Name -Confirm:$false
    }
}

$ttl = New-TimeSpan -Hours $Hours
if ($PSCmdlet.ShouldProcess($SamAccountName, "Add to $Group for $Hours h (auto-removes at $((Get-Date).AddHours($Hours).ToString('u')))")) {
    Add-ADGroupMember -Identity $Group -Members $SamAccountName -MemberTimeToLive $ttl
    Write-Audit 'TEMP-GRANT' $SamAccountName "Added to $Group for $Hours h (TTL). Reason: $Reason"
    [pscustomobject]@{ User = $SamAccountName; Group = $Group; Hours = $Hours; ExpiresUtc = (Get-Date).ToUniversalTime().AddHours($Hours).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = $Reason }
}
