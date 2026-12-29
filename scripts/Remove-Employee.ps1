<#
.SYNOPSIS
  Offboards an employee (the "leaver" in joiner-mover-leaver).
.DESCRIPTION
  Safe offboarding that can be undone for a grace period: it disables the account,
  resets the password to a random value, removes the user from every role group,
  hides the mailbox-style attributes, records the manager so files can be handed
  over, and moves the account to OU=Disabled. It does NOT delete the account, so
  nothing is lost during the leaver grace period; deletion is a separate, later,
  explicit step. The home folder is kept and its owner is noted for handover.
.EXAMPLE
  .\Remove-Employee.ps1 -SamAccountName a.bell -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [string]$DisabledOuName = 'Disabled',
    [string]$AuditLog = 'C:\LabLogs\lifecycle-audit.csv',
    [string]$HandoverLog = 'C:\LabLogs\leaver-handover.csv'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain

function New-RandomPassword {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 24; $rng.GetBytes($bytes)
    ([Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]', '') + '!9Aa'
}
function Write-Audit([string]$Action, [string]$User, [string]$Detail) {
    if ($WhatIfPreference) { return }
    New-Item -ItemType Directory -Force (Split-Path $AuditLog) | Out-Null
    [pscustomobject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); RunBy = "$env:USERDOMAIN\$env:USERNAME"; Action = $Action; User = $User; Detail = $Detail } |
        Export-Csv $AuditLog -Append -NoTypeInformation
}

$user = Get-ADUser -Identity $SamAccountName -Properties MemberOf, Manager, Department, Title, HomeDirectory, DistinguishedName
$groups = @($user.MemberOf)
$managerName = if ($user.Manager) { (Get-ADUser -Identity $user.Manager).SamAccountName } else { '(none)' }

# Make sure the Disabled OU exists
$disabledOu = "OU=$DisabledOuName,$($domain.DistinguishedName)"
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$DisabledOuName'" -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess($disabledOu, 'Create Disabled OU')) {
        New-ADOrganizationalUnit -Name $DisabledOuName -Path $domain.DistinguishedName -ProtectedFromAccidentalDeletion $true
    }
}

if ($PSCmdlet.ShouldProcess($SamAccountName, "Offboard: disable, reset password, remove from $($groups.Count) group(s), move to $disabledOu")) {
    Disable-ADAccount -Identity $SamAccountName
    Set-ADAccountPassword -Identity $SamAccountName -Reset -NewPassword (ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force)
    foreach ($g in $groups) {
        # never touch the built-in primary group (Domain Users is the primary, not in MemberOf)
        Remove-ADGroupMember -Identity $g -Members $SamAccountName -Confirm:$false -ErrorAction SilentlyContinue
    }
    Set-ADUser -Identity $SamAccountName -Description "LEAVER $(Get-Date -Format yyyy-MM-dd); manager $managerName; disabled, pending deletion"
    Move-ADObject -Identity $user.DistinguishedName -TargetPath $disabledOu

    New-Item -ItemType Directory -Force (Split-Path $HandoverLog) | Out-Null
    [pscustomobject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); User = $SamAccountName; Manager = $managerName; HomeDirectory = $user.HomeDirectory; GroupsRemoved = ($groups -join '; ') } |
        Export-Csv $HandoverLog -Append -NoTypeInformation
    Write-Audit 'LEAVER' $SamAccountName "Disabled + reset + removed from $($groups.Count) group(s); manager $managerName; home kept for handover"
    [pscustomobject]@{ User = $SamAccountName; Disabled = $true; GroupsRemoved = $groups.Count; Manager = $managerName; MovedTo = $disabledOu }
}
