<#
.SYNOPSIS
  Moves an employee to a new role (the "mover" in joiner-mover-leaver).
.DESCRIPTION
  Changes a user's role the right way: it adds the new role group and removes the
  old role groups, moves the account to the new role's OU, and updates the
  department and job title. Old access is removed, so rights do not pile up over a
  career (this is how "privilege creep" happens). The new role must exist in roles.csv.
  Nothing changes until the checks pass.
.EXAMPLE
  .\Move-Employee.ps1 -SamAccountName a.bell -NewDepartment Finance -NewJobTitle "Finance Analyst" -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [Parameter(Mandatory)][string]$NewDepartment,
    [Parameter(Mandatory)][string]$NewJobTitle,
    [string]$RolesPath = (Join-Path $PSScriptRoot '..\rbac\roles.csv'),
    [string]$AuditLog = 'C:\LabLogs\lifecycle-audit.csv'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$roles = Import-Csv $RolesPath

function Write-Audit([string]$Action, [string]$User, [string]$Detail) {
    if ($WhatIfPreference) { return }
    New-Item -ItemType Directory -Force (Split-Path $AuditLog) | Out-Null
    [pscustomobject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); RunBy = "$env:USERDOMAIN\$env:USERNAME"; Action = $Action; User = $User; Detail = $Detail } |
        Export-Csv $AuditLog -Append -NoTypeInformation
}

# Checks first
$user = Get-ADUser -Identity $SamAccountName -Properties Department, Title, MemberOf, DistinguishedName
$newRole = $roles | Where-Object { $_.Department -eq $NewDepartment -and $_.JobTitle -eq $NewJobTitle } | Select-Object -First 1
if (-not $newRole) { throw "No role in roles.csv for '$NewJobTitle' in '$NewDepartment'. Nothing changed." }

# All role groups this user is in now (any GG_ group that is named in roles.csv)
$roleGroupNames = $roles.RoleGroup | Sort-Object -Unique
$currentRoleGroups = @(Get-ADPrincipalGroupMembership -Identity $SamAccountName | Where-Object { $_.Name -in $roleGroupNames })
$targetOU = "$($newRole.OU),$($domain.DistinguishedName)"

if ($currentRoleGroups.Name -contains $newRole.RoleGroup -and $user.Title -eq $NewJobTitle) {
    Write-Host "$SamAccountName is already in role $($newRole.Role). Nothing to do."
    return
}

# Apply
if ($PSCmdlet.ShouldProcess($SamAccountName, "Move to $($newRole.Role): add $($newRole.RoleGroup), remove $(( $currentRoleGroups.Name | Where-Object { $_ -ne $newRole.RoleGroup }) -join ', '), OU -> $targetOU")) {
    Add-ADGroupMember -Identity $newRole.RoleGroup -Members $SamAccountName -ErrorAction SilentlyContinue
    foreach ($g in $currentRoleGroups) {
        if ($g.Name -ne $newRole.RoleGroup) { Remove-ADGroupMember -Identity $g -Members $SamAccountName -Confirm:$false }
    }
    Set-ADUser -Identity $SamAccountName -Department $NewDepartment -Title $NewJobTitle
    $currentOU = ($user.DistinguishedName -split ',', 2)[1]
    if ($currentOU -ne $targetOU) { Move-ADObject -Identity $user.DistinguishedName -TargetPath $targetOU }
    Write-Audit 'MOVED' $SamAccountName "To role $($newRole.Role); removed [$(( $currentRoleGroups.Name | Where-Object { $_ -ne $newRole.RoleGroup }) -join '; ')]; OU $targetOU"
    [pscustomobject]@{ User = $SamAccountName; NewRole = $newRole.Role; NewOU = $newRole.OU; Added = $newRole.RoleGroup; Removed = (($currentRoleGroups.Name | Where-Object { $_ -ne $newRole.RoleGroup }) -join '; ') }
}
