<#
.SYNOPSIS
  Runs on DC01. Builds OUs, role groups, permission groups, shares, delegation and service accounts.
.DESCRIPTION
  AGDLP model: users go in GG_ role groups, GG_ groups go in DL_ permission groups,
  and permissions are given only to DL_ groups.
  The script also creates ONE deliberate mistake, the planted weakness. See the end of this file.
#>
param([string]$PrivateFolder = 'C:\LabPrivate')
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$dn = (Get-ADDomain).DistinguishedName
$nb = (Get-ADDomain).NetBIOSName

function New-RandomPassword([int]$Length = 24) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
    $bytes = New-Object byte[] $Length
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    'Aa7-' + (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] }))
}
function Confirm-OU([string]$Name, [string]$Path) {
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$Name'" -SearchBase $Path -SearchScope OneLevel)) {
        New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $true
    }
}
function Confirm-Group([string]$Name, [string]$Scope, [string]$Description) {
    if (-not (Get-ADGroup -Filter "Name -eq '$Name'")) {
        New-ADGroup -Name $Name -GroupScope $Scope -GroupCategory Security -Path "OU=Groups,$dn" -Description $Description
    }
}
function Confirm-Member([string]$Group, [string]$Member) {
    # Idempotent group add: do nothing if the member is already in the group.
    $existing = Get-ADGroupMember -Identity $Group -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq $Member -or $_.Name -eq $Member }
    if (-not $existing) { Add-ADGroupMember -Identity $Group -Members $Member }
}

# 1. Organizational units
'Tier0', 'Tier1', 'Tier2', 'Staff', 'ServiceAccounts', 'Workstations', 'Groups', 'Disabled Users' | ForEach-Object { Confirm-OU $_ $dn }
'HR', 'Finance', 'Sales', 'IT' | ForEach-Object { Confirm-OU $_ "OU=Staff,$dn" }

# 2. Role groups (global)
$roles = 'HR_User', 'Finance_User', 'Sales_User', 'Helpdesk', 'Workstation_Admin', 'Server_Admin', 'Domain_Admin', 'SOC_ReadOnly'
foreach ($role in $roles) { Confirm-Group "GG_$role" 'Global' "Role group for $role" }

# 3. Permission groups (domain local) and which role sits in each one
$map = [ordered]@{
    DL_HR_Modify              = 'GG_HR_User'
    DL_Finance_Modify         = 'GG_Finance_User'
    DL_Staff_PasswordReset    = 'GG_Helpdesk'
    DL_Workstation_LocalAdmin = 'GG_Workstation_Admin'
    DL_Server_Admin           = 'GG_Server_Admin'
    DL_EventLog_Read          = 'GG_SOC_ReadOnly'
}
foreach ($dl in $map.Keys) {
    Confirm-Group $dl 'DomainLocal' "Permission group used by $($map[$dl])"
    Confirm-Member $dl $map[$dl]
}
# Built-in groups. These are BuiltinLocal scope and cannot contain a domain-local (DL_) group,
# so the global (GG_) role group goes in directly (A-G-BuiltinLocal).
Confirm-Member 'Domain Admins' 'GG_Domain_Admin'
Confirm-Member 'Event Log Readers' 'GG_SOC_ReadOnly'
Confirm-Member 'Remote Management Users' 'GG_Server_Admin'

# 4. Shared folders
$shares = @(
    @{ Name = 'HR'; Path = 'C:\Shares\HR'; Group = 'DL_HR_Modify' }
    @{ Name = 'Finance'; Path = 'C:\Shares\Finance'; Group = 'DL_Finance_Modify' }
    @{ Name = 'ServerConfig$'; Path = 'C:\Shares\ServerConfig'; Group = 'DL_Server_Admin' }
)
foreach ($s in $shares) {
    New-Item -ItemType Directory -Force $s.Path | Out-Null
    icacls $s.Path /inheritance:r /grant 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' "$nb\$($s.Group):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE) { throw "icacls failed on $($s.Path)" }
    if (-not (Get-SmbShare -Name $s.Name -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name $s.Name -Path $s.Path -FullAccess 'BUILTIN\Administrators' -ChangeAccess "$nb\$($s.Group)" | Out-Null
    }
    Set-Content (Join-Path $s.Path 'readme.txt') "Lab test file for $($s.Name)"
}
New-Item -ItemType Directory -Force 'C:\Shares\Home' | Out-Null
icacls 'C:\Shares\Home' /inheritance:r /grant 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Authenticated Users:(RX)' | Out-Null
if (-not (Get-SmbShare -Name 'Home$' -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name 'Home$' -Path 'C:\Shares\Home' -FullAccess 'BUILTIN\Administrators' -ChangeAccess 'Authenticated Users' | Out-Null
}

# 5. Helpdesk delegation: reset password, force change and unlock on the Staff OU only
$staff = "OU=Staff,$dn"
$group = "$nb\DL_Staff_PasswordReset"
dsacls $staff /I:S /G "${group}:CA;Reset Password;user" "${group}:RPWP;pwdLastSet;user" "${group}:RPWP;lockoutTime;user" | Out-Null
if ($LASTEXITCODE) { throw 'dsacls failed on the Staff OU' }

# 6. One managing director and one Tier 0 admin. Everyone else comes from New-Employee.ps1.
New-Item -ItemType Directory -Force $PrivateFolder | Out-Null
icacls $PrivateFolder /inheritance:r /grant 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
$private = Join-Path $PrivateFolder 'setup-accounts.csv'
$people = @(
    @{ Sam = 'm.director'; Name = 'Morgan Director'; OU = "OU=Staff,$dn"; Group = $null; Title = 'Managing Director' }
    @{ Sam = 't0.admin'; Name = 'Tier0 Admin'; OU = "OU=Tier0,$dn"; Group = 'GG_Domain_Admin'; Title = 'Domain Administrator' }
)
foreach ($p in $people) {
    if (Get-ADUser -Filter "SamAccountName -eq '$($p.Sam)'") { continue }
    $pw = New-RandomPassword
    New-ADUser -Name $p.Name -SamAccountName $p.Sam -UserPrincipalName "$($p.Sam)@lab.local" -Title $p.Title -Path $p.OU -Enabled $true -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force)
    if ($p.Group) { Confirm-Member $p.Group $p.Sam }
    [pscustomobject]@{ User = $p.Sam; Password = $pw } | Export-Csv $private -Append -NoTypeInformation
}

# 7. Four lab service accounts with service principal names
$services = @{ svc_sql = 'MSSQLSvc/sql01.lab.local:1433'; svc_web = 'HTTP/intranet.lab.local'; svc_backup = 'backup/bkp01.lab.local'; svc_report = 'HTTP/reports.lab.local' }
foreach ($svc in $services.Keys) {
    if (Get-ADUser -Filter "SamAccountName -eq '$svc'") { continue }
    New-ADUser -Name $svc -SamAccountName $svc -UserPrincipalName "$svc@lab.local" -Path "OU=ServiceAccounts,$dn" -Description 'Lab service account' -Enabled $true `
        -ServicePrincipalNames $services[$svc] -AccountPassword (ConvertTo-SecureString (New-RandomPassword 28) -AsPlainText -Force)
}

# 8. PLANTED WEAKNESS. This is a deliberate mistake for the attack test.
# Helpdesk can change the member list of GG_Server_Admin. Fix-PlantedWeakness.ps1 removes it.
dsacls "CN=GG_Server_Admin,OU=Groups,$dn" /G "$nb\GG_Helpdesk:RPWP;member" | Out-Null
if ($LASTEXITCODE) { throw 'dsacls failed on GG_Server_Admin' }

[pscustomobject]@{
    OUs = (Get-ADOrganizationalUnit -Filter *).Count
    RoleGroups = (Get-ADGroup -Filter "Name -like 'GG_*'").Count
    PermissionGroups = (Get-ADGroup -Filter "Name -like 'DL_*'").Count
    ServiceAccounts = @(Get-ADUser -Filter * -SearchBase "OU=ServiceAccounts,$dn").Count
}
