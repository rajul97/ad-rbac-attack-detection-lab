<#
.SYNOPSIS
  Creates new employees in Active Directory from a CSV file.
.DESCRIPTION
  CSV columns: Name, Department, JobTitle, Manager, StartDate (yyyy-MM-dd).
  Manager is the username of an existing user, or the full name of someone earlier in the same file.
  The whole file is checked first. If one row is wrong, nobody is created.
.EXAMPLE
  .\New-Employee.ps1 -CsvPath .\new-starters.csv -PasswordOut C:\LabPrivate\new.csv -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$CsvPath,
    [Parameter(Mandatory)][string]$PasswordOut,
    [string]$RolesPath = (Join-Path $PSScriptRoot '..\rbac\roles.csv'),
    [string]$AuditLog = 'C:\LabLogs\onboarding-audit.csv',
    [string]$HomeRoot = 'C:\Shares\Home'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$roles = Import-Csv $RolesPath
$rows = @(Import-Csv $CsvPath)

function New-RandomPassword {
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '-_.+'
    $all = -join $sets
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 16
    $rng.GetBytes($bytes)
    $chars = for ($i = 0; $i -lt 16; $i++) { $set = if ($i -lt 4) { $sets[$i] } else { $all }; $set[$bytes[$i] % $set.Length] }
    -join $chars
}
function Write-Audit([string]$Action, [string]$User, [string]$Detail) {
    if ($WhatIfPreference) { return }
    New-Item -ItemType Directory -Force (Split-Path $AuditLog) | Out-Null
    [pscustomobject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); RunBy = "$env:USERDOMAIN\$env:USERNAME"; Action = $Action; User = $User; Detail = $Detail } |
        Export-Csv $AuditLog -Append -NoTypeInformation
}

# Step 1: check every row before any change
$errors = New-Object Collections.Generic.List[string]
$taken = @{}
Get-ADUser -Filter * | ForEach-Object { $taken[$_.SamAccountName.ToLower()] = $true }
$plan = New-Object Collections.Generic.List[object]
$line = 1
foreach ($row in $rows) {
    $line++
    $name = "$($row.Name)".Trim()
    if ($name -notmatch "^[A-Za-z][A-Za-z'-]*( [A-Za-z][A-Za-z'-]*)+$") { $errors.Add("Line ${line}: name '$name' must be a first and last name."); continue }
    if (($plan | Where-Object Name -eq $name) -or (Get-ADUser -Filter "Name -eq '$($name -replace "'", "''")'")) { $errors.Add("Line ${line}: '$name' is a duplicate.") }
    if ($row.Department -notin $roles.Department) { $errors.Add("Line ${line}: department '$($row.Department)' does not exist.") }
    $role = $roles | Where-Object { $_.Department -eq $row.Department -and $_.JobTitle -eq $row.JobTitle } | Select-Object -First 1
    if (-not $role) { $errors.Add("Line ${line}: no role for '$($row.JobTitle)' in '$($row.Department)'.") }
    $start = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($row.StartDate, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, 'None', [ref]$start)) { $errors.Add("Line ${line}: start date '$($row.StartDate)' is not yyyy-MM-dd.") }

    $manager = "$($row.Manager)".Trim()
    $earlier = $plan | Where-Object Name -eq $manager | Select-Object -First 1
    if ($earlier) { $manager = $earlier.Sam }
    elseif (-not $manager -or -not $taken[$manager.ToLower()]) { $errors.Add("Line ${line}: manager '$manager' was not found.") }

    $parts = $name.ToLower() -replace "[^a-z ]", '' -split ' '
    $base = "$($parts[0][0]).$($parts[-1])"
    if ($base.Length -gt 18) { $base = $base.Substring(0, 18) }
    $sam = $base; $n = 2
    while ($taken[$sam]) { $sam = "$base$n"; $n++ }
    $taken[$sam] = $true
    $plan.Add([pscustomobject]@{ Name = $name; Sam = $sam; Row = $row; Role = $role; Manager = $manager })
}
if ($errors.Count) {
    Write-Audit 'REJECTED' '' ($errors -join ' | ')
    throw "No accounts were created.`n$($errors -join "`n")"
}

# Step 2: create the accounts
foreach ($p in $plan) {
    $target = "$($p.Role.OU),$($domain.DistinguishedName)"
    if (-not $PSCmdlet.ShouldProcess("$($p.Sam) in $target", "Create user and add to $($p.Role.RoleGroup)")) { continue }
    $password = New-RandomPassword
    $first, $last = $p.Name -split ' ', 2
    New-ADUser -Name $p.Name -GivenName $first -Surname $last -DisplayName $p.Name -SamAccountName $p.Sam -UserPrincipalName "$($p.Sam)@$($domain.DNSRoot)" `
        -Department $p.Row.Department -Title $p.Row.JobTitle -Manager $p.Manager -Description "Start date $($p.Row.StartDate)" -Path $target `
        -HomeDrive 'H:' -HomeDirectory "\\DC01\Home`$\$($p.Sam)" -AccountPassword (ConvertTo-SecureString $password -AsPlainText -Force) -ChangePasswordAtLogon $true -Enabled $true
    Add-ADGroupMember $p.Role.RoleGroup -Members $p.Sam
    $folder = Join-Path $HomeRoot $p.Sam
    New-Item -ItemType Directory -Force $folder | Out-Null
    icacls $folder /grant "$($domain.NetBIOSName)\$($p.Sam):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE) { throw "Could not set the home folder permission for $($p.Sam)." }
    [pscustomobject]@{ User = $p.Sam; Password = $password } | Export-Csv $PasswordOut -Append -NoTypeInformation
    Write-Audit 'CREATED' $p.Sam "Role=$($p.Role.Role); OU=$($p.Role.OU); Manager=$($p.Manager)"
    [pscustomobject]@{ User = $p.Sam; Role = $p.Role.Role; OU = $p.Role.OU; Manager = $p.Manager }
}
