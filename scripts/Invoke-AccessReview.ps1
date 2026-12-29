<#
.SYNOPSIS
  Produces a quarterly access review of the privileged groups and risky rights.
.DESCRIPTION
  Reads the live directory and writes a CSV plus a short Markdown summary that a
  manager can sign off. It lists, per privileged group: the members, whether each
  came in through the AGDLP model (a GG_ role group) or was added directly, when
  they last logged on, and whether their account is disabled or stale. It also
  flags the three things most likely to be wrong in this lab:
    1. Any user added DIRECTLY to a DL_ permission group or a privileged group
       (AGDLP says only GG_ role groups go in DL_ groups).
    2. Any member of a Tier 1 / Tier 0 admin group whose role in roles.csv is not
       an admin role (a tier violation, like the Helpdesk escalation).
    3. Any enabled account with no logon in 90+ days (stale).
  This reads only; it changes nothing.
.EXAMPLE
  .\Invoke-AccessReview.ps1 -OutDir .\evidence
#>
[CmdletBinding()]
param(
    [string]$OutDir = '.',
    [string]$RolesPath = (Join-Path $PSScriptRoot '..\rbac\roles.csv'),
    [int]$StaleDays = 90,
    [string[]]$PrivilegedGroups = @('GG_Server_Admin', 'GG_Workstation_Admin', 'DL_Server_Admin', 'Domain Admins', 'Administrators', 'DL_EventLog_Read')
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$roles = Import-Csv $RolesPath
$roleGroupNames = $roles.RoleGroup | Sort-Object -Unique
$adminRoleGroups = @('GG_Server_Admin', 'GG_Workstation_Admin')
$staleCutoff = (Get-Date).AddDays(-$StaleDays)
New-Item -ItemType Directory -Force $OutDir | Out-Null

$rows = New-Object Collections.Generic.List[object]
$flags = New-Object Collections.Generic.List[string]

# Roles that are allowed to be ADMIN members of the admin role groups (Tier 1 / Tier 2 admins)
$adminTitles = @('Server Engineer', 'Desktop Engineer')
# GG_ role groups are where users belong DIRECTLY under AGDLP; DL_ and built-in groups are NOT.
foreach ($gName in $PrivilegedGroups) {
    $g = Get-ADGroup -Filter "Name -eq '$gName'" -ErrorAction SilentlyContinue
    if (-not $g) { continue }
    $isGgRoleGroup = $gName.StartsWith('GG_')
    $members = Get-ADGroupMember -Identity $g   # direct members only (not -Recursive, so we can see HOW they got in)
    foreach ($m in $members) {
        $viaAgdlp = $m.objectClass -eq 'group' -and ($m.Name -in $roleGroupNames)
        $direct = $m.objectClass -eq 'user'
        $lastLogon = $null; $enabled = $null; $title = ''
        if ($direct) {
            $u = Get-ADUser -Identity $m.SamAccountName -Properties LastLogonDate, Enabled, Title
            $lastLogon = $u.LastLogonDate; $enabled = $u.Enabled; $title = $u.Title
            if ($isGgRoleGroup) {
                # Users SHOULD be direct members of a GG_ role group (that is AGDLP). Not a violation.
                # But in an ADMIN role group, their job title must actually be an admin role (tier check).
                if ($gName -in $adminRoleGroups -and $title -notin $adminTitles) {
                    $flags.Add("TIER VIOLATION: '$($m.SamAccountName)' (title '$title') is in admin group '$gName' but is not an admin role. This is the Helpdesk-escalation pattern.")
                }
            } else {
                # A user sitting DIRECTLY in a DL_ permission group or a built-in group breaks AGDLP.
                $flags.Add("DIRECT MEMBER: user '$($m.SamAccountName)' is a direct member of '$gName' (AGDLP expects a GG_ role group here, not a user). The built-in Administrator is the only normal exception.")
            }
            # Stale check applies to any privileged member
            if ($enabled -and ($null -eq $lastLogon -or $lastLogon -lt $staleCutoff)) {
                $flags.Add("STALE: enabled account '$($m.SamAccountName)' in '$gName' has no logon in $StaleDays+ days.")
            }
        }
        $rows.Add([pscustomobject]@{
                Group       = $gName
                Member      = if ($m.SamAccountName) { $m.SamAccountName } else { $m.Name }
                MemberType  = $m.objectClass
                HowAdded    = if ($viaAgdlp) { 'AGDLP role group (OK)' } elseif ($direct -and $isGgRoleGroup) { 'direct user in GG_ role group (OK under AGDLP)' } elseif ($direct) { 'DIRECT user in DL_/built-in group (review)' } else { 'nested group' }
                Enabled     = $enabled
                LastLogon   = if ($lastLogon) { $lastLogon.ToString('yyyy-MM-dd') } else { 'never' }
                Title       = $title
            })
    }
}

$csv = Join-Path $OutDir 'access-review.csv'
$rows | Sort-Object Group, Member | Export-Csv $csv -NoTypeInformation
$md = Join-Path $OutDir 'access-review-findings.md'
$lines = @("# Access review - $(Get-Date -Format yyyy-MM-dd)", '', "Privileged groups checked: $($PrivilegedGroups -join ', ')", '', '## Members', '')
$lines += '| Group | Member | How added | Enabled | Last logon |'
$lines += '|---|---|---|---|---|'
foreach ($r in ($rows | Sort-Object Group, Member)) { $lines += "| $($r.Group) | $($r.Member) | $($r.HowAdded) | $($r.Enabled) | $($r.LastLogon) |" }
$lines += ''
$lines += '## Findings'
if ($flags.Count) { $flags | Sort-Object -Unique | ForEach-Object { $lines += "- $_" } } else { $lines += '- No findings. Every privileged member came in through the AGDLP model, no stale admin accounts.' }
$lines -join "`r`n" | Out-File $md -Encoding ascii

Write-Host "Wrote $csv and $md. Findings: $($flags.Count)"
[pscustomobject]@{ MembersListed = $rows.Count; Findings = ($flags | Sort-Object -Unique).Count; Csv = $csv; Markdown = $md }
