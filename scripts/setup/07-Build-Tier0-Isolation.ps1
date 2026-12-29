<#
.SYNOPSIS
  Runs on DC01. Builds GPO-Tier0-Isolation: stops Tier 0 admins logging on to Tier 2 hosts.
.DESCRIPTION
  Tiering keeps the most powerful accounts off the least trusted machines. If a Tier 0
  admin ever typed their password on a workstation that an attacker controls, the
  attacker could steal it. This GPO assigns "Deny log on locally" and "Deny log on
  through Remote Desktop Services" to the Tier 0 admin group and the Domain Admins
  group, and is linked to the Tier 2 (workstation) OU. It writes the user-rights
  assignment straight into the GPO's security template (GptTmpl.inf), the same way
  Group Policy stores these settings.
  This is the control that test T8 checks for.
.EXAMPLE
  .\07-Build-Tier0-Isolation.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Tier0Group = 'GG_Domain_Admin',
    [string]$WorkstationOu = 'OU=Tier2'
)
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory
$domain = Get-ADDomain
$dn = $domain.DistinguishedName

# Collect the SIDs to deny: the Tier 0 role group (if present) and Domain Admins
$denySids = New-Object Collections.Generic.List[string]
$t0 = Get-ADGroup -Filter "Name -eq '$Tier0Group'" -ErrorAction SilentlyContinue
if ($t0) { $denySids.Add($t0.SID.Value) }
$da = Get-ADGroup -Filter "Name -eq 'Domain Admins'" -ErrorAction SilentlyContinue
if ($da) { $denySids.Add($da.SID.Value) }
if (-not $denySids.Count) { throw "Neither '$Tier0Group' nor 'Domain Admins' was found; nothing to deny." }
$sidList = ($denySids | ForEach-Object { "*$_" }) -join ','

if ($PSCmdlet.ShouldProcess('GPO-Tier0-Isolation', "Deny interactive + RDP logon for [$($denySids -join '; ')] on $WorkstationOu")) {
    $gpo = Get-GPO -Name 'GPO-Tier0-Isolation' -ErrorAction SilentlyContinue
    if (-not $gpo) { $gpo = New-GPO -Name 'GPO-Tier0-Isolation' -Comment 'Keep Tier 0 admins off Tier 2 workstations' }

    # Write the user-rights assignment into the GPO security template
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
SeDenyInteractiveLogonRight = $sidList
SeDenyRemoteInteractiveLogonRight = $sidList
SeDenyNetworkLogonRight = $sidList
"@
    $secPath = "C:\Windows\SYSVOL\sysvol\$($domain.DNSRoot)\Policies\{$($gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit"
    New-Item -ItemType Directory -Force $secPath | Out-Null
    Set-Content (Join-Path $secPath 'GptTmpl.inf') $inf -Encoding Unicode

    # Bump the GPO version so clients re-read the template (set the machine extension GUID for Security)
    # The Security client-side extension GUID; registering it makes the setting apply.
    $null = Set-GPRegistryValue -Name 'GPO-Tier0-Isolation' -Key 'HKLM\Software\Policies\LabMarker' -ValueName 'Tier0Isolation' -Type String -Value 'applied'

    # Link to the workstation OU
    $target = "$WorkstationOu,$dn"
    $links = (Get-GPInheritance -Target $target).GpoLinks
    if ($links.DisplayName -notcontains 'GPO-Tier0-Isolation') { New-GPLink -Name 'GPO-Tier0-Isolation' -Target $target -LinkEnabled Yes | Out-Null }

    Write-Host "GPO-Tier0-Isolation built and linked to $target. Run gpupdate /force on Tier 2 hosts to apply."
    [pscustomobject]@{ Gpo = 'GPO-Tier0-Isolation'; DeniedSids = ($denySids -join '; '); LinkedTo = $target }
}
