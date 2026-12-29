<#
.SYNOPSIS
  Runs on DC01. Creates a group Managed Service Account (gMSA) for a service.
.DESCRIPTION
  A gMSA is a service account whose password Active Directory sets and rotates on
  its own (every 30 days), so no human ever knows it and it cannot be Kerberoasted
  for an offline crack the way a human-set service-account password can. This
  replaces one of the Release 1 service accounts (for example svc_report) with a
  managed one, to show the safer pattern next to the weak one.
  Steps: create the KDS root key if the forest has none, make a group that lists the
  hosts allowed to use the account, create the gMSA, and (optionally) point an
  existing SPN at it.
.EXAMPLE
  .\06-Install-Gmsa.ps1 -Name gmsa_report -AllowedHosts DC01 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Name = 'gmsa_report',
    [string[]]$AllowedHosts = @('DC01'),
    [string]$Spn = 'HTTP/reports.lab.local',
    [string]$ServiceOu = 'OU=Services,OU=Tier1'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$dnsRoot = $domain.DNSRoot

# 1. KDS root key (needed once per forest; normally effective after 10 h, -10 h forces it now in a lab)
if (-not (Get-KdsRootKey -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess('forest', 'Create KDS root key (lab: effective immediately)')) {
        Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
    }
}

# 2. Group of hosts allowed to retrieve the gMSA password
$grpName = "GG_$($Name)_Hosts"
if (-not (Get-ADGroup -Filter "Name -eq '$grpName'" -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess($grpName, 'Create host group for the gMSA')) {
        New-ADGroup -Name $grpName -GroupScope Global -GroupCategory Security -Path "OU=Groups,$($domain.DistinguishedName)" -Description "Hosts allowed to use $Name"
    }
}
foreach ($h in $AllowedHosts) {
    $comp = Get-ADComputer -Filter "Name -eq '$h'" -ErrorAction SilentlyContinue
    if ($comp -and $PSCmdlet.ShouldProcess($h, "Add to $grpName")) {
        Add-ADGroupMember -Identity $grpName -Members $comp -ErrorAction SilentlyContinue
    }
}

# 3. The gMSA itself
if (-not (Get-ADServiceAccount -Filter "Name -eq '$Name'" -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess($Name, "Create gMSA, DNS $Name.$dnsRoot, allowed hosts $grpName")) {
        $path = "$ServiceOu,$($domain.DistinguishedName)"
        if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Services'" -SearchBase "OU=Tier1,$($domain.DistinguishedName)" -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name 'Services' -Path "OU=Tier1,$($domain.DistinguishedName)" -ProtectedFromAccidentalDeletion $true -ErrorAction SilentlyContinue
        }
        New-ADServiceAccount -Name $Name -DNSHostName "$Name.$dnsRoot" `
            -PrincipalsAllowedToRetrieveManagedPassword $grpName `
            -KerberosEncryptionType AES128, AES256 `
            -Path $path `
            -ServicePrincipalNames $Spn
    }
}

Write-Host "gMSA $Name is ready. On each allowed host: Install-ADServiceAccount $Name, then set the service to log on as $($domain.NetBIOSName)\$Name`$ (no password)."
Write-Host "The password is managed by AD and rotates every 30 days; it is AES-only, so it does not present an RC4 ticket to Kerberoast."
[pscustomobject]@{ Gmsa = $Name; HostGroup = $grpName; AllowedHosts = ($AllowedHosts -join ', '); Spn = $Spn; Encryption = 'AES128, AES256' }
