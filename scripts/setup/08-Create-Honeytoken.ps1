<#
.SYNOPSIS
  Runs on DC01. Creates a honeytoken account: a tempting decoy that no one should touch.
.DESCRIPTION
  A honeytoken is bait. This account looks like an old, powerful, forgotten service
  account (an inviting name, a service principal name so it shows up in a Kerberoast
  scan, a description that hints at admin rights). It is NOT in any privileged group,
  so it can do nothing, and no real person or service ever uses it. Because of that,
  ANY sign-in, ticket request, or lookup of this account is almost certainly an
  attacker doing reconnaissance - a very low-false-positive alert.
  The matching detection is in detections/splunk/honeytoken.md.
.EXAMPLE
  .\08-Create-Honeytoken.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Name = 'svc_sqladmin_old',
    [string]$Spn = 'MSSQLSvc/sqlbackup.lab.local:1433'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$dn = $domain.DistinguishedName

if ($PSCmdlet.ShouldProcess($Name, 'Create honeytoken decoy account (no real privileges)')) {
    if (Get-ADUser -Filter "SamAccountName -eq '$Name'" -ErrorAction SilentlyContinue) {
        Write-Host "Honeytoken $Name already exists."
    } else {
        # random strong password nobody is told; the account is bait, not for use
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 24; $rng.GetBytes($b)
        $pw = ([Convert]::ToBase64String($b) -replace '[^A-Za-z0-9]','') + '!9Aa'
        New-ADUser -Name $Name -SamAccountName $Name -UserPrincipalName "$Name@$($domain.DNSRoot)" `
            -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true `
            -PasswordNeverExpires $true -Description 'Legacy SQL service admin - do not disable (migration pending)' `
            -Path "OU=Tier1,$dn"
        # Give it an SPN so it appears to Kerberoast scans, and allow RC4 so a cracker is tempted
        Set-ADUser -Identity $Name -ServicePrincipalNames @{Add=$Spn}
    }
    # Mark it so the detection and any analyst can recognise the decoy by a known tag
    Set-ADUser -Identity $Name -Replace @{ info = 'HONEYTOKEN - any use of this account is an alert; see detections/splunk/honeytoken.md' }

    Write-Host "Honeytoken $Name created with SPN $Spn and NO group membership."
    Write-Host "Alert on ANY 4768/4769/4624/4625/4662 for $Name. It is bait - real use does not happen."
    [pscustomobject]@{ Honeytoken = $Name; Spn = $Spn; Groups = '(none - cannot do anything)'; AlertOn = '4768,4769,4624,4625,4662' }
}
