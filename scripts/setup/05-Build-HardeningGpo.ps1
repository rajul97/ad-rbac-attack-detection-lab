<#
.SYNOPSIS
  Runs on DC01. Builds the Release 2 hardening Group Policy Objects and links them.
.DESCRIPTION
  These GPOs close common attack paths found in the Release 1 exercise and in most
  real Active Directory reviews:
    - LLMNR and NetBIOS name resolution off (stops NBNS/LLMNR poisoning).
    - SMBv1 client and server off (old, unsafe protocol).
    - USB mass storage blocked (data theft / malware on removable drives).
    - UAC tightened and anonymous enumeration of accounts and shares blocked.
    - Windows LAPS: each computer gets a unique, rotating local admin password kept
      in Active Directory, so one stolen local admin password does not open every host.
  Pass -EnableLapsSchema to extend the AD schema for LAPS. Extending the schema is a
  forest-wide, one-way change; it is left OFF by default and gated behind -WhatIf.
.EXAMPLE
  .\05-Build-HardeningGpo.ps1 -WhatIf
.EXAMPLE
  .\05-Build-HardeningGpo.ps1 -EnableLapsSchema
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$EnableLapsSchema,
    [string]$WorkstationOu = 'OU=Tier2'   # where PC01 and other workstations live
)
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory
$dn = (Get-ADDomain).DistinguishedName

function Confirm-Gpo([string]$Name, [string]$Comment) {
    $g = Get-GPO -Name $Name -ErrorAction SilentlyContinue
    if (-not $g) { $g = New-GPO -Name $Name -Comment $Comment }
    $g
}
function Set-Reg($Gpo, $Key, $Value, $Type, $Data) { Set-GPRegistryValue -Name $Gpo -Key $Key -ValueName $Value -Type $Type -Value $Data | Out-Null }
function Confirm-GpLink([string]$Name, [string]$Target) {
    $links = (Get-GPInheritance -Target $Target).GpoLinks
    if ($links.DisplayName -notcontains $Name) { New-GPLink -Name $Name -Target $Target -LinkEnabled Yes | Out-Null }
}

if ($PSCmdlet.ShouldProcess('domain root', 'Build and link GPO-Hardening-Network and GPO-Hardening-Host')) {

    # ---------- GPO-Hardening-Network (domain root) ----------
    $null = Confirm-Gpo 'GPO-Hardening-Network' 'Turn off LLMNR, NetBIOS and SMBv1'
    # LLMNR off
    Set-Reg 'GPO-Hardening-Network' 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' DWord 0
    # SMBv1 client off (service start = disabled) and server off
    Set-Reg 'GPO-Hardening-Network' 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' DWord 4
    Set-Reg 'GPO-Hardening-Network' 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' DWord 0
    # NetBIOS over TCP/IP off via the NetBT interface default (NodeType 2 = P-node, no broadcast)
    Set-Reg 'GPO-Hardening-Network' 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType' DWord 2
    Confirm-GpLink 'GPO-Hardening-Network' $dn

    # ---------- GPO-Hardening-Host (domain root) ----------
    $null = Confirm-Gpo 'GPO-Hardening-Host' 'USB storage block, UAC, anonymous access'
    # Block USB mass storage (deny start of the usbstor driver)
    Set-Reg 'GPO-Hardening-Host' 'HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start' DWord 4
    # UAC: admin approval mode, prompt for consent on the secure desktop
    Set-Reg 'GPO-Hardening-Host' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' DWord 1
    Set-Reg 'GPO-Hardening-Host' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin' DWord 2
    Set-Reg 'GPO-Hardening-Host' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'PromptOnSecureDesktop' DWord 1
    # Block anonymous enumeration of SAM accounts and shares (helps against recon)
    Set-Reg 'GPO-Hardening-Host' 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous' DWord 1
    Set-Reg 'GPO-Hardening-Host' 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymousSAM' DWord 1
    Confirm-GpLink 'GPO-Hardening-Host' $dn
}

# ---------- Windows LAPS (optional, schema change) ----------
# LAPS needs the AD schema extended once before the policy can store passwords.
if ($EnableLapsSchema) {
    if (Get-Command Update-LapsADSchema -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess((Get-ADForest).Name, 'Extend AD schema for Windows LAPS (one-way, forest-wide)')) {
            Update-LapsADSchema -Confirm:$false
            $ou = "$WorkstationOu,$dn"
            Set-LapsADComputerSelfPermission -Identity $ou | Out-Null
        }
    } else {
        Write-Warning 'Update-LapsADSchema is not available on this server. Install the Windows LAPS feature first (it ships in current Windows Server).'
    }
} else {
    Write-Host 'LAPS schema step skipped (default). Re-run with -EnableLapsSchema to extend the schema and delegate PC01.'
}

# The LAPS policy GPO is created either way; it only takes effect once the schema exists.
$null = Confirm-Gpo 'GPO-LAPS' 'Windows LAPS: unique rotating local admin password stored in AD'
Set-Reg 'GPO-LAPS' 'HKLM\Software\Microsoft\Policies\LAPS' 'BackupDirectory' DWord 2      # 2 = Active Directory
Set-Reg 'GPO-LAPS' 'HKLM\Software\Microsoft\Policies\LAPS' 'PasswordComplexity' DWord 4   # upper+lower+digit+symbol
Set-Reg 'GPO-LAPS' 'HKLM\Software\Microsoft\Policies\LAPS' 'PasswordLength' DWord 20
Set-Reg 'GPO-LAPS' 'HKLM\Software\Microsoft\Policies\LAPS' 'PasswordAgeDays' DWord 30
Set-Reg 'GPO-LAPS' 'HKLM\Software\Microsoft\Policies\LAPS' 'PostAuthenticationActions' DWord 3  # reset password + log off after use
if ($WorkstationOu) { Confirm-GpLink 'GPO-LAPS' "$WorkstationOu,$dn" }

Write-Host 'Hardening GPOs built. Run gpupdate /force on targets (or reboot PC01) to apply.'
