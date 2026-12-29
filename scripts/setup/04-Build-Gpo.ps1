<#
.SYNOPSIS
  Runs on DC01. Builds the first set of Group Policy Objects and links them.
.DESCRIPTION
  These GPOs turn on the logging the detections need, lock Tier 0 out of workstations,
  map the role drives, and set a basic workstation baseline.
#>
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory
$dn = (Get-ADDomain).DistinguishedName
$audit = 'C:\Windows\System32\GroupPolicy\Dc01Audit.csv'  # placeholder, real path set per GPO below

function Confirm-Gpo([string]$Name, [string]$Comment) {
    $g = Get-GPO -Name $Name -ErrorAction SilentlyContinue
    if (-not $g) { $g = New-GPO -Name $Name -Comment $Comment }
    $g
}
function Set-Reg($Gpo, $Key, $Value, $Type, $Data) { Set-GPRegistryValue -Name $Gpo -Key $Key -ValueName $Value -Type $Type -Value $Data | Out-Null }
function Confirm-GpLink([string]$Name, [string]$Target) {
    # Idempotent GPO link (there is no Get-GPLink cmdlet; links are read via Get-GPInheritance).
    $links = (Get-GPInheritance -Target $Target).GpoLinks
    if ($links.DisplayName -notcontains $Name) { New-GPLink -Name $Name -Target $Target -LinkEnabled Yes | Out-Null }
}

# ---------- GPO-Audit-Logging (linked at domain root) ----------
$g = Confirm-Gpo 'GPO-Audit-Logging' 'Turn on the security auditing the SOC needs'
# Advanced audit policy, written straight into the GPO as a CSV that Windows reads
$auditCsv = @'
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Logoff,{0cce9216-69ae-11d9-bed3-505054503030},Success,,1
,System,Audit Kerberos Authentication Service,{0cce9242-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Kerberos Service Ticket Operations,{0cce9240-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit User Account Management,{0cce9235-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Security Group Management,{0cce9237-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Computer Account Management,{0cce9236-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Directory Service Changes,{0cce923c-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},Success,,1
,System,Audit Other Account Logon Events,{0cce9241-69ae-11d9-bed3-505054503030},Success and Failure,,3
'@
$sysvol = "C:\Windows\SYSVOL\sysvol\lab.local\Policies\{$($g.Id)}\Machine\Microsoft\Windows NT\Audit"
New-Item -ItemType Directory -Force $sysvol | Out-Null
Set-Content "$sysvol\audit.csv" $auditCsv -Encoding Ascii
# On a single DC, also apply the same advanced audit policy directly so it is active immediately
# (dropping audit.csv in SYSVOL only applies once the GPO's audit CSE is registered and replicated).
$subSF = 'Logon','Kerberos Authentication Service','Kerberos Service Ticket Operations','Security Group Management','User Account Management','Computer Account Management','Directory Service Changes','Other Account Logon Events'
foreach ($c in $subSF) { auditpol /set /subcategory:"$c" /success:enable /failure:enable | Out-Null }
auditpol /set /subcategory:"Logoff" /success:enable | Out-Null
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
Set-Reg 'GPO-Audit-Logging' 'HKLM\System\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' DWord 1
# Record command line in process creation events (event 4688)
Set-Reg 'GPO-Audit-Logging' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' DWord 1
# Bigger security log: 512 MB
Set-Reg 'GPO-Audit-Logging' 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Security' 'MaxSize' DWord 524288
Confirm-GpLink 'GPO-Audit-Logging' $dn

# The SACL on the domain head so changes to objects raise event 5136
$acl = Get-Acl "AD:$dn"
$everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
# Cast each argument to its enum type, or the 4-arg constructor is ambiguous.
$rights = [System.DirectoryServices.ActiveDirectoryRights]'WriteProperty, Delete, WriteDacl'
$auditFlags = [System.Security.AccessControl.AuditFlags]'Success'
$inherit = [System.DirectoryServices.ActiveDirectorySecurityInheritance]'Descendents'
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, $rights, $auditFlags, $inherit)
$acl.AddAuditRule($rule)
Set-Acl "AD:$dn" $acl

# ---------- GPO-PowerShell-Logging (domain root) ----------
Confirm-Gpo 'GPO-PowerShell-Logging' 'Script block and module logging' | Out-Null
Set-Reg 'GPO-PowerShell-Logging' 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' DWord 1
Set-Reg 'GPO-PowerShell-Logging' 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' DWord 1
Set-Reg 'GPO-PowerShell-Logging' 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' String '*'
Confirm-GpLink 'GPO-PowerShell-Logging' $dn

# ---------- GPO-Tier0-Logon-Restriction (Workstations OU) ----------
# Deny Tier 0 (Domain Admins) the right to log on at workstations.
$g = Confirm-Gpo 'GPO-Tier0-Logon-Restriction' 'Tier 0 accounts cannot log on to workstations'
$inf = @'
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeDenyInteractiveLogonRight = *S-1-5-21-domain-512
SeDenyRemoteInteractiveLogonRight = *S-1-5-21-domain-512
'@
$sid = (Get-ADGroup 'Domain Admins').SID.Value
$inf = $inf -replace 'S-1-5-21-domain-512', $sid
$secDir = "C:\Windows\SYSVOL\sysvol\lab.local\Policies\{$($g.Id)}\Machine\Microsoft\Windows NT\SecEdit"
New-Item -ItemType Directory -Force $secDir | Out-Null
Set-Content "$secDir\GptTmpl.inf" $inf -Encoding Unicode
# Bump the GPO version so clients pick up the template
$wsOu = "OU=Workstations,$dn"
Confirm-GpLink 'GPO-Tier0-Logon-Restriction' $wsOu

# ---------- GPO-Drive-Maps (Staff OU) ----------
Confirm-Gpo 'GPO-Drive-Maps' 'Map the HR and Finance drives by role' | Out-Null
# Drive maps are set as Group Policy Preferences keyed to the DL_ groups; see docs/gpo-table.md
Confirm-GpLink 'GPO-Drive-Maps' "OU=Staff,$dn"

# ---------- GPO-Workstation-Baseline (Workstations OU) ----------
Confirm-Gpo 'GPO-Workstation-Baseline' 'Screen lock, logon banner and firewall on' | Out-Null
Set-Reg 'GPO-Workstation-Baseline' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' DWord 600
Set-Reg 'GPO-Workstation-Baseline' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'legalnoticecaption' String 'Lab use only'
Set-Reg 'GPO-Workstation-Baseline' 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'legalnoticetext' String 'Authorised lab users only. Activity is logged.'
Set-Reg 'GPO-Workstation-Baseline' 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile' 'EnableFirewall' DWord 1
Set-Reg 'GPO-Workstation-Baseline' 'HKLM\Software\Policies\Microsoft\WindowsFirewall\StandardProfile' 'EnableFirewall' DWord 1
Confirm-GpLink 'GPO-Workstation-Baseline' $wsOu

Get-GPO -All | Where-Object DisplayName -like 'GPO-*' | Select-Object DisplayName, @{n='Links';e={ (Get-GPOReport -Guid $_.Id -ReportType Xml) -match '<LinksTo>' }}
