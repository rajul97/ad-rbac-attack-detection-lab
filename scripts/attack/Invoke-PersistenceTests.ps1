<#
.SYNOPSIS
  Release 3 persistence / defence-evasion tests (T5-T8). Safe by design, with cleanup.
.DESCRIPTION
  These run AFTER an attacker already has admin (they follow the Release 1 escalation).
  Each one makes a small, logged change, so the matching detection has a real event,
  then undoes it so the lab is left clean (pass -NoCleanup to leave the changes).
    T5 Backdoor account   (T1136.002) create a service-looking user, add to GG_Server_Admin.
    T6 Scheduled task     (T1053.005) register a task that runs a harmless command.
    T7 Object ACL change  (T1222.001) grant a normal user rights on an OU (dsacls).
    T8 Tier 0 logon check (T1078.002) check the Tier 0 logon-restriction control exists.
  NO real malware, no cracking, no credential dumping. The scheduled task only writes a
  text file. Everything targets the lab on 192.168.56.0/24.
.EXAMPLE
  .\Invoke-PersistenceTests.ps1 -EvidenceDir C:\LabEvidence
#>
[CmdletBinding()]
param(
    [string]$EvidenceDir = 'C:\LabEvidence',
    [string]$BackdoorSam = 'svc_updatesvc',
    [switch]$NoCleanup
)
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
New-Item -ItemType Directory -Force $EvidenceDir | Out-Null
$log = Join-Path $EvidenceDir 'persistence-test-log.csv'
$dn = (Get-ADDomain).DistinguishedName
$nb = (Get-ADDomain).NetBIOSName
$src = $env:COMPUTERNAME
$rows = New-Object Collections.Generic.List[object]
function Start-Test([string]$Id, [string]$Name, [string]$Attck) { [pscustomobject]@{ Id=$Id; Name=$Name; AttckId=$Attck; StartUtc=(Get-Date).ToUniversalTime().ToString('o'); EndUtc=$null; Command=$null; User=$null; SourceMachine=$src; Result=$null } }
function Stop-Test($t, [string]$Command, [string]$User, [string]$Result) { $t.EndUtc=(Get-Date).ToUniversalTime().ToString('o'); $t.Command=$Command; $t.User=$User; $t.Result=$Result; $rows.Add($t); Write-Host "[$($t.Id)] $Result" }
$who = "$env:USERDOMAIN\$env:USERNAME"

# ---- T5: Backdoor account (T1136.002) ----
$t = Start-Test 'T5' 'Create a service-looking backdoor admin' 'T1136.002'
try {
    $pw = ([Convert]::ToBase64String((1..24 | ForEach-Object {Get-Random -Max 256})) -replace '[^A-Za-z0-9]','') + '!9Aa'
    New-ADUser -Name $BackdoorSam -SamAccountName $BackdoorSam -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true -Description 'Windows Update helper' -Path "OU=Tier1,$dn" -ErrorAction Stop
    Add-ADGroupMember -Identity 'GG_Server_Admin' -Members $BackdoorSam -ErrorAction Stop
    $r = "Created $BackdoorSam and added to GG_Server_Admin (looks like a service account)"
} catch { $r = "Failed: $($_.Exception.Message)" }
Stop-Test $t "New-ADUser $BackdoorSam; Add-ADGroupMember GG_Server_Admin" $who $r

# ---- T6: Scheduled task persistence (T1053.005) ----
$t = Start-Test 'T6' 'Register a scheduled task for persistence' 'T1053.005'
$taskName = 'WindowsUpdateHealthCheck'
try {
    $cmd = 'powershell.exe -NoProfile -Command "Set-Content C:\Windows\Temp\wu-health.txt (Get-Date)"'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -Command "Set-Content C:\Windows\Temp\wu-health.txt (Get-Date)"'
    $trigger = New-ScheduledTaskTrigger -AtStartup
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -RunLevel Highest -User 'SYSTEM' -Force -ErrorAction Stop | Out-Null
    $r = "Registered scheduled task '$taskName' running as SYSTEM at startup"
} catch { $r = "Failed: $($_.Exception.Message)" }
Stop-Test $t "Register-ScheduledTask $taskName (SYSTEM, at startup)" $who $r

# ---- T7: Object permission change (T1222.001) ----
$t = Start-Test 'T7' 'Grant a normal user rights on an OU' 'T1222.001'
# pick a non-admin user (first Sales user) and grant GenericAll on the Staff OU
try {
    $victimUser = (Get-ADUser -Filter "Enabled -eq 'true'" -SearchBase "OU=Sales,OU=Staff,$dn" -ResultSetSize 1).SamAccountName
    if (-not $victimUser) { $victimUser = (Get-ADUser -Filter * -SearchBase "OU=Staff,$dn" -ResultSetSize 1).SamAccountName }
    $targetObj = "OU=Staff,$dn"
    $out = & dsacls $targetObj /G "$nb\${victimUser}:GA" 2>&1
    $r = "Granted $victimUser GenericAll on OU=Staff (dsacls). exit=$LASTEXITCODE"
} catch { $r = "Failed: $($_.Exception.Message)" }
Stop-Test $t "dsacls `"OU=Staff`" /G $nb\${victimUser}:GA" $who $r

# ---- T8: Tier 0 logon restriction control check (T1078.002) ----
$t = Start-Test 'T8' 'Check Tier 0 logon restriction exists' 'T1078.002'
$ctrl = Get-GPO -Name 'GPO-Tier0-Isolation' -ErrorAction SilentlyContinue
if ($ctrl) {
    $r = "Control present: GPO-Tier0-Isolation exists (denies Tier 0 interactive/RDP logon on Tier 2 hosts). Live logon-denied test needs PC01 (not built) = NOT TESTED."
} else {
    $r = "Control MISSING: GPO-Tier0-Isolation not found. Build it with 07-Build-Tier0-Isolation.ps1. NOT TESTED."
}
Stop-Test $t "Get-GPO GPO-Tier0-Isolation" $who $r

$rows | Export-Csv $log -Append -NoTypeInformation
Write-Host "Saved $($rows.Count) rows to $log"

# ---- Cleanup (default) ----
if (-not $NoCleanup) {
    Write-Host 'Cleaning up T5-T7 changes (events are already logged)...'
    Remove-ADGroupMember -Identity 'GG_Server_Admin' -Members $BackdoorSam -Confirm:$false -ErrorAction SilentlyContinue
    Remove-ADUser -Identity $BackdoorSam -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item 'C:\Windows\Temp\wu-health.txt' -ErrorAction SilentlyContinue
    if ($victimUser) { & dsacls "OU=Staff,$dn" /R "$nb\$victimUser" 2>&1 | Out-Null }
    Write-Host 'Cleanup done. Re-run with -NoCleanup to leave the changes in place.'
}
$rows | Format-Table Id, AttckId, Result -Auto
