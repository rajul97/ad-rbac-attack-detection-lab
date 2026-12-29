<#
.SYNOPSIS
  Runs the four safe attack tests on the lab and records each one in evidence/test-log.csv.
.DESCRIPTION
  SAFE BY DESIGN. No real malware, no password cracking, no credential dumping.
  T1 sprays one wrong password at 10 users, then one correct Helpdesk login.
  T2 runs a base64 PowerShell that only prints whoami and hostname.
  T3 asks for service tickets with klist (Kerberoast-style request only, no cracking).
  T4 uses the planted weakness to add the Helpdesk user to GG_Server_Admin.
  Run on PC01 (or DC01) inside the lab only. Pass the Helpdesk sign-in with -HelpdeskCredential.
.NOTES
  The attacker here is a Helpdesk user. Everything targets the lab on 192.168.56.0/24.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][pscredential]$HelpdeskCredential,
    [string]$EvidenceDir = 'C:\LabEvidence',
    [string]$SprayWrongPassword = 'Wrong-Password-123!',
    [string]$Target = 'DC01.lab.local'
)
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
New-Item -ItemType Directory -Force $EvidenceDir | Out-Null
$log = Join-Path $EvidenceDir 'test-log.csv'
$src = $env:COMPUTERNAME
$rows = New-Object Collections.Generic.List[object]
function Start-Test([string]$Id, [string]$Name, [string]$Attck) { [pscustomobject]@{ Id=$Id; Name=$Name; AttckId=$Attck; StartUtc=(Get-Date).ToUniversalTime().ToString('o'); EndUtc=$null; Command=$null; User=$null; SourceMachine=$src; Result=$null } }
function Stop-Test($t, [string]$Command, [string]$User, [string]$Result) { $t.EndUtc=(Get-Date).ToUniversalTime().ToString('o'); $t.Command=$Command; $t.User=$User; $t.Result=$Result; $rows.Add($t); Write-Host "[$($t.Id)] $Result" }

# ---- T1: Password spray (T1110.003) ----
$t = Start-Test 'T1' 'Password spray then one real login' 'T1110.003'
$targets = (Get-ADUser -Filter "Enabled -eq 'true'" -SearchBase (Get-ADDomain).DistinguishedName -ResultSetSize 10).SamAccountName
$pdc = (Get-ADDomain).PDCEmulator
foreach ($u in $targets) {
    $cred = New-Object pscredential("LAB\$u", (ConvertTo-SecureString $SprayWrongPassword -AsPlainText -Force))
    try { Get-ADUser -Identity $u -Server $pdc -Credential $cred -ErrorAction Stop | Out-Null } catch {}
}
try { Get-ADUser -Identity $HelpdeskCredential.UserName.Split('\')[-1] -Server $pdc -Credential $HelpdeskCredential -ErrorAction Stop | Out-Null; $r1='Spray sent to 10 users, real Helpdesk login succeeded' } catch { $r1="Real login failed: $($_.Exception.Message)" }
Stop-Test $t "10x bad logon ($SprayWrongPassword), then valid Helpdesk logon" ($HelpdeskCredential.UserName) $r1

# ---- T2: Harmless encoded PowerShell (T1059.001) ----
$t = Start-Test 'T2' 'Base64 encoded PowerShell, read-only' 'T1059.001'
$inner = 'whoami; hostname'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
$out = & powershell.exe -NoProfile -EncodedCommand $enc 2>&1
Stop-Test $t "powershell -EncodedCommand <base64 of: $inner>" "$env:USERDOMAIN\$env:USERNAME" "Ran, output: $($out -join ' ')"

# ---- T3: Service ticket requests (T1558.003) ----
$t = Start-Test 'T3' 'Request tickets for four service accounts' 'T1558.003'
$spns = 'MSSQLSvc/sql01.lab.local:1433','HTTP/intranet.lab.local','backup/bkp01.lab.local','HTTP/reports.lab.local'
$got = foreach ($spn in $spns) { & klist get $spn 2>&1 | Select-String 'cached|error' | Select-Object -First 1 }
Stop-Test $t "klist get for 4 SPNs within a few minutes" "$env:USERDOMAIN\$env:USERNAME" "Requested $($spns.Count) service tickets"

# ---- T4: Abuse planted weakness (T1098.007) ----
$t = Start-Test 'T4' 'Helpdesk adds itself to GG_Server_Admin' 'T1098.007'
$me = $HelpdeskCredential.UserName.Split('\')[-1]
try {
    Add-ADGroupMember -Identity 'GG_Server_Admin' -Members $me -Credential $HelpdeskCredential -ErrorAction Stop
    $r4 = 'Added to GG_Server_Admin through the planted weakness'
} catch { $r4 = "Blocked (good if already fixed): $($_.Exception.Message)" }
Stop-Test $t "Add-ADGroupMember GG_Server_Admin -Members $me (as Helpdesk)" ($HelpdeskCredential.UserName) $r4

$rows | Export-Csv $log -Append -NoTypeInformation
Write-Host "Saved $($rows.Count) rows to $log"
$rows | Format-Table Id, AttckId, Result -Auto
