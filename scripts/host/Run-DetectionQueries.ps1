<#
.SYNOPSIS
  Host PC. Runs each Splunk detection against the lab data and the baseline, and saves the
  raw results, misses and false alerts to evidence/.
.DESCRIPTION
  Uses the Splunk REST API on localhost. It saves exactly what Splunk returns. Nothing is edited.
#>
param(
    [string]$SplunkHome = 'C:\Program Files\Splunk',
    [Parameter(Mandatory)][string]$PasswordFile,
    [string]$EvidenceDir
)
$ErrorActionPreference = 'Stop'
if (-not $EvidenceDir) { $EvidenceDir = Join-Path (Split-Path $PSScriptRoot -Parent | Split-Path -Parent) 'evidence' }
New-Item -ItemType Directory -Force $EvidenceDir | Out-Null
$splunk = Join-Path $SplunkHome 'bin\splunk.exe'
$auth = "admin:$((Get-Content $PasswordFile -Raw).Trim())"

$searches = [ordered]@{
    'T1-password-spray'      = 'search index=win sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4771) | eval user=coalesce(Account_Name,TargetUserName) | search user!="-" NOT user="*$" | stats dc(user) AS users_failed values(user) AS tried by src_ip | where users_failed>=8'
    'T2-encoded-powershell'  = 'search index=win (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe") | eval cl=lower(CommandLine) | search cl="*-enc*" OR cl="*frombase64*" | table _time Computer User CommandLine'
    'T3a-rc4-0x17'           = 'search index=win sourcetype="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 NOT Service_Name="krbtgt" NOT Service_Name="*$" | table _time Account_Name Service_Name Ticket_Encryption_Type'
    'T3b-behaviour'          = 'search index=win sourcetype="WinEventLog:Security" EventCode=4769 NOT Service_Name="krbtgt" NOT Service_Name="*$" | bin _time span=10m | stats dc(Service_Name) AS services values(Service_Name) AS names by _time Account_Name | where services>=3'
    'T4-privileged-group'    = 'search index=win sourcetype="WinEventLog:Security" (EventCode=4728 OR EventCode=4732) | eval group=coalesce(Group_Name,TargetUserName) | search group IN ("GG_Server_Admin","Domain Admins","GG_Domain_Admin","Administrators","Server Operators") | table _time group Member_Name Subject_User_Name'
    'T3-encryption-type'     = 'search index=win sourcetype="WinEventLog:Security" EventCode=4769 NOT Service_Name="krbtgt" NOT Service_Name="*$" | stats count by Ticket_Encryption_Type'
    'baseline-false-alerts'  = 'search index=win sourcetype="WinEventLog:Security" (EventCode=4728 OR EventCode=4732) earliest=-24h | stats count'
}
$summary = foreach ($name in $searches.Keys) {
    $out = Join-Path $EvidenceDir "$name.csv"
    & $splunk search "$($searches[$name]) | head 1000" -auth $auth -output csv -maxout 1000 -earliest_time '-7d' -latest_time 'now' | Set-Content $out
    $rows = @(Import-Csv $out).Count
    [pscustomobject]@{ Detection = $name; Rows = $rows; File = "evidence/$name.csv" }
}
$summary | Export-Csv (Join-Path $EvidenceDir 'detection-summary.csv') -NoTypeInformation
$summary | Format-Table -Auto
