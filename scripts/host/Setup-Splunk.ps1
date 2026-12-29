<#
.SYNOPSIS
  Host PC. Sets the Splunk index "win", a receiver on 9997, and one host-only firewall rule.
.NOTES
  The firewall rule only allows 9997 from the host-only subnet 192.168.56.0/24.
#>
param([string]$SplunkHome = 'C:\Program Files\Splunk', [string]$PasswordFile)
$ErrorActionPreference = 'Stop'
$splunk = Join-Path $SplunkHome 'bin\splunk.exe'
$pw = (Get-Content $PasswordFile -Raw).Trim()
& $splunk add index win -auth "admin:$pw"
& $splunk enable listen 9997 -auth "admin:$pw"
if (-not (Get-NetFirewallRule -DisplayName 'Splunk 9997 host-only' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'Splunk 9997 host-only' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9997 -RemoteAddress 192.168.56.0/24 | Out-Null
}
Write-Host 'Splunk index win and receiver 9997 ready (host-only).'
