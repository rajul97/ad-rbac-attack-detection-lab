<#
.SYNOPSIS
  Runs on PC01. Sets the static IP and joins lab.local.
#>
param([Parameter(Mandatory)][string]$PasswordFile)
$ErrorActionPreference = 'Stop'
$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 192.168.56.20 -PrefixLength 24 | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 192.168.56.10
$secret = ConvertTo-SecureString (Get-Content $PasswordFile -Raw).Trim() -AsPlainText -Force
$cred = New-Object pscredential('LAB\Administrator', $secret)
$join = @{ DomainName = 'lab.local'; Credential = $cred; OUPath = 'OU=Workstations,DC=lab,DC=local'; Force = $true }
if ($env:COMPUTERNAME -ne 'PC01') { $join.NewName = 'PC01' }
Add-Computer @join
Remove-Item $PasswordFile -Force
