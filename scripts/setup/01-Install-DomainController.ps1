<#
.SYNOPSIS
  Runs on DC01. Sets the static IP, then builds the lab.local forest and DNS.
.NOTES
  Run it once with -Stage Network, restart, then run it with -Stage Forest.
#>
param(
    [Parameter(Mandatory)][ValidateSet('Network', 'Forest')][string]$Stage,
    [string]$DsrmPasswordFile
)
$ErrorActionPreference = 'Stop'
if ($Stage -eq 'Network') {
    $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
    Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 192.168.56.10 -PrefixLength 24 | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
    if ($env:COMPUTERNAME -ne 'DC01') { Rename-Computer -NewName DC01 -Force }
    Install-WindowsFeature AD-Domain-Services, DNS, GPMC, RSAT-AD-PowerShell | Select-Object Success, RestartNeeded
}
else {
    $dsrm = ConvertTo-SecureString (Get-Content $DsrmPasswordFile -Raw).Trim() -AsPlainText -Force
    Import-Module ADDSDeployment
    Install-ADDSForest -DomainName lab.local -DomainNetbiosName LAB -InstallDns -SafeModeAdministratorPassword $dsrm -NoRebootOnCompletion -Force |
        Select-Object Status, Message
    Remove-Item $DsrmPasswordFile -Force
}
