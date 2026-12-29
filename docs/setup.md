# Setup

How to build the lab from nothing. Run the host scripts from the repo on the host PC.
All passwords come from a file outside the repo (see DECISIONS.md).

## 0. Before you start
- VirtualBox 7.x, a host-only adapter on 192.168.56.1, and Splunk Enterprise on the host.
- Download the evaluation ISOs to `C:\Users\<you>\VirtualBox VMs\ad-rbac-lab\iso`:
  - Windows Server 2022 Evaluation (Microsoft Evaluation Center)
  - Windows 11 Enterprise Evaluation (Microsoft Evaluation Center)
- Create a random admin password file outside the repo, e.g. `..\private\labadmin.pw`.

## 1. Build the VMs
```powershell
.\scripts\host\New-LabVM.ps1 -Name DC01 -LabRoot 'C:\Users\you\VirtualBox VMs\ad-rbac-lab' -PasswordFile ..\private\labadmin.pw
.\scripts\host\New-LabVM.ps1 -Name PC01 -LabRoot 'C:\Users\you\VirtualBox VMs\ad-rbac-lab' -PasswordFile ..\private\labadmin.pw
```

## 2. Make DC01 a domain controller (run inside DC01)
```powershell
.\scripts\setup\01-Install-DomainController.ps1 -Stage Network   # then restart
.\scripts\setup\01-Install-DomainController.ps1 -Stage Forest -DsrmPasswordFile C:\LabPrivate\dsrm.pw   # then restart
```

## 3. Build RBAC and GPOs (run inside DC01)
```powershell
.\scripts\setup\03-Build-Rbac.ps1
.\scripts\setup\04-Build-Gpo.ps1
gpupdate /force
```

## 4. Create the 30 staff
```powershell
.\scripts\New-Employee.ps1 -CsvPath .\scripts\new-starters.csv -PasswordOut C:\LabPrivate\new-users.csv -WhatIf   # check first
.\scripts\New-Employee.ps1 -CsvPath .\scripts\new-starters.csv -PasswordOut C:\LabPrivate\new-users.csv
```

## 5. Join PC01 (run inside PC01)
```powershell
.\scripts\setup\02-Join-Workstation.ps1 -PasswordFile C:\LabPrivate\labadmin.pw
```

## 6. Logging
- On the host: `.\scripts\host\Setup-Splunk.ps1 -PasswordFile ..\private\splunk.pw`
- On DC01 and PC01: install the Universal Forwarder and Sysmon, point the forwarder at the host on 9997, forward the Security, System and PowerShell logs and the Sysmon channel to index `win`.
- Confirm these events arrive before going on: 4624, 4768, 4769, 4728, 5136 and Sysmon.

## 7. Baseline, attacks, detections
```powershell
.\scripts\Record-Baseline.ps1 -Minutes 60
# take a VM snapshot here
.\scripts\attack\Invoke-AttackTests.ps1 -HelpdeskCredential (Get-Credential LAB\<helpdesk user>)
# run each search in detections\splunk\ and save the output to evidence\
.\scripts\respond\Fix-PlantedWeakness.ps1 -AttackerSam <helpdesk user>
```
