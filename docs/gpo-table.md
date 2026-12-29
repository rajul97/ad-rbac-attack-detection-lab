# Group Policy table

Every GPO, why it exists, where it is linked, and how it was checked.
The "Result" column is filled from a saved `gpresult` report during the live run; until then it says NOT TESTED.

| GPO | Setting | Reason | Linked OU | Result |
|-----|---------|--------|-----------|--------|
| GPO-Audit-Logging | Advanced audit: Logon, Kerberos (AS and TGS), Account Management, Security Group Management, Directory Service Changes, Process Creation with command line; 512 MB Security log; SACL for 5136 | Give the SOC the events the detections need | Domain root | NOT TESTED |
| GPO-PowerShell-Logging | Script block logging (4104) and module logging | See decoded attacker scripts | Domain root | NOT TESTED |
| GPO-Tier0-Logon-Restriction | Deny interactive and remote logon for Domain Admins | Tier 0 accounts must never log on to workstations | OU Workstations | NOT TESTED |
| GPO-Drive-Maps | Map HR and Finance drives by DL_ group | Staff see only their own role's drive | OU Staff | NOT TESTED |
| GPO-Workstation-Baseline | 10-minute screen lock, logon banner, firewall on | Basic workstation hardening | OU Workstations | NOT TESTED |
