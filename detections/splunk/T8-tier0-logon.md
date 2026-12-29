# T8: Tier 0 admin logging on to a lower-tier host

**ATT&CK:** T1078.002 (Valid Accounts: Domain Accounts)
**Data:** Windows Security 4624 (logon) and 4625 (failed logon), index `win`.
**Idea:** a Tier 0 account (Domain Admin) should only ever sign in to Tier 0 machines
(the DC). If one signs in, or is blocked trying to sign in, on a workstation, either
the tiering rule is broken or an attacker is using stolen Tier 0 credentials.

## Search
```spl
index=win sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| eval acct=coalesce(Target_User_Name,TargetUserName)
| search acct IN ("t0.admin","labadmin","Administrator") OR acct="GG_Domain_Admin*"
| search Logon_Type IN (2,7,10)   AND Computer!="DC01*"
| table _time acct Computer Logon_Type EventCode Status
```
Logon blocked by the Tier 0 isolation policy (control working):
```spl
index=win sourcetype="WinEventLog:Security" EventCode=4625 Sub_Status="0xC000015B"
| table _time Target_User_Name Computer
```

## Notes
- Logic: interactive (type 2), unlock (7) or RDP (10) by a Tier 0 account on anything other than the DC is a tier violation. `GPO-Tier0-Isolation` denies those logons on Tier 2 hosts; a 4625 with sub-status `0xC000015B` ("logon type not granted") shows the control working.
- Status in this lab: **NOT TESTED live.** The interactive-logon test needs PC01, which is not built in this project (only DC01 exists). The control GPO (`07-Build-Tier0-Isolation.ps1`) and this query are provided; test T8 only confirms the control GPO is present.
- False positives: a break-glass logon to a workstation during an incident. Should be rare and ticketed.
