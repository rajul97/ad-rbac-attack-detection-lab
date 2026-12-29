# T5: Backdoor account created then made an admin

**ATT&CK:** T1136.002 (Create Account: Domain Account)
**Data:** Windows Security 4720 (user created) and 4728/4732 (added to a group), index `win`.
**Idea:** an attacker with admin rights makes a new account that looks like a service
account and quickly puts it in a privileged group, to keep a way back in.

## Search
```spl
index=win sourcetype="WinEventLog:Security" (EventCode=4720 OR EventCode=4728 OR EventCode=4732)
| eval who=coalesce(Subject_User_Name,SubjectUserName)
| eval newacct=coalesce(Target_User_Name,TargetUserName,Member_Name)
| transaction who maxspan=10m
| search EventCode=4720 EventCode=4728
| table _time who newacct EventCode
```

## Notes
- Logic: the giveaway is a 4720 (account created) followed within minutes by a 4728/4732 that adds the same new account to a sensitive group, done by the same actor. A normal new starter is created by `New-Employee.ps1`, not by hand, and is never added straight to a server-admin group.
- Quick version (no transaction): `index=win EventCode=4720 | table _time Subject_User_Name Target_User_Name` and review any new account you did not expect. Service-looking names (`svc_*`) created outside onboarding are suspicious.
- False positives: legitimate new service accounts. Keep a list of expected ones; alert on the rest.
- Limits: needs User Account Management + Security Group Management auditing (GPO-Audit-Logging).
