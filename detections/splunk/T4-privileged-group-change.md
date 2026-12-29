# T4: Member added to a privileged group

**ATT&CK:** T1098.007 (Additional Local or Domain Groups)
**Data:** Windows Security 4728/4732 from DC01, index `win`.
**Idea:** someone is added to a sensitive group such as GG_Server_Admin, Domain Admins or Server Operators.

## Search
```spl
index=win sourcetype="WinEventLog:Security" (EventCode=4728 OR EventCode=4732)
| eval group=coalesce(Group_Name,TargetUserName)
| search group IN ("GG_Server_Admin","Domain Admins","Enterprise Admins","Administrators","Server Operators","GG_Domain_Admin")
| table _time group Member_Name Subject_User_Name
```

## Notes
- Logic: 4728 is "member added to a global group", 4732 to a local group. Keep only the privileged target groups.
- False positives: a real admin adding a new server engineer. Pair with a change ticket; in the lab the actor is the Helpdesk user, which is never allowed to do this.
- Limits: needs Security Group Management auditing on, set by GPO-Audit-Logging.
