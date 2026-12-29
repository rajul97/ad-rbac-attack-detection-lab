# Honeytoken: any use of the decoy account

**ATT&CK:** T1078 (Valid Accounts) / reconnaissance of bait
**Data:** Windows Security 4768/4769 (Kerberos), 4624/4625 (logon), 4662 (object access), index `win`.
**Idea:** `svc_sqladmin_old` is a decoy created by `08-Create-Honeytoken.ps1`. It is in no
group and no real person or service uses it. So any event mentioning it is an alert
with almost no false positives, the most reliable signal in the whole lab.

## Search
```spl
index=win sourcetype="WinEventLog:Security"
| eval acct=coalesce(Target_User_Name,TargetUserName,Account_Name,Service_Name)
| search acct="svc_sqladmin_old" OR Service_Name="svc_sqladmin_old"
| table _time EventCode acct Client_Address Subject_User_Name
```

## Notes
- Why it is strong: normal detections have to separate attacker activity from a busy, noisy baseline. A honeytoken has no baseline; it should generate zero events, ever. One event means someone found the bait (it has an SPN, so it shows up in a Kerberoast scan) and tried to use it.
- Response: treat a single hit as a real incident. Find the source address and the account that requested the ticket or tried the logon, and work out from there.
- Keep it quiet: do not add the honeytoken to documentation that normal staff read, or it stops being secret. It carries an `info` tag in AD so the SOC can recognise it.
