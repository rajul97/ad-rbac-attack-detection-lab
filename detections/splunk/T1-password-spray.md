# T1: Password spray then successful logon

**ATT&CK:** T1110.003 (Password Spraying)
**Data:** Windows Security log from DC01, index `win`, sourcetype `WinEventLog:Security`
**Idea:** one source tries a few bad passwords against many users (4625/4771 failures), then one logon succeeds (4624/4768).

## Search: many failed users from one source, then a success
```spl
index=win sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4771)
| eval user=coalesce(Account_Name, TargetUserName)
| where user!="-" AND NOT match(user,"\$$")
| stats dc(user) AS users_failed values(user) AS tried earliest(_time) AS first latest(_time) AS last by src_ip
| where users_failed>=8
| eval window_sec=last-first
| join type=inner src_ip
    [ search index=win sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4768) Logon_Type!=3
      | eval winner=coalesce(Account_Name,TargetUserName)
      | stats values(winner) AS logged_in_user by src_ip ]
| table src_ip users_failed window_sec tried logged_in_user
```

## Notes
- Logic: group failures by source IP, keep sources that missed 8+ distinct users, then look for a later success from the same source.
- False positives: a locked service account retried by many hosts; a misconfigured app. Tune with an allow-list of service IPs.
- Limits: needs 4625/4771 with a source IP. Kerberos pre-auth failures (4771) carry the client IP in `Client_Address`; map it to `src_ip` in props/transforms. In the lab the spray and the real login come from the same machine, so this fires.
