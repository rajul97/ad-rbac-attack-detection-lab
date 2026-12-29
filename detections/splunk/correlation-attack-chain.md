# Correlation: the whole attack chain in one alert

**Idea:** each single detection (T1 to T8) can fire on its own for an innocent reason. The
strong signal is several of them close together from the same source. This rule scores
the chain and raises one notable when the score is high, so an analyst sees "an account
sprayed, then ran encoded PowerShell, then requested service tickets, then was added to
an admin group" instead of four separate alerts.

## Search (scheduled every 10 minutes, look back 60 minutes)
```spl
index=win sourcetype="WinEventLog:Security" earliest=-60m
| eval stage=case(
    EventCode=4625 OR EventCode=4771, "T1_spray",
    (EventCode=4688 AND match(Process_Command_Line,"(?i)-enc")) OR EventCode=4104, "T2_encoded_ps",
    EventCode=4769, "T3_ticket_request",
    (EventCode=4728 OR EventCode=4732), "T4_group_add",
    EventCode=4720, "T5_new_account",
    EventCode=4698, "T6_sched_task",
    EventCode=5136, "T7_acl_change")
| where isnotnull(stage)
| eval actor=coalesce(Subject_User_Name,Account_Name,Target_User_Name)
| bin _time span=60m
| stats dc(stage) AS stages values(stage) AS chain min(_time) AS first max(_time) AS last by actor
| where stages>=3
| eval score=stages, verdict=if(stages>=4,"HIGH - likely intrusion","MEDIUM - review")
| table first last actor stages chain score verdict
```

## Notes
- Logic: count how many *different* attack stages one actor touched in the hour. Three or more distinct stages is unusual for a normal user; four or more is the Release 1 chain almost exactly.
- Why correlate: it cuts alert noise and gives context. One person failing a login is normal; the same person then requesting four service tickets and being added to GG_Server_Admin is an incident.
- Tuning: exclude known service accounts and admin hosts from `actor`. Raise the `stages>=3` threshold if the baseline is noisy.
- As a saved search: save with an alert action (notable/email) running every 10 minutes over the last 60; it becomes the lab's single "someone is attacking AD" alert.
