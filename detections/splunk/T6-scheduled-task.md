# T6: Scheduled task created for persistence

**ATT&CK:** T1053.005 (Scheduled Task/Job: Scheduled Task)
**Data:** Windows Security 4698 (a scheduled task was created), index `win`. Sysmon event 1 also shows the `schtasks.exe` / `powershell.exe` command line if Sysmon is installed.
**Idea:** an attacker registers a scheduled task so their code runs again after a reboot or on a timer, often as SYSTEM.

## Search
```spl
index=win sourcetype="WinEventLog:Security" EventCode=4698
| table _time Subject_User_Name Task_Name
```
Command-line view (Sysmon):
```spl
index=win (source="*Sysmon*" EventCode=1 Image="*schtasks.exe")
  OR (EventCode=4688 New_Process_Name="*schtasks.exe")
| table _time User CommandLine Process_Command_Line
```

## Notes
- Logic: 4698 fires when a task is created. Tasks that run as SYSTEM, at startup, or launch `powershell.exe`/`cmd.exe` deserve a look. The lab task is named `WindowsUpdateHealthCheck` and runs as SYSTEM at startup, a classic disguise.
- False positives: software installers and admins create tasks too. Filter known-good task names and publishers.
- Limits: 4698 needs the "Other Object Access Events" / task auditing; the Sysmon view needs Sysmon. Both are set up in the lab.
