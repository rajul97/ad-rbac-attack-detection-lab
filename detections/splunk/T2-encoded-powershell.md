# T2: Encoded / obfuscated PowerShell

**ATT&CK:** T1059.001 (PowerShell)
**Data:** Sysmon (index `win`, sourcetype `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) event 1, and PowerShell Operational 4104.
**Idea:** a process starts powershell with `-EncodedCommand`, and the script block log shows the decoded content.

## Search: process start with an encoded command
```spl
index=win (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe")
| eval cl=lower(CommandLine)
| where like(cl,"%-enc%") OR like(cl,"%-e %") OR like(cl,"%frombase64%")
| table _time Computer User CommandLine ParentImage
```

## Search: matching script block (4104)
```spl
index=win source="*PowerShell/Operational" EventCode=4104
| eval sb=lower(ScriptBlockText)
| where like(sb,"%frombase64%") OR like(sb,"%whoami%hostname%")
| table _time Computer ScriptBlockText
```

## Notes
- Logic: flag the `-EncodedCommand` launch (Sysmon 1), then confirm with the decoded 4104 text.
- False positives: some installers and management tools use `-EncodedCommand` legitimately. Keep a short allow-list of known parents.
- Limits: needs Sysmon and PowerShell script-block logging on, which GPO-PowerShell-Logging sets. The lab command is harmless (whoami; hostname).
