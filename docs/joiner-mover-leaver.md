# Joiner, mover, leaver

How a person's access changes over their time at the company. Each step has a script.

## Joiner (onboarding)
- Script: `scripts/New-Employee.ps1`
- Input: a CSV with name, department, job title, manager and start date.
- What it does: checks the whole file first, makes a unique username, puts the person in the right OU and role group, makes a home folder, sets a random password that must be changed, and writes an audit line.
- It stops the whole run if there is a duplicate name, a wrong department, or a missing manager.

## Mover (role change)
- Script: `scripts/Move-Employee.ps1` (release 2)
- Rule: add the new role group, then remove every other role group the person was in, change the OU, department and job title. So an HR-to-Finance move adds Finance access and removes HR access in the same step, and rights do not pile up over a career.
- Supports `-WhatIf`, checks the new role exists in `roles.csv` first, and writes a line to `C:\LabLogs\lifecycle-audit.csv`.

## Leaver (offboarding)
- Script: `scripts/Remove-Employee.ps1` (release 2)
- What it does: records the group list and the manager to a handover log, disables the account, resets the password to a random value, removes the account from every group, moves it to `OU=Disabled`, and marks it "pending deletion" in the description. It keeps the home folder and notes its owner so the manager can take over the files. It never deletes the account; deletion is a separate, explicit step taken later, after the grace period.
- Supports `-WhatIf` and writes to `C:\LabLogs\lifecycle-audit.csv` and `C:\LabLogs\leaver-handover.csv`.
- Note: signing out any live Windows session (for example on PC01) is a manual follow-up in this single-DC lab, because PC01 is not built in Release 1; the account is already disabled, so no new sign-in can happen.

All three scripts are written and PowerShell-parse-checked. The onboarding script was run on the live lab (it created the 30 users in Release 1); the mover and leaver scripts are provided as working tools and have not been exercised against the live directory yet.
