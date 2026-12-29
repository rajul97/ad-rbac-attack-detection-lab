# Ticket: Leaver
- **ID:** LAB-1005  **Type:** Leaver  **Priority:** High
- **Caller:** HR Manager
- **Request:** "A Sales executive left today; remove access."
- **Done by:** IT with Remove-Employee.ps1 (release 2)
- **Steps:** saved the group list; disabled the account; reset the password; removed role groups; logged off PC01 sessions; moved the account to Disabled Users; gave the manager access to the home folder; marked for review in 30 days.
- **Closed:** the leaver can no longer log on; account kept (not deleted) for 30 days.
