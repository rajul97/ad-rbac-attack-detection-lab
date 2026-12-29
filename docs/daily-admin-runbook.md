# Daily admin runbook

A short daily checklist for whoever looks after this AD lab. The point is to catch the
things the Release 1 incident taught us before they turn into a problem. Each check names
the detection or script that does the work.

## Every day (10 minutes)

1. Privileged group members. Confirm only expected members are in `GG_Server_Admin`,
   `GG_Workstation_Admin`, `GG_Domain_Admin`, `Domain Admins` and `Administrators`.
   - `Get-ADGroupMember GG_Server_Admin | Select Name` (and the others), or open the
     T4 and CORRELATION dashboard panels.
   - Anyone unexpected means an incident; follow the incident report process.

2. Honeytoken. The honeytoken panel must be empty. One row means someone found the
   bait, so investigate at once (`detections/splunk/honeytoken.md`).

3. New accounts and tasks. Skim the T5 (new accounts) and T6 (scheduled tasks)
   panels for anything created outside normal onboarding or change work.

4. Failed logons and spray. Check the T1 panel for one source failing many accounts.

5. Logging is alive. Confirm events are still arriving:
   `index=win earliest=-1h | stats count by sourcetype` should show Security, System and
   PowerShell. No events means the pipeline is down, so fix that before trusting any "no alert".

## Every week

6. Access review. Run `scripts/Invoke-AccessReview.ps1 -OutDir .\evidence`. Read
   `evidence/access-review-findings.md`. Expect zero findings; a direct member or a tier
   violation is an action.

7. Stale and disabled accounts. The access review flags enabled accounts with no logon
   in 90+ days. Confirm leavers were offboarded with `Remove-Employee.ps1` and move any that
   are still past their grace period to deletion.

8. Temporary access. Check `C:\LabLogs\temp-access-audit.csv`: every TEMP-GRANT should
   have expired on its own (AD membership TTL). None should be lingering.

## Every month

9. Service accounts. Confirm service accounts use AES (not RC4) and, where possible,
   have been moved to a gMSA (`06-Install-Gmsa.ps1`). RC4 service tickets are what makes
   Kerberoasting (T3) worthwhile.

10. Hardening still applied. `gpresult /r` on a workstation (once PC01 exists) should show
    `GPO-Hardening-Network`, `GPO-Hardening-Host`, `GPO-LAPS` and `GPO-Tier0-Isolation`.

11. Restore drill. Confirm a recent DC backup or snapshot exists and can be restored.

## If something looks wrong
- Don't fix it quietly; write it down. Use the shape of `docs/incident-report.md`: what, when,
  how detected, root cause, response, proof it is fixed.
- The response pattern that worked in Release 1: disable the account, remove the bad access,
  remove the root-cause permission, then re-run the attack to prove it is blocked.
