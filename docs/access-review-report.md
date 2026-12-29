# Access review (one page)

Produced by `scripts/Invoke-AccessReview.ps1`, which reads the live directory and
writes `evidence/access-review.csv` and `evidence/access-review-findings.md`. The
script is read-only and changes nothing.

## What is checked
- Who is in each privileged group (Domain Admins, Administrators, GG_Server_Admin, GG_Workstation_Admin, DL_Server_Admin, DL_EventLog_Read).
- For each member: did they come in through the AGDLP model (a GG_ role group) or were they added directly (which breaks AGDLP)?
- Tier check: anyone sitting directly inside a Tier 1 / Tier 0 admin group whose role is not an admin role (the same kind of mistake as the Helpdesk escalation).
- Stale accounts (enabled, no logon for 90+ days).

## Findings (live run, 29 December 2026)
Ran on DC01 after the Release 1 fix. Full output: `evidence/access-review-findings.md` and `evidence/access-review.csv` (12 privileged members listed, 7 findings).

The model is sound where it matters:
- `GG_Server_Admin` contains only `b.cross` and `c.drake` (the two Server Engineers). The attacker `v.webb` is gone: the Release 1 fix held, and no Helpdesk account sits in the admin group.
- AGDLP is intact: `GG_Server_Admin` is nested in `DL_Server_Admin`, `GG_SOC_ReadOnly` in `DL_EventLog_Read`, and `GG_Domain_Admin` in `Domain Admins`. Users sit in their GG_ role groups, not in DL_ groups.

Findings raised (all expected for this lab):
- `Administrator` and `labadmin` are direct members of `Administrators` / `Domain Admins`. The built-in `Administrator` is the normal exception; `labadmin` is this lab's break-glass admin. In a stricter build both would be reviewed and `labadmin` folded into `GG_Domain_Admin`.
- Four admin-group members (`b.cross`, `c.drake`, `a.bell2`, `z.abbott`) show "never logged on" and so are flagged stale. They are freshly-created fixture accounts that have not signed in; in a real environment this flag would catch dormant admin accounts.

No AGDLP break and no tier violation were found, which is the clean state expected after the fix. (Before the fix, this review would have flagged `v.webb`, a Helpdesk user, as a tier violation inside `GG_Server_Admin`.)
