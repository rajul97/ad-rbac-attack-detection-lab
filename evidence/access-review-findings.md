# Access review - 2026-12-29

Privileged groups checked: GG_Server_Admin, GG_Workstation_Admin, DL_Server_Admin, Domain Admins, Administrators, DL_EventLog_Read

## Members

| Group | Member | How added | Enabled | Last logon |
|---|---|---|---|---|
| Administrators | Administrator | DIRECT user in DL_/built-in group (review) | True | 2026-12-29 |
| Administrators | Domain Admins | nested group |  | never |
| Administrators | Enterprise Admins | nested group |  | never |
| Administrators | labadmin | DIRECT user in DL_/built-in group (review) | True | 2026-12-29 |
| DL_EventLog_Read | GG_SOC_ReadOnly | AGDLP role group (OK) |  | never |
| DL_Server_Admin | GG_Server_Admin | AGDLP role group (OK) |  | never |
| Domain Admins | Administrator | DIRECT user in DL_/built-in group (review) | True | 2026-12-29 |
| Domain Admins | GG_Domain_Admin | nested group |  | never |
| GG_Server_Admin | b.cross | direct user in GG_ role group (OK under AGDLP) | True | never |
| GG_Server_Admin | c.drake | direct user in GG_ role group (OK under AGDLP) | True | never |
| GG_Workstation_Admin | a.bell2 | direct user in GG_ role group (OK under AGDLP) | True | never |
| GG_Workstation_Admin | z.abbott | direct user in GG_ role group (OK under AGDLP) | True | never |

## Findings
- DIRECT MEMBER: user 'Administrator' is a direct member of 'Administrators' (AGDLP expects a GG_ role group here, not a user). The built-in Administrator is the only normal exception.
- DIRECT MEMBER: user 'Administrator' is a direct member of 'Domain Admins' (AGDLP expects a GG_ role group here, not a user). The built-in Administrator is the only normal exception.
- DIRECT MEMBER: user 'labadmin' is a direct member of 'Administrators' (AGDLP expects a GG_ role group here, not a user). The built-in Administrator is the only normal exception.
- STALE: enabled account 'a.bell2' in 'GG_Workstation_Admin' has no logon in 90+ days.
- STALE: enabled account 'b.cross' in 'GG_Server_Admin' has no logon in 90+ days.
- STALE: enabled account 'c.drake' in 'GG_Server_Admin' has no logon in 90+ days.
- STALE: enabled account 'z.abbott' in 'GG_Workstation_Admin' has no logon in 90+ days.
