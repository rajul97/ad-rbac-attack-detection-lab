# Incident report: Helpdesk account became a server admin

All numbers and timestamps below come from files in `evidence/`. Nothing is made up.
The attack ran on 29 December 2026 on the isolated lab (`lab.local`, DC01 = 192.168.56.10).

## Summary
A Helpdesk account was used to gain server-admin rights in `lab.local`. The Helpdesk role had one permission it should never have had: it could change the member list of the `GG_Server_Admin` group. The attacker added the Helpdesk account (`v.webb`, a Tier 2 user) to that Tier 1 admin group and so became a server admin. All four steps were logged, detected and fixed, and the fix was re-tested.

## Timeline (UTC, from `evidence/test-log.csv`)
| Time | Step | ATT&CK | Result |
|---|---|---|---|
| 04:27:40 | T1 password spray, then real Helpdesk logon | T1110.003 | spray hit 10 users, real `v.webb` logon succeeded |
| 04:27:41 | T2 encoded PowerShell (read-only) | T1059.001 | ran, output `lab\administrator dc01` |
| 04:27:42 | T3 service-ticket requests | T1558.003 | 4 service tickets requested |
| 04:27:42 | T4 Helpdesk adds itself to GG_Server_Admin | T1098.007 | added through the planted weakness |
| 05:26:16 | Response: fix the weakness | — | 4 remediation steps completed |

## What happened
1. Password spray (T1). One source tried a wrong password against the first 10 users, then logged in as the Helpdesk user with the right password. The Security log shows 12 distinct accounts with Kerberos pre-auth failures (`4771`) in the same second from one source. See `evidence/T1-password-spray.txt`.
2. Encoded PowerShell (T2). A base64 `-EncodedCommand` launched `powershell.exe`. The decoded command only ran `whoami; hostname`, which is safe by design. Sysmon event 1 captured the full command line. See `evidence/T2-encoded-powershell-sysmon.txt`.
3. Service-ticket requests (T3). One account requested Kerberos service tickets for all four service SPNs. See the Kerberoast finding below.
4. Privilege escalation (T4). The Helpdesk user added itself to `GG_Server_Admin`. The Security log event `4728` shows `GG_Server_Admin <- CN=Victor Webb, OU=Tier2`. Before: `b.cross, c.drake`. After: `v.webb, b.cross, c.drake`. See `evidence/T4-privileged-group-add.txt` and `evidence/response-and-retest.txt`.

## How it was detected (Splunk, index `win`)
Real event counts ingested into Splunk during the run (`evidence/splunk/`):

| Detection | Query file | Hits |
|---|---|---|
| T1 spray (4625/4771) | `splunk/T1-spray.txt` | 37 |
| T2 encoded PowerShell (4104 script block) | `splunk/T2-4104.txt` | 588 |
| T3 service tickets (4769) | `splunk/T3-4769.txt` | 88 |
| T3 Rule A, RC4 only (0x17) | `splunk/T3-ruleA-rc4.txt` | 12 |
| T4 group change (4728/4732) | `splunk/T4-group.txt` | 59 |

All four attack steps are visible in Splunk. Event-code breakdown: `evidence/splunk/eventcodes.txt`.

### Kerberoast detection: RC4 rule vs behaviour rule
The account requested four tickets. Three came back RC4 (`0x17`). `svc_sql`, which was hardened to AES only (`msDS-SupportedEncryptionTypes = 24`), came back AES256 (`0x12`).
- Rule A (RC4 0x17) caught the three RC4 tickets but missed the AES one.
- Rule B (behaviour: one account, three or more distinct SPNs) caught all four whatever the encryption (`RULE_B_FIRES: True`).
- Lesson: encryption-type rules decay as environments move to AES, so the behaviour rule lasts longer.

See `evidence/T3-kerberoast-encryption.txt`.

## Root cause
The `GG_Helpdesk` group held a write-member right (`ReadProperty, WriteProperty` on the `member` attribute) on `GG_Server_Admin`. This was a delegation mistake: a Tier 2 role could change a Tier 1 admin group. Confirmed in `evidence/response-and-retest.txt` ("Helpdesk ACEs on GG_Server_Admin: 1").

## Response (`scripts/respond/Fix-PlantedWeakness.ps1`)
Four steps, all completed (`evidence/response-actions.csv`): disabled `v.webb`, removed it from `GG_Server_Admin`, reset its password, and removed the Helpdesk write right on the group.

## Proof the fix works
- After the fix: `GG_Server_Admin = b.cross, c.drake`; `v.webb` disabled; Helpdesk ACEs on the group = 0.
- Re-test: a fresh Helpdesk user (`w.xavier`) tried the same self-add and was blocked with `Insufficient access rights to perform the operation`.
- RBAC allow/deny checks: 10 / 10 passed (`evidence/rbac-allow-deny-checks.txt`).

The same attack that worked before the fix fails after it.
