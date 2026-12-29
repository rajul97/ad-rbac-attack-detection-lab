# AD RBAC attack and detection lab

![AD RBAC Attack and Detection Lab: a Helpdesk account is abused into GG_Server_Admin, detected in Splunk, the RBAC is fixed, and the re-test is blocked](docs/images/banner.svg)

A small Active Directory company (`lab.local`) with role-based access, built to tell one story: Helpdesk had too much access, an attacker used a Helpdesk account to become a server admin, I caught it in Splunk, fixed the access model, and ran the same attack again.

The live run was on 29 December 2026 against an isolated lab (DC01 = 192.168.56.10, host-only network). Every number below comes from a file in [`evidence/`](evidence/). Nothing is invented.

## Results
| # | Test | ATT&CK | Evidence | Result |
|---|------|--------|----------|--------|
| 1 | T1 Password spray, then real Helpdesk logon | T1110.003 | `evidence/T1-password-spray.txt`, `splunk/T1-spray.txt` | Detected: 12 accounts failed pre-auth from one source in the same second; Splunk 4625/4771 = 37 |
| 2 | T2 Encoded PowerShell (read-only) | T1059.001 | `evidence/T2-encoded-powershell-sysmon.txt`, `splunk/T2-4104.txt` | Detected: Sysmon event 1 captured the `-EncodedCommand`; 4104 script blocks = 588 |
| 3 | T3 Kerberoast, RC4 rule (0x17) | T1558.003 | `evidence/T3-kerberoast-encryption.txt`, `splunk/T3-ruleA-rc4.txt` | Partial: caught 3 RC4 tickets, missed the AES-hardened one (`svc_sql` = 0x12) |
| 4 | T3 Kerberoast, behaviour rule (3+ SPNs) | T1558.003 | `evidence/T3-kerberoast-encryption.txt` | Detected: flagged all 4 tickets whatever the encryption (`RULE_B_FIRES: True`) |
| 5 | T4 Helpdesk adds itself to GG_Server_Admin | T1098.007 | `evidence/T4-privileged-group-add.txt`, `splunk/T4-group.txt` | Detected: event 4728, `GG_Server_Admin <- CN=Victor Webb,OU=Tier2`; group changes = 59 |
| 6 | T4 re-run after the fix | T1098.007 | `evidence/response-and-retest.txt` | Blocked: "Insufficient access rights", so the same attack now fails |
| 7 | RBAC allow/deny checks | — | `evidence/rbac-allow-deny-checks.txt` | 10 / 10 passed |
| 8 | Response actions | — | `evidence/response-actions.csv` | 4 steps completed; Helpdesk write right removed |

## RBAC before and after
Before: Helpdesk held a write-member right on `GG_Server_Admin` (`ReadProperty, WriteProperty` on `member`), so a Helpdesk account could make itself a server admin. I proved it: the Helpdesk user `v.webb` self-added, and the group went from `b.cross, c.drake` to `v.webb, b.cross, c.drake`.

After: that right is gone (Helpdesk ACEs on the group = 0). A fresh Helpdesk user (`w.xavier`) tried the same self-add and was blocked. Helpdesk can only reset Staff passwords now; server-admin membership is Tier 1 / Tier 0 work.

![Animated walkthrough: the Helpdesk account is added to GG_Server_Admin through the planted write-member right and becomes a server admin, then the activity is detected in Splunk, the RBAC is fixed, and the re-test is blocked](docs/images/attack-chain.gif)

*(This is the lab's own diagram animating, not a screenshot of results. Every number it shows comes from a file in [`evidence/`](evidence/).)*

## The whole flow (attack to detect to respond)
One picture of the full pipeline: the attacker's techniques, the Splunk detection for each, the honeytoken and correlation rule, then the response and the re-test.

```mermaid
flowchart TD
    A["Attacker: Helpdesk user v.webb (Tier 2)"]
    subgraph ATT["Attack techniques (MITRE ATT&CK)"]
      T1["T1 Password spray<br/>T1110.003"]
      T2["T2 Encoded PowerShell<br/>T1059.001"]
      T3["T3 Kerberoast<br/>T1558.003"]
      T4["T4 Add self to GG_Server_Admin<br/>T1098.007"]
      T5["T5 Backdoor account<br/>T1136.002"]
      T6["T6 Scheduled task<br/>T1053.005"]
      T7["T7 Object ACL change<br/>T1222.001"]
      T8["T8 Tier 0 logon — NOT TESTED<br/>T1078.002"]
    end
    subgraph DET["Detections (Splunk, index win)"]
      D1["4625 / 4771"]
      D2["Sysmon 1 / 4104"]
      D3["4769 + RC4 and behaviour rules"]
      D4["4728 / 4732"]
      D5["4720"]
      D6["4698"]
      D7["5136"]
      D8["4624 / 4625"]
    end
    HT["Honeytoken svc_sqladmin_old<br/>any use = alert"]
    COR["Correlation rule<br/>notable when one actor trips 3+ stages in an hour"]
    RESP["Response: Fix-PlantedWeakness.ps1<br/>disable, remove, reset, remove write-member right"]
    RT["Re-test: same attack blocked<br/>Insufficient access rights"]

    A --> T1 & T2 & T3 & T4 & T5 & T6 & T7 & T8
    T1 --> D1
    T2 --> D2
    T3 --> D3
    T4 --> D4
    T5 --> D5
    T6 --> D6
    T7 --> D7
    T8 --> D8
    D1 & D2 & D3 & D4 & D5 & D6 & D7 & D8 --> COR
    HT --> COR
    COR --> RESP --> RT
```

Live run status: T1 to T4 ran on the lab with real evidence in [`evidence/`](evidence/); T5 to T8 are built and parse-checked, and T8 is marked NOT TESTED because it needs a workstation that is not built.

## Attack timeline (UTC, from `evidence/test-log.csv`)
`04:27:40` T1 spray and real Helpdesk logon, `04:27:41` T2 encoded PowerShell, `04:27:42` T3 service-ticket requests, `04:27:42` T4 self-add to GG_Server_Admin, `05:26:16` response and fix.

## The Kerberoast finding
One account requested tickets for all four service SPNs. Three came back RC4 (`0x17`). `svc_sql`, which is hardened to AES-only, came back AES256 (`0x12`). The RC4 rule missed the AES ticket. The behaviour rule, which fires on one account asking for three or more distinct SPNs, caught all four whatever the encryption. Full detail: [T3 detection](detections/splunk/T3-kerberoast.md).

## Evidence (real output from the run)
These are actual excerpts from the files in [`evidence/`](evidence/), copied as-is, not screenshots and not edited. Each block names its source file. For live GUI screenshots (Splunk search page, AD Users and Computers), see the honesty note near the end: those have to come from the lab itself.

T4, the Helpdesk user added to the Tier 1 admin group (`evidence/T4-privileged-group-add.txt`):
```
29/12/2026 04:27:42 GG_Server_Admin   CN=Victor Webb,OU=Tier2,DC=lab,DC=local
```

Fix and re-test, before and after (`evidence/response-and-retest.txt`):
```
=== BEFORE FIX ===
GG_Server_Admin members: v.webb,b.cross,c.drake
Helpdesk ACEs on GG_Server_Admin: 1  rights: ReadProperty, WriteProperty
=== AFTER FIX ===
GG_Server_Admin members: b.cross,c.drake
v.webb enabled: False
Helpdesk ACEs on GG_Server_Admin: 0
=== RETEST T4 with fresh Helpdesk user w.xavier ===
RETEST_T4: ADD BLOCKED -- GOOD. Insufficient access rights to perform the operation
```

Kerberoast ticket encryption, RC4 vs AES (`evidence/T3-kerberoast-encryption.txt`):
```
Time     Acct                    Svc        Enc  Cli
05:02:13 Administrator@LAB.LOCAL svc_sql    0x12 ::1
05:02:14 Administrator@LAB.LOCAL svc_web    0x17 ::1
05:02:14 Administrator@LAB.LOCAL svc_backup 0x17 ::1
05:02:14 Administrator@LAB.LOCAL svc_report 0x17 ::1
ENC_SUMMARY (0x17=RC4 0x12=AES256): 0x17=3  0x12=1
RULE_B_FIRES (>=3 distinct SPNs by one account): True
```

Real Splunk event counts ingested during the run (`evidence/splunk/eventcodes.txt`):
```
EventCode count
     4769    88
     4728    37
     4720    39
     4625    24
     4771    13
```
4769 = Kerberos service tickets (T3), 4728 = member added to a group (T4), 4625 / 4771 = failed logon and Kerberos pre-auth failure (T1), 4720 = account created (T5).

### Lab screenshot
A real screenshot of DC01, the lab's domain controller (Windows Server 2022), during the build on 29 December 2026:

![DC01 domain controller running Windows Server 2022, Server Manager open, during the live lab build on 29 December 2026](docs/images/dc01-server-manager.png)

This is the only part captured as an image. The attacks, detections and the fix all ran from PowerShell and the in-guest Splunk CLI, so their proof is the text output above and in [`evidence/`](evidence/), not screenshots.

## Release 2: run the access model day to day
Scripts and policies for the whole identity lifecycle and for keeping the model clean.

Mover, leaver and temporary access: [Move-Employee](scripts/Move-Employee.ps1) changes a role and removes the old access, [Remove-Employee](scripts/Remove-Employee.ps1) offboards safely and never deletes, and [Grant-TemporaryAccess](scripts/Grant-TemporaryAccess.ps1) gives membership that expires on its own through an AD time-to-live.

[Invoke-AccessReview](scripts/Invoke-AccessReview.ps1) is a read-only report of who is in each privileged group, with AGDLP vs direct membership, tier violations and stale accounts.

Hardening GPOs ([05-Build-HardeningGpo](scripts/setup/05-Build-HardeningGpo.ps1)) turn off LLMNR, NetBIOS and SMBv1, block USB storage, set UAC and turn on Windows LAPS. [06-Install-Gmsa](scripts/setup/06-Install-Gmsa.ps1) adds a safer gMSA service account that is AES-only and rotates its own password.

## Release 3: more attacks, detections and a dashboard
Four more attacker techniques with matching detections, plus a decoy account and a correlation rule.

The techniques are T5 backdoor account (T1136.002), T6 scheduled task (T1053.005), T7 object ACL change (T1222.001) and T8 Tier 0 logon off the DC (T1078.002). See [Invoke-PersistenceTests](scripts/attack/Invoke-PersistenceTests.ps1), which is safe and cleans up after itself.

The honeytoken ([08-Create-Honeytoken](scripts/setup/08-Create-Honeytoken.ps1)) is a decoy account; any use of it is an alert with almost no false positives. The [correlation rule](detections/splunk/correlation-attack-chain.md) raises one notable when the same actor trips three or more attack stages in an hour. The [dashboard](dashboard/ad-rbac-attack-detection.xml) has a panel per test plus the honeytoken and the correlation. There is also a Tier 0 isolation GPO ([07-Build-Tier0-Isolation](scripts/setup/07-Build-Tier0-Isolation.ps1)) and a [daily admin runbook](docs/daily-admin-runbook.md).

> Honesty note: T1 to T4 ran on the live lab, with the real evidence in [`evidence/`](evidence/). The Release 2 and Release 3 scripts and detections are written and PowerShell/YAML-parse-checked, but not all of them have run against the live directory yet. The offline lab blocks some steps, and the T8 workstation test needs a workstation that is not built. Anything not run live says so in its own file.

## Architecture
See [docs/architecture.md](docs/architecture.md) for the network, OU, AGDLP and attack-path diagrams.

## What failed and what I learned
See [docs/lessons-learned.md](docs/lessons-learned.md). The short version: one wrong permission was enough to cross a tier boundary; behaviour detection catches the Kerberoast that encryption-signature rules miss once an environment moves to AES; and you have to confirm logging works before you trust a "no alert".

## Links
- Reports: [incident report](docs/incident-report.md), [access review](docs/access-review-report.md), [GPO table](docs/gpo-table.md)
- Detections: [Splunk](detections/splunk/), [Sigma](detections/sigma/)
- Scripts: [onboarding](scripts/New-Employee.ps1), [RBAC build](scripts/setup/03-Build-Rbac.ps1), [attacks](scripts/attack/Invoke-AttackTests.ps1), [response](scripts/respond/Fix-PlantedWeakness.ps1)
- Setup: [docs/setup.md](docs/setup.md)

## Limits (honest)
This is a small single-DC lab on an isolated host-only network, with one weakness planted on purpose for the exercise. The "normal" activity is a short scripted baseline, not real users. Pester 5 would not install inside the offline VM, so for the live run the RBAC test file (`tests/Rbac.Tests.ps1`) was mirrored by 10 plain-PowerShell checks. Run `Invoke-Pester` on any machine with Pester 5 to use the test file directly. See [`evidence/README.md`](evidence/README.md) for the full honest notes.

## How this was built
Built and tested by Rajul Gupta in an isolated home lab. All results come from the lab's own evidence files.
