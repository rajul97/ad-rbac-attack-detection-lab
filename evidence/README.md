# Evidence

Every number in the README and the reports comes from a file in this folder.
Nothing here is made up. These files were produced by the live run on 29 December 2026
against the isolated lab (`lab.local`, DC01 = 192.168.56.10, host-only network).

## Attack
- `test-log.csv`: start, end, command, user and source machine for each of the four attack tests (T1 to T4).
- `T1-password-spray.txt`: Kerberos pre-auth failures (4771) in the spray window, one source.
- `T2-encoded-powershell-sysmon.txt`: Sysmon event 1 with the full `-EncodedCommand` command line.
- `T3-kerberoast-encryption.txt`: the four service tickets with their real encryption types (RC4 0x17 vs AES 0x12) and the Rule A / Rule B comparison.
- `T4-privileged-group-add.txt`: Security event 4728, Helpdesk user added to `GG_Server_Admin`.
- `raw/attack-run.log`, `raw/service-accounts-spns.txt`: unedited run output and the real service-account SPNs.

## Detection (Splunk, index `win`)
- `splunk/sourcetypes.txt`, `splunk/eventcodes.txt`: what was ingested during the run.
- `splunk/T1-spray.txt`, `splunk/T2-4104.txt`, `splunk/T3-4769.txt`, `splunk/T3-ruleA-rc4.txt`, `splunk/T4-group.txt`: one file per documented detection query, with its real hit count.

## Response and re-test
- `response-actions.csv`: the four steps the fix script performed.
- `response-and-retest.txt`: before and after group membership and ACL, and the post-fix re-test (the same attack is now blocked).
- `rbac-allow-deny-checks.txt`: 10 allow/deny RBAC checks, all passed.

## Access review (Release 2, live run)
- `access-review.csv`, `access-review-findings.md`: output of `scripts/Invoke-AccessReview.ps1` run on DC01 after the fix. Shows `GG_Server_Admin` holds only the two Server Engineers (the attacker is gone), AGDLP is intact, and the only findings are the expected built-in and break-glass admins and never-logged-on fixture accounts.

## Honest notes (what was not done, and why)
- Pester: the RBAC test file `tests/Rbac.Tests.ps1` ships in the repo. Pester 5 could not be installed inside the lab VM because the lab is on an isolated host-only network with no internet. The same assertions were run with plain PowerShell instead; see the 10 checks in `rbac-allow-deny-checks.txt`. Run `Invoke-Pester` on any machine that has Pester 5 to use the test file directly.
- Baseline: a short scripted baseline of normal activity was generated before the attacks (normal logons, share access, one service ticket). The baseline summary CSV was not captured cleanly, but the normal activity is present in the Splunk counts; it is why the Security sourcetype has about 11,000 events, not only attack events.
- Attacker context: T1 and T4 used the Helpdesk user `v.webb`'s own credentials, which is the correct attribution. T2 and T3 ran from the DC's administrative session in this single-host lab; in a lab with a separate workstation the Helpdesk user would run them. The detections key on behaviour and event type, so they fire the same way.
