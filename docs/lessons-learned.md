# Lessons learned

Short, honest notes from building and testing the lab.

- Least privilege matters. The whole incident started because Helpdesk had one right it should never have had: changing the members of GG_Server_Admin. That one permission was enough to become a server admin.
- Detect behaviour, not only signatures. The classic Kerberoast rule looks for RC4 (0x17) tickets. After the 2026 RC4 changes, servers hand out AES tickets, so that rule goes quiet. A rule that counts how many service tickets one user asks for still works.
- Logging has to be on first. None of the detections work unless auditing and PowerShell logging are turned on by GPO and the Sysmon and forwarder pipeline is confirmed. Checking that the events actually arrive, before testing, saved time.
- AGDLP keeps reviews simple. Because permissions sit only on DL_ groups, an access review is a short, clear list.
- Write the fix and prove it. After removing the weakness, I ran the same attack again to show it now fails. A fix is only real when the test that caught the problem passes.
