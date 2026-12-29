# T3: Service ticket requests (Kerberoast-style)

**ATT&CK:** T1558.003 (Kerberoasting)
**Data:** Windows Security 4769 from DC01, index `win`.
**Idea:** compare the RC4 rule with a behaviour rule, and show (with real lab data) why the behaviour rule is more reliable when some service accounts are hardened to AES.

## Rule A: RC4 ticket (0x17)
```spl
index=win sourcetype="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17
| search Service_Name!="krbtgt" NOT Service_Name="*$"
| table _time Account_Name Service_Name Ticket_Encryption_Type Client_Address
```

## Rule B: one user asks for many service tickets quickly (behaviour)
```spl
index=win sourcetype="WinEventLog:Security" EventCode=4769
| search Service_Name!="krbtgt" NOT Service_Name="*$"
| bin _time span=10m
| stats dc(Service_Name) AS services values(Service_Name) AS names by _time Account_Name
| where services>=3
| table _time Account_Name services names
```

## What the lab showed
One account requested tickets for all four service SPNs. The real encryption types in `evidence/T3-kerberoast-encryption.txt` were:

| Service account | Ticket encryption | Why |
|---|---|---|
| svc_web, svc_backup, svc_report | `0x17` (RC4) | default, RC4 still allowed |
| svc_sql | `0x12` (AES256) | hardened: `msDS-SupportedEncryptionTypes = 24` (AES only, RC4 removed) |

- Rule A (RC4 0x17) flagged the three RC4 tickets but missed svc_sql, because that account was hardened to AES only. A defender who disables RC4 across all service accounts would see every ticket as `0x12`/`0x11`, and Rule A would miss the whole attack. Splunk confirmed the RC4 count: `evidence/splunk/T3-ruleA-rc4.txt`.
- Rule B (behaviour, three or more distinct SPNs by one account) fired on all four tickets whatever the encryption type, which is why it is the more reliable rule. `RULE_B_FIRES: True` in the evidence.
- Takeaway: detections that key on the RC4 encryption type decay as environments move to AES. Behaviour rules that count ticket requests per account do not.
- False positives: a user opening many apps at login can touch several SPNs. Raise the threshold or exclude computer logon SPNs.
- Limits: 4769 is high volume. Filter krbtgt and machine accounts (names ending `$`).
