# T7: Permission change on a directory object

**ATT&CK:** T1222.001 (File and Directory Permissions Modification: Windows)
**Data:** Windows Security 5136 (a directory service object was modified), index `win`.
**Idea:** an attacker changes who can control an object, for example granting a normal
user full control (GenericAll) over an OU, to set up a quieter way back in than group
membership.

## Search
```spl
index=win sourcetype="WinEventLog:Security" EventCode=5136 Attribute_LDAP_Display_Name="nTSecurityDescriptor"
| table _time Subject_User_Name DN=Object_DN Operation_Type
```
Broader (any ACL write on AD objects):
```spl
index=win sourcetype="WinEventLog:Security" (EventCode=5136 OR EventCode=4662)
| search Attribute_LDAP_Display_Name="nTSecurityDescriptor" OR Accesses="*WRITE_DAC*"
| table _time Subject_User_Name Object_DN EventCode
```

## Notes
- Logic: 5136 on the `nTSecurityDescriptor` attribute means the object's ACL changed. Watch changes to OUs, privileged groups, the domain root and AdminSDHolder. The lab test grants a Sales user GenericAll on `OU=Staff`.
- False positives: delegations done on purpose. Compare against a known-good baseline of who may change ACLs (should be Tier 0 only).
- Limits: needs "Directory Service Changes" auditing plus a SACL on the objects (set by GPO-Audit-Logging). Without the SACL, 5136 does not fire, so a missing alert here means "check auditing", not "nothing happened".
