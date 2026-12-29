# Decisions

This file records the choices made while building the lab, so the work can be understood later.
Dates are 2026.

## 28 Dec, Step 0: chose Plan A (live lab)
- Host check: Windows 11, AMD Ryzen 9 (16 cores / 32 threads), 23 GB RAM, 795 GB free on C:.
  Virtualization is on (VirtualBox 7.2.14 installed, host-only adapter 192.168.56.1 already up).
  Splunk Enterprise is already installed and running on the host.
- Hardware meets Plan A (16 GB+ RAM, 120 GB+ free), so I chose Plan A: a real lab, not recorded logs.
- Repo name kept as `ad-rbac-attack-detection-lab`.

## Reasons for the main build choices
- Domain: lab.local, NetBIOS LAB. DC01 = 192.168.56.10, PC01 = 192.168.56.20. One host-only network, no internet for the guests.
- Server image: Windows Server 2022 Standard Evaluation, Desktop Experience (image #2), so GPMC and the AD tools are present. (Windows Server 2025 eval media currently has a known edition-conversion defect, so 2022 is the safer, well-documented choice for a lab.)
- Workstation: Windows 11 Enterprise Evaluation.
- RAM given to VMs: DC01 2.5 GB, PC01 4 GB. The host has 23 GB but is in daily use, so I wrote the four attacks to run from DC01, which is the only machine strictly needed for release 1. PC01 is for the workstation baseline, the Tier 0 logon block (T8) and offboarding session logoff.
- Passwords: created by a random generator and stored only in a file outside the repo (`private/`). `.gitignore` blocks `private/`, `*.pw`, ISOs, VM disks and `.msi` files. VirtualBox echoes the admin password to its own console during unattended install; that value is never written to any repo file.
- Splunk: index `win`, receiver on TCP 9997, one inbound firewall rule limited to the host-only subnet 192.168.56.0/24.
- Planted weakness: Helpdesk (GG_Helpdesk) is granted the write-member right on GG_Server_Admin with `dsacls`. This is the one deliberate mistake. `scripts/respond/Fix-PlantedWeakness.ps1` removes it.
- RC4 vs behaviour detection (T3): the lab compares the "RC4 ticket 0x17" rule with a behaviour rule (one user asking for 3+ service tickets in 10 minutes). The real result is in `evidence/T3-kerberoast-encryption.txt`: three service accounts returned RC4 (`0x17`) and one (`svc_sql`, hardened to AES only with `msDS-SupportedEncryptionTypes = 24`) returned AES256 (`0x12`). The RC4 rule caught the three RC4 tickets but missed the AES one; the behaviour rule caught all four. The point stands without relying on any specific patch claim: as service accounts move to AES, encryption-signature rules decay while the behaviour rule keeps working. (An earlier draft asserted a 2026 CVE that forced AES by default; that claim is unverified and is not used. The comparison rests on the real per-account encryption types observed.)

## 29 Dec: unattended install fix
- The VirtualBox unattended install kept failing in two ways. First "No images are available": caused by passing a Windows Server 2022 Standard product key against an ISO that only holds Standard Evaluation editions, so Setup filtered every image out. Fix: pass no key and select the image by index (`--image-index 2`, the Standard Eval Desktop Experience image).
- Then "Windows cannot find the Microsoft Software License Terms": caused by VirtualBox's default unattended template writing an empty `<ProductKey><Key></Key></ProductKey>` block, which eval media rejects. Fix: a custom template with the whole `<ProductKey>` block removed, passed with `--script-template`. The install then ran start to finish with no manual steps.
- Note on driving the VM: VirtualBox `keyboardputscancode` did not reach Windows Setup (WinPE) in this environment, so a manual click-through install was not possible unattended; getting the fully unattended install right was the only reliable path.

## 29 Dec: Splunk runs on the DC for evidence
- The Splunk Enterprise already on the host is the user's own instance and this session does not have its admin password, so it cannot be queried for evidence.
- Decision: install a fresh Splunk Enterprise inside DC01 with an admin password this session generates (stored only in `private/`, never in the repo), index `win`, monitoring the Windows Security/System logs and the Sysmon operational log locally. Detections are run with the Splunk CLI using that known password, so the evidence does not depend on the host Splunk.
- The repo's `scripts/splunk/outputs.conf` and `inputs.conf` still describe the production-style Universal-Forwarder-to-indexer split (receiver on TCP 9997) as the intended design; the single-VM lab captures evidence on an all-in-one Splunk. This is stated in the incident report so the difference is clear and nothing is misrepresented.
- DC01 RAM raised from 2.5 GB to 6 GB (host has 23 GB; PC01 is not built for release 1) so AD DS and Splunk run together comfortably.

## Rulings made during the build
- `rbac/roles.csv` is the onboarding map and deliberately leaves out Domain_Admin, so no CSV can create a domain admin. The Tier 0 admin is built by hand in `03-Build-Rbac.ps1`. (A first test wrongly expected 8 roles in the file; I corrected the test, not the data.)
- A long working-path issue on the host was solved by mapping a short drive letter for tooling; it does not affect the repo contents.
