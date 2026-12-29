# Helpdesk runbook

Simple steps for the jobs a Helpdesk analyst is allowed to do in this lab.
Helpdesk can only work on normal Staff accounts, never Tier 0, Tier 1 or Tier 2 accounts.

## Reset a password
1. Confirm who the caller is.
2. `Set-ADAccountPassword -Identity <user> -Reset` then `Set-ADUser -Identity <user> -ChangePasswordAtLogon $true`.
3. Tell the user the temporary password by a safe channel. It must be changed at first logon.

## Unlock an account
1. Check the lockout is real (event 4740 on DC01).
2. `Unlock-ADAccount -Identity <user>`.

## New starter
Raise it with the IT team; new accounts are created by `New-Employee.ps1`, not by hand.

## What Helpdesk must not do
- Change the members of any admin group (such as GG_Server_Admin). Only a Tier 0 admin approves that.
- Reset a Tier 0, Tier 1 or Tier 2 password.
- Log on to servers.
