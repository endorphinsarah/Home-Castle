# Security policy

## Defensive scope

Home Castle is a defensive tool for checking and hardening **your own home network**. It is read-only toward devices: it never changes router or device settings, and every scan runs only after the user clicks Approve. It refuses public (non-private) address ranges and networks other than the user's saved home network.

Please do not use it to scan networks you do not own or have permission to scan.

## Reporting a security issue

Please do not post security problems in public issues. Use GitHub's private vulnerability reporting for this repository (Security tab, "Report a vulnerability") if it is enabled. If it is not available, open an issue that only asks for a private contact channel, without details.

Helpful details: app version or commit, Windows version, what happened, and steps to reproduce. Do not include real device MAC addresses, Wi-Fi names or other private network details; use the masked report if you attach one.

## Current status

This is an early proof of concept. The Windows-only parts have not yet been tested on real Windows hardware, and no signed exe or installer has been released.
