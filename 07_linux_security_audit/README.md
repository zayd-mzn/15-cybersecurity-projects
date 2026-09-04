# Project 07 — Linux Security Audit

## What I Built

A Bash script that audits a Linux host for common security misconfigurations
and hardening gaps, printing a categorized report of findings. A lightweight,
dependency-free posture check you can run on any system.

## How It Works

```bash
chmod +x audit.sh
sudo ./audit.sh
```

Run with `sudo` so the script can read root-owned files (shadow, SSH config,
cron directories, etc.). It walks through each check and prints results
grouped by category.

Example output:

```
=== Linux Security Audit ===

[User & Authentication]
  [OK]   No UID 0 accounts other than root
  [WARN] Password max age not set for user 'zayd'

[SSH Configuration]
  [OK]   PermitRootLogin is disabled
  [WARN] PasswordAuthentication is enabled

[File Permissions]
  [FAIL] /etc/shadow is world-readable
```

## Features

**User & Authentication Checks** — Looks for unexpected UID 0 accounts, empty
passwords, and password-aging policy.

**SSH Hardening** — Inspects `sshd_config` for risky settings like root login
and password authentication.

**File Permission Audit** — Flags sensitive files with overly permissive modes
(e.g. world-readable `/etc/shadow`).

**Service & Process Review** — Surveys running services and listening ports to
surface unexpected exposure.

**Categorized Report** — Groups findings by area with clear OK / WARN / FAIL
status markers for quick triage.

## Requirements

- A Linux system with Bash.
- Standard core utilities (`grep`, `awk`, `stat`, `ss`/`netstat`, etc.).
- `sudo`/root privileges for full coverage.

## Usage

```bash
sudo ./audit.sh
```

## Project Structure

```
07_linux_security_audit/
├── audit.sh    # The audit script
└── README.md   # This file
```

## Notes

- The script is read-only: it reports issues but does not modify the system.
- Review findings in context — some "warnings" are acceptable depending on
  your environment.
