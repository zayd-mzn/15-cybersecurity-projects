# Project 08 — SSH Brute-Force Detector

## What I Built

A Python daemon that watches the systemd journal for failed SSH logins,
tracks failed attempts per source IP within a sliding time window, and
automatically bans offending IPs with `iptables` once they cross a threshold.

## How It Works

```bash
sudo python ssh_bruteforce_detector.py
```

Run as root (needs to read `sshd` journal logs and modify `iptables`). The
detector polls the journal every 30 seconds, counts failed passwords per IP
over a 10-minute window, and bans any IP with 5+ failures.

Example output:

```
        SSH Brute-Force Detector  —  day08

  [*] Monitoring sshd logs  |  threshold=5  window=0:10:00

  [!] BANNED 203.0.113.66
  [*] 14:32:10  —  tracked IPs: 3  |  banned: 1
```

## Features

**Journal Log Parsing** — Reads `sshd` logs via `journalctl -o json`, so it
works on any systemd-based distro without touching raw log files.

**IP Extraction** — Parses "Failed password ... from <IP>" messages to
attribute each failure to a source address.

**Sliding Time Window** — Only counts failures within the last 10 minutes, so
old attempts age out and don't trigger stale bans.

**Threshold-Based Banning** — Bans an IP once it reaches 5 failed attempts in
the window.

**Automatic iptables Blocking** — Inserts a DROP rule on TCP port 22 for the
offending IP.

**Idempotent Bans** — Tracks already-banned IPs so it won't re-ban the same
address.

## Requirements

- Linux with systemd (`journalctl`).
- `iptables` and root privileges.
- Python 3 (standard library only).

## Configuration

Tunable constants at the top of the script:

| Constant | Default | Meaning |
|----------|---------|---------|
| `threshold` | 5 | Failed attempts before a ban |
| `window` | 10 minutes | Sliding window for counting failures |

## Project Structure

```
08_ssh_bruteforce_detector/
├── ssh_bruteforce_detector.py   # The detector daemon
└── README.md                    # This file
```

## Notes

- Modifying `iptables` affects live network access — test carefully so you
  don't lock yourself out.
- Feeds the Mini SIEM (Day 12): its findings can be shipped via `send_event`.
