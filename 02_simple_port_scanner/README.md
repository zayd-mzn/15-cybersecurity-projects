# Project 02 — Simple Port Scanner

## What I Built

A minimal TCP port scanner in Python. It takes a target IP address, validates
it, and checks all 65535 ports to report which ones are open — along with how
long the scan took.

## How It Works

```bash
python simpleportscanner.py
```

The script prompts for an IP address, validates it, then sequentially attempts
a TCP connection to every port from 1 to 65535.

Example output:

```
Enter a valid IP adress : 127.0.0.1
Scan for 65536 ports beings..
[*] Port  {22}  is open
[*] Port  {631}  is open
Scan conducted in  6.42  seconds.
```

## Features

**IP Validation** — Uses Python's `ipaddress` module to reject invalid input
before scanning begins.

**Full Port Range Scan** — Iterates every port from 1 to 65535 using raw TCP
connect attempts (`socket.connect_ex`).

**Connect Scan Technique** — A port is considered open when `connect_ex`
returns 0. This is a full TCP handshake ("connect scan"), the simplest and
most reliable scan type.

**Timing** — Reports total scan duration so you can compare performance.

## Requirements

- Python 3 (standard library only — `socket`, `ipaddress`, `time`).

## Project Structure

```
02_simple_port_scanner/
├── simpleportscanner.py   # The port scanner
└── README.md              # This file
```

## Notes

- Scanning is sequential with a 0.1s timeout per port, so a full scan is slow.
  This is a learning implementation, not an nmap replacement.
- Only scan hosts you own or have explicit permission to test.
