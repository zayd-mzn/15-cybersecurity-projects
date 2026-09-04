# Project 03 — DNS Lookup Tool

## What I Built

A command-line DNS lookup utility in Python built on `dnspython`. It resolves
one or more domains for any record type, optionally against a specific DNS
server, with clean error handling and proper exit codes.

## How It Works

```bash
python dnslookup.py example.com
python dnslookup.py example.com -t MX
python dnslookup.py example.com google.com -t A -s 8.8.8.8
```

Example output:

```
example.com (A) :
93.184.216.34

google.com (A) :
142.250.187.206
```

## Features

**Multiple Domains** — Query several domains in a single invocation; each is
resolved and printed in turn.

**Record Type Selection** — Supports A, AAAA, MX, NS, TXT, CNAME, and others
via `-t/--type` (defaults to A).

**Custom DNS Server** — Use `-s/--server` to query a specific resolver
(e.g. `8.8.8.8`) instead of the system default.

**Robust Error Handling** — Distinguishes NXDOMAIN, NoAnswer, timeouts, and
generic DNS errors, printing a clear message for each.

**Meaningful Exit Codes** — Exits 1 if any lookup failed, 0 otherwise — useful
for scripting.

## Requirements

```bash
pip install dnspython
```

## Usage

```bash
python dnslookup.py <domain> [more domains...] [-t TYPE] [-s SERVER]
```

| Flag | Description |
|------|-------------|
| `-t`, `--type` | Record type: A, AAAA, MX, NS, TXT, CNAME (default A) |
| `-s`, `--server` | DNS server IP to query |

## Project Structure

```
03_dns_lookup/
├── dnslookup.py   # The DNS lookup tool
└── README.md      # This file
```
