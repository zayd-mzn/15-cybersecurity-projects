# Project 10 — Secrets Scanner

## What I Built

A Python tool that recursively scans a directory for leaked secrets —
API keys, tokens, private keys — using both known-pattern matching and Shannon
entropy analysis to catch high-randomness strings that look like credentials.

## How It Works

```bash
python secrets_scanner.py /path/to/project
python secrets_scanner.py . --ignore .env tests/ config.py
```

The scanner walks the directory (skipping noise like `.git`, `node_modules`,
`venv`), reads each text file, and reports any matches with their file, line
number, and secret type.

Example output:

```
Scanning directory : /home/zayd/project

Alert in : /home/zayd/project/config/settings.py
  Line 42 | Type : AWS Access Key, Match : AKIAIO (truncated)
  Line 88 | Type : High Entropy String, Match : x9Kd2f (truncated)
```

## Features

**Pattern-Based Detection** — Regexes for common credential formats:

- AWS Access Keys (`AKIA...`)
- GitHub tokens (`ghp_...`)
- Slack tokens (`xox[baprs]-...`)
- Private keys (`-----BEGIN PRIVATE KEY-----`)
- Generic API-key/secret-token assignments

**Entropy Analysis** — Computes Shannon entropy on quoted strings; anything
above 4.5 bits/char is flagged as a likely secret, catching keys that don't
match a known pattern.

**Recursive Directory Walk** — Scans an entire tree, automatically skipping
`.git`, `node_modules`, `venv`, `__pycache__`, `dist`, and `build`.

**Custom Ignores** — `--ignore` accepts extra files or directories to skip.

**Binary-Safe** — Detects and skips binary files (null-byte check) so it only
scans text.

**Truncated Output** — Prints only the first few characters of each match so
you don't spill full secrets to the terminal.

## Requirements

- Python 3 (standard library only — `re`, `math`, `os`, `argparse`).

## Usage

```bash
python secrets_scanner.py <path> [--ignore PATH ...]
```

| Argument | Description |
|----------|-------------|
| `path` | Directory to scan |
| `--ignore` | Files/directories to skip (e.g. `.env tests/ config.py`) |

## Project Structure

```
10_secrets_scanner/
├── secrets_scanner.py   # The secrets scanner
└── README.md            # This file
```

## Notes

- Entropy detection can produce false positives (hashes, UUIDs, minified
  code) — review findings in context.
- Feeds the Mini SIEM (Day 12): findings can be shipped via `send_event`.
