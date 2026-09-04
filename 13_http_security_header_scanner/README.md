# Project 13 — HTTP Security Header Scanner

## What I Built

A Python tool that scans a URL's HTTP response headers and reports missing or
weak security headers — the kind that protect a site against XSS, clickjacking,
MITM downgrade attacks, and information leakage. It uses only the standard
library, sending a HEAD request and grading the headers it gets back.

## How It Works

```bash
python http_guard.py http://example.com
python http_guard.py https://example.com -t 5
```

The scanner sends a HEAD request to the target, normalizes the response headers
to lowercase, and checks each one against a set of security best-practices,
printing a tagged finding for anything missing, weak, or leaky.

Example output:

```
 _   _ _____ _____ ____     ____                     _
| | | |_   _|_   _|  _ \   / ___|_   _  __ _ _ __ __| |
| |_| | | |   | | | |_) | | |  _| | | |/ _` | '__/ _` |
|  _  | | |   | | |  __/  | |_| | |_| | (_| | | | (_| |
|_| |_| |_|   |_| |_|      \____|\__,_|\__,_|_|  \__,_|

Scanning: http://example.com

[MISSING] Content-Security-Policy - site may be vulnerable to XSS and injection attacks
[MISSING] Strict-Transport-Security - site may be vulnerable to MITM / protocol downgrade attacks
[MISSING] X-Frame-Options - site may be vulnerable to clickjacking
[INFO LEAK] Server header exposes 'cloudflare' - consider hiding server details
```

## Features

**Missing Header Detection** — Flags absent security headers with the concrete
risk each one mitigates:

- `Content-Security-Policy` (XSS / injection)
- `Strict-Transport-Security` (MITM / protocol downgrade)
- `X-Frame-Options` (clickjacking)
- `X-Content-Type-Options` (MIME sniffing)
- `Cache-Control` (context-dependent review)

**Weak-Value Detection** — Headers that are present but misconfigured are
flagged with the actual value found (e.g. `X-Frame-Options` not `DENY`/
`SAMEORIGIN`, `X-Content-Type-Options` not `nosniff`).

**Information-Leak Detection** — Reports `Server` and `X-Powered-By` headers
that expose backend software details.

**CORS Review** — Flags an open `Access-Control-Allow-Origin: *` policy for
manual review.

**Standard-Library HTTP** — Uses `urllib.request` (HEAD request) — no `curl`
binary and no third-party dependencies.

**Configurable Timeout** — `-t`/`--timeout` bounds the request (default 10s),
with graceful error handling and a non-zero exit code on failure.

## Requirements

- Python 3 (standard library only — `argparse`, `urllib`, `sys`).

## Usage

```bash
python http_guard.py <url> [-t SECONDS]
```

| Argument | Description |
|----------|-------------|
| `url` | The target URL to scan (e.g. `http://example.com`) |
| `-t`, `--timeout` | Request timeout in seconds (default: 10) |

## Project Structure

```
13_http_security_header_scanner/
├── http_guard.py   # The security header scanner
└── README.md       # This file
```

## Notes

- The scanner is read-only: it sends a single HEAD request and changes nothing.
- Findings are heuristics — an open CORS policy or missing Cache-Control may be
  intentional depending on the site's purpose. Review each finding in context.
- Uses a HEAD request; some servers respond differently to HEAD vs GET, which
  can affect which headers appear.
