# Project 14 — Directory and File Bruteforcer

## What I Built

A multithreaded C++ tool that discovers hidden directories and files on a web
server by taking a wordlist, appending each entry to a target URL, and reporting
which paths actually exist based on their HTTP status code. It uses libcurl for
the requests and a pool of worker threads so the network-bound work runs
concurrently instead of one request at a time.

## How It Works

```bash
./dirb -l http://example.com/ -w wordlist.txt
./dirb -l http://example.com/ -w wordlist.txt -t 20
```

Each word from the wordlist is appended to the target URL and requested. Worker
threads pull words from a shared, atomically-indexed queue — each thread owns
its own curl handle — and any path returning `200` or `301` is reported as a
hit. A shared mutex keeps concurrent output from interleaving.

Example output:

```
   ____  _      ____
  |  _ \(_)_ __| __ )
  | | | | | '__|  _ \
  | |_| | | |  | |_) |
  |____/|_|_|  |____/
    Mini Directory Buster

========================================
 Target   : http://localhost:8000/
 Wordlist : wordlist.txt (101 entries)
 Threads  : 10
========================================

[*] FOUND ! http://localhost:8000/admin (Status 200 | Valid)
[*] FOUND ! http://localhost:8000/api (Status 301 | Redirect)

========================================
 Scan complete
 Requests : 101
 Found    : 6
 Elapsed  : 1.01s
========================================
```

## Features

**Multithreaded Scanning** — A configurable pool of worker threads runs requests
concurrently, giving a large speedup over sequential scanning since the work is
network-bound. Words are handed out via an `std::atomic` cursor, so no two
threads probe the same entry.

**Status-Code Detection** — Reports paths that exist, differentiating between:

- `200` (valid resource) — shown in green
- `301` (redirect) — shown in cyan

**Colored, Tagged Output** — Hits are prefixed with `[*] FOUND !` and color-coded
by status so results are easy to spot in a long scan.

**Request Timeouts** — Each request is bounded by a 3-second total and connect
timeout, so dead or slow hosts fail fast instead of hanging the scan.

**Scan Summary** — Prints a header (target, wordlist size, thread count) before
the run and a summary (requests, hits found, elapsed time) after, timed with a
monotonic clock.

**Configurable Threads** — `-t` sets the worker count (default 10); flags may
appear in any order and invalid values are rejected.

## Requirements

- A C++20 compiler
- CMake 3.20+
- libcurl (development headers)
- Python 3 (only for the local test server)

## Building

```bash
cmake .
make
```

This produces the `dirb` executable in the project root.

## Usage

```bash
./dirb -l <url> -w <wordlist> [-t threads]
```

| Argument | Description |
|----------|-------------|
| `-l` | The target URL to scan (e.g. `http://example.com/`) |
| `-w` | Path to the wordlist file |
| `-t` | Number of worker threads (default: 10) |

## Testing

A local test server is included so you can verify the scanner against known
responses without hitting a real site:

```bash
# Terminal 1 — start the test target
python3 test/test_server.py

# Terminal 2 — run the scanner against it
./dirb -l http://localhost:8000/ -w wordlist.txt
```

The server returns `200` and `301` for a fixed set of paths (configurable at the
top of `test/test_server.py`) and `404` for everything else, so the reported
hits should match exactly.

## Project Structure

```
14_directory_and_file_bruteforcer/
├── src/
│   └── main.cpp        # The bruteforcer
├── test/
│   └── test_server.py  # Local HTTP server with known responses
├── wordlist.txt        # Common directory/file names to probe
├── CMakeLists.txt      # Build configuration
└── README.md           # This file
```

## Notes

- Only scan targets you own or have explicit permission to test. Unauthorized
  scanning is illegal in most jurisdictions.
- Keep the thread count reasonable (10–20). Very high concurrency can look like a
  DoS to the target and get you blocked.
- ANSI colors render in a real terminal but appear as raw escape codes if output
  is piped to a file or an unsupported terminal.
- Only `200` and `301` are reported as hits; other status codes are treated as
  "not found" for the purposes of this tool.
