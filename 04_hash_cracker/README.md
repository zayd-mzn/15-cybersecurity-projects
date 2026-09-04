# Project 04 — Hash Cracker

## What I Built

A command-line password hash cracker written in Rust. It supports four hash
algorithms and three attack modes, auto-detects the hash type by length, and
reports timing/throughput for each crack attempt.

## How It Works

```bash
cargo run -- --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mode dict  --wordlist rockyou.txt
cargo run -- --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mode brute --charset alpha --max-len 6
cargo run -- --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mode rules --wordlist rockyou.txt
```

Example output:

```
Detected algorithm: MD5
Mode: Dictionary (rockyou.txt)
[+] Cracked! password
    Tried 3 candidates in 0.001s
```

## Features

**Multiple Hash Algorithms** — MD5, SHA-1, SHA-256, and SHA-512, all through
the shared `Digest` trait from the RustCrypto crates.

**Auto-Detection** — Infers the algorithm from the hash length (32→MD5,
40→SHA-1, 64→SHA-256, 128→SHA-512).

**Dictionary Attack** — Tests every word in a wordlist (e.g. `rockyou.txt`)
against the target hash.

**Brute-Force Attack** — Generates candidates from a chosen character set up
to a maximum length.

**Dictionary + Rules** — Applies common mutation rules (e.g. leetspeak,
appending digits) to wordlist entries for higher hit rates.

**Performance Reporting** — Times each run and reports how many candidates
were tried.

## Requirements

- Rust toolchain (`cargo`, `rustc`) — install via [rustup](https://rustup.rs/).
- Dependencies are declared in `Cargo.toml` (`md-5`, `sha1`, `sha2`, `hex`)
  and fetched automatically on build.
- A wordlist such as `rockyou.txt` for dictionary/rules modes.

## Usage

```bash
cargo build --release
cargo run -- --hash <HASH> --mode <dict|brute|rules> [options]
```

| Option | Description |
|--------|-------------|
| `--hash` | The target hash to crack |
| `--mode` | `dict`, `brute`, or `rules` |
| `--wordlist` | Path to wordlist (dict/rules modes) |
| `--charset` | Character set for brute mode (e.g. `alpha`) |
| `--max-len` | Maximum candidate length for brute mode |

## Project Structure

```
04_hash_cracker/
├── src/
│   └── main.rs      # The cracker implementation
├── Cargo.toml       # Crate manifest + dependencies
├── Cargo.lock
├── rockyou.txt      # Wordlist (large; used by dict/rules modes)
└── README.md        # This file
```

## Notes

- `rockyou.txt` is large (~140 MB). Keep it out of version control if needed.
- Only crack hashes you are authorized to test.
