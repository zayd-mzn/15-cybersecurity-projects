# Project 11 — Canary Token Generator

## What I Built

A canary token server written in Go. It generates unique tracking URLs
("canary tokens") and logs an alert whenever one is accessed — a simple
intrusion-detection trick: plant a token somewhere sensitive, and any hit means
someone touched something they shouldn't have. Optional Discord webhook alerts.

## How It Works

```bash
cd canary
go run main.go
```

The server listens on `http://localhost:8000`. Generate a token, plant its URL
(in a file, email, database row, etc.), and watch the logs for triggers.

```bash
# generate a token
curl "http://localhost:8000/generate?memo=fake-aws-creds"
# -> New canary token: http://localhost:8000/t/a1b2c3d4e5f6a7b8

# later, when someone accesses it:
curl "http://localhost:8000/t/a1b2c3d4e5f6a7b8"
```

Server log on trigger:

```
TOKEN TRIGGERED - id=a1b2c3d4e5f6a7b8 memo="fake-aws-creds" hits=1 from 10.0.0.9 ua="curl/8.0"
```

## Features

**Token Generation** — `GET /generate?memo=...` creates a cryptographically
random 16-hex-char token (via `crypto/rand`) with an optional memo describing
where it was planted.

**Trigger Detection** — `GET /t/<id>` records a hit: increments the counter and
logs the source IP and User-Agent.

**SQLite Persistence** — Tokens, memos, creation times, and hit counts are
stored in `canary.db` so they survive restarts.

**Hit Counting** — Tracks how many times each token has been triggered.

**Discord Webhook Alerts** — If `CANARY_WEBHOOK` is set, triggers are pushed as
Discord messages in real time (sent asynchronously so they don't block the
response).

## Requirements

- Go toolchain (`go`).
- Dependencies (SQLite driver) are declared in `go.mod` / `go.sum` and fetched
  on build.

## Configuration

| Env var | Description |
|---------|-------------|
| `CANARY_WEBHOOK` | Discord webhook URL for real-time alerts (optional) |

## Endpoints

| Route | Purpose |
|-------|---------|
| `GET /generate?memo=...` | Create a new canary token |
| `GET /t/<id>` | Trigger endpoint (the planted URL) |
| `GET /` | Health check — returns `OK` |

## Project Structure

```
11_canary_token_generator/
├── canary/
│   ├── main.go     # The canary server
│   ├── go.mod
│   ├── go.sum
│   └── canary.db   # SQLite store (created at runtime)
└── README.md       # This file
```

## Notes

- The bundled `canary` binary and `canary.db` are build/runtime artifacts.
- Feeds the Mini SIEM (Day 12): token triggers are high-signal events well
  suited to `send_event`.
