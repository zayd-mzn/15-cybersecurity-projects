# Project 12 — Mini SIEM

## What I Built

A small Security Information and Event Management system built with FastAPI and
SQLite. It ingests normalized security events from sensor tools over HTTP,
stores them, runs a correlation engine that raises alerts, and exposes a query
API for both events and alerts. The sibling projects (SSH detector, persistence
scanner, secrets scanner, network analyzer) are the sensors that feed it.

## How It Works

```bash
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn httpx

uvicorn app.main:app --reload      # start the collector
python replay.py                   # feed it captured tool output
curl -X POST http://127.0.0.1:8000/rules/run   # run detections
curl "http://127.0.0.1:8000/alerts"            # view alerts
```

Interactive API docs: http://127.0.0.1:8000/docs

```
sensors / fixtures ──send_event()──> POST /ingest ──> SQLite (events)
                                                          │
                                          POST /rules/run │ correlation engine
                                                          ▼
                                                    SQLite (alerts) ──> GET /alerts
```

Example: replaying the bundled fixtures produces events and alerts like:

```
[replay] done — 21 events sent, 0 failed

{ "new_alerts": 7, "by_rule": {
    "rule_ssh_bruteforce": 1, "rule_critical_secret": 2,
    "rule_persistence": 2, "rule_multi_stage_ip": 2 } }

Brute-force: 6 failed SSH logins from 203.0.113.66 (threshold 5)
Critical secret exposed: Private key found in deploy/id_rsa:1
Multi-stage activity from 203.0.113.66: 2 distinct event types, 7 events
```

## Features

**Validated Ingestion** — `POST /ingest` accepts events validated by a Pydantic
model. A `Severity` enum rejects bad severities at the door, and the server
auto-fills a UTC timestamp when a sensor doesn't send one.

**SQLite Storage** — Events land in an `events` table; alerts in an `alerts`
table. The original tool output is preserved in a `raw` JSON column so nothing
is lost during an investigation.

**Event Query API** — `GET /events` supports optional filters (`source`,
`event_type`, `severity`, `src_ip`) and a capped `limit`, built with
parameterized SQL to prevent injection.

**Correlation Engine** — `POST /rules/run` scans stored events and raises
alerts. Rules include:

- SSH brute-force (N failed logins from one IP)
- Critical secret exposure (AWS keys, private keys)
- Persistence mechanisms (suspicious systemd/cron findings)
- Multi-stage activity (one IP seen across multiple event types)

**Idempotent Alerts** — Each alert carries a `UNIQUE dedup_key`, so re-running
the engine never creates duplicate alerts for the same condition.

**Alert Query API** — `GET /alerts` returns generated alerts, filterable by
`severity` and `rule`.

**Push Client** — `siem_client.py` provides `send_event()`, a fail-safe HTTP
client used by both the replayer and (eventually) the live tools. It never
raises if the collector is down, so a sensor can't be crashed by a dead SIEM.

**Replayer + Fixtures** — `replay.py` ships captured tool output from
`sample_data/` (JSONL, one event per line) into the SIEM — a deterministic test
harness and demo tool.

## Requirements

```bash
pip install fastapi uvicorn httpx
```

- Python 3.10+ (uses `X | None` type syntax).

## Usage

Feed it data:

```bash
python replay.py                 # all fixtures
python replay.py ssh_bruteforce.jsonl
python replay.py --list
python replay.py --delay 0.5     # simulate a live stream
```

Run detections and query:

```bash
curl -X POST http://127.0.0.1:8000/rules/run
curl "http://127.0.0.1:8000/alerts?severity=critical"
curl "http://127.0.0.1:8000/events?source=ssh_bruteforce_detector"
curl "http://127.0.0.1:8000/events?severity=high&limit=10"
```

Point sensors at a remote collector:

```bash
export SIEM_URL=http://<collector-host>:8000/ingest
```

## Project Structure

```
12_mini_siem/
├── app/
│   ├── main.py      # API: /ingest, /events, /rules/run, /alerts
│   ├── models.py    # Pydantic Event model + Severity enum
│   ├── db.py        # SQLite connection handling + schema
│   └── rules.py     # correlation rules engine
├── sample_data/     # JSONL fixtures, one event per line, per source tool
│   ├── ssh_bruteforce.jsonl
│   ├── systemd_persistence.jsonl
│   ├── secrets_scanner.jsonl
│   └── network_scanner.jsonl
├── siem_client.py   # send_event() push client
├── replay.py        # replays captured tool output into the SIEM
├── siem.db          # SQLite database (created at runtime)
└── README.md        # This file
```

## Notes

- The fixtures in `sample_data/` mirror the output of the sibling projects
  (`08_ssh_bruteforce_detector`, `09_systemd_persistance_scanner`,
  `10_secrets_scanner`, `06_network_packet_scanner`). To go live, import
  `send_event` from `siem_client.py` inside each tool and call it where the tool
  currently prints a finding.
- The multi-stage rule flags any IP appearing in 2+ distinct event types as
  critical; tune it for your data to avoid noise.
