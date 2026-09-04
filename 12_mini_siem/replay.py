#!/usr/bin/env python3
"""Replay captured tool outputs into the SIEM.

Reads JSON-lines fixture files from sample_data/ and pushes each event
to the SIEM using the same send_event() client the live tools would use.

Usage:
    python replay.py                       # replay every .jsonl in sample_data/
    python replay.py ssh_bruteforce.jsonl  # replay one file
    python replay.py --list                # list available fixture files
"""
import argparse
import json
import sys
import time
from pathlib import Path

from siem_client import send_event

SAMPLE_DIR = Path(__file__).resolve().parent / "sample_data"

# fields understood by send_event(); anything else in a line is ignored
_ALLOWED = {"source", "event_type", "severity", "message", "host", "src_ip", "raw"}


def _fixture_files(name: str | None) -> list[Path]:
    if name:
        path = SAMPLE_DIR / name
        if not path.exists():
            sys.exit(f"[replay] fixture not found: {path}")
        return [path]
    files = sorted(SAMPLE_DIR.glob("*.jsonl"))
    if not files:
        sys.exit(f"[replay] no .jsonl fixtures in {SAMPLE_DIR}")
    return files


def replay_file(path: Path, delay: float) -> tuple[int, int]:
    """Replay one fixture file. Returns (sent_ok, failed)."""
    sent = failed = 0
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"[replay] {path.name}:{lineno} skipped, bad JSON: {e}")
                failed += 1
                continue

            kwargs = {k: v for k, v in event.items() if k in _ALLOWED}
            if send_event(**kwargs):
                sent += 1
            else:
                failed += 1
            if delay:
                time.sleep(delay)
    return sent, failed


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay sample tool output into the SIEM.")
    parser.add_argument("fixture", nargs="?", help="a specific .jsonl file in sample_data/")
    parser.add_argument("--list", action="store_true", help="list available fixtures and exit")
    parser.add_argument("--delay", type=float, default=0.0, help="seconds to wait between events")
    args = parser.parse_args()

    if args.list:
        for f in sorted(SAMPLE_DIR.glob("*.jsonl")):
            print(f.name)
        return

    total_sent = total_failed = 0
    for path in _fixture_files(args.fixture):
        sent, failed = replay_file(path, args.delay)
        print(f"[replay] {path.name}: {sent} sent, {failed} failed")
        total_sent += sent
        total_failed += failed

    print(f"[replay] done — {total_sent} events sent, {total_failed} failed")


if __name__ == "__main__":
    main()
