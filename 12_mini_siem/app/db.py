from os import close
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "siem.db"


def get_connection() -> sqlite3.Connection:
    """Open a new SQLite connection.
    check_same_thread=False lets a connection be used across threads,
    which FastAPI needs because it runs sync handlers in a threadpool.
    We open a fresh connection per request (see get_db), so we don't
    actually share one connection between threads simultaneously.
    """
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp  TEXT NOT NULL,
                source     TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity   TEXT NOT NULL,
                host       TEXT,
                src_ip     TEXT,
                message    TEXT NOT NULL,
                raw        TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at  TEXT NOT NULL,
                rule        TEXT NOT NULL,
                severity    TEXT NOT NULL,
                entity      TEXT,
                message     TEXT NOT NULL,
                event_count INTEGER DEFAULT 0,
                dedup_key   TEXT UNIQUE
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def get_db():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()
