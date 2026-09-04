"""A small correlation/rules engine for the mini SIEM.

Rules read from the `events` table and write to the `alerts` table.
Each alert carries a `dedup_key` with a UNIQUE constraint, so running
the engine repeatedly is idempotent: the same condition won't create
duplicate alerts (INSERT OR IGNORE swallows the collision).
"""
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _insert_alert(conn, rule, severity, entity, message, event_count, dedup_key) -> bool:
    """Insert an alert unless its dedup_key already exists. Returns True if new."""
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO alerts
            (created_at, rule, severity, entity, message, event_count, dedup_key)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (_utcnow(), rule, severity, entity, message, event_count, dedup_key),
    )
    return cur.rowcount > 0


# --- individual rules -------------------------------------------------------

def rule_ssh_bruteforce(conn, threshold: int = 5) -> int:
    """Alert when a single src_ip has >= threshold failed logins."""
    rows = conn.execute(
        """
        SELECT src_ip, COUNT(*) AS n
        FROM events
        WHERE event_type = 'auth.failed_login' AND src_ip IS NOT NULL
        GROUP BY src_ip
        HAVING n >= ?
        """,
        (threshold,),
    ).fetchall()

    created = 0
    for row in rows:
        ip, n = row["src_ip"], row["n"]
        if _insert_alert(
            conn,
            rule="ssh_bruteforce",
            severity="high",
            entity=ip,
            message=f"Brute-force: {n} failed SSH logins from {ip} (threshold {threshold})",
            event_count=n,
            dedup_key=f"ssh_bruteforce:{ip}",
        ):
            created += 1
    return created


def rule_critical_secret(conn) -> int:
    """Alert on any critical secret finding (e.g. AWS key, private key)."""
    rows = conn.execute(
        """
        SELECT id, message FROM events
        WHERE source = 'secrets_scanner' AND severity = 'critical'
        """
    ).fetchall()

    created = 0
    for row in rows:
        if _insert_alert(
            conn,
            rule="critical_secret_exposure",
            severity="critical",
            entity=None,
            message=f"Critical secret exposed: {row['message']}",
            event_count=1,
            dedup_key=f"critical_secret:event:{row['id']}",
        ):
            created += 1
    return created


def rule_persistence(conn) -> int:
    """Alert on any high-severity persistence finding."""
    rows = conn.execute(
        """
        SELECT id, message FROM events
        WHERE source = 'systemd_persistence_scanner' AND severity = 'high'
        """
    ).fetchall()

    created = 0
    for row in rows:
        if _insert_alert(
            conn,
            rule="persistence_mechanism",
            severity="high",
            entity=None,
            message=f"Persistence mechanism detected: {row['message']}",
            event_count=1,
            dedup_key=f"persistence:event:{row['id']}",
        ):
            created += 1
    return created


def rule_multi_stage_ip(conn) -> int:
    """Correlate across sources: same IP appears in >1 distinct event_type.

    An IP that both brute-forces SSH and shows up in a port scan is a
    stronger signal than either alone — classic multi-stage attacker.
    """
    rows = conn.execute(
        """
        SELECT src_ip,
               COUNT(DISTINCT event_type) AS kinds,
               COUNT(*) AS n
        FROM events
        WHERE src_ip IS NOT NULL
        GROUP BY src_ip
        HAVING kinds >= 2
        """
    ).fetchall()

    created = 0
    for row in rows:
        ip = row["src_ip"]
        if _insert_alert(
            conn,
            rule="multi_stage_activity",
            severity="critical",
            entity=ip,
            message=f"Multi-stage activity from {ip}: {row['kinds']} distinct event types, {row['n']} events",
            event_count=row["n"],
            dedup_key=f"multi_stage:{ip}",
        ):
            created += 1
    return created


ALL_RULES = [
    rule_ssh_bruteforce,
    rule_critical_secret,
    rule_persistence,
    rule_multi_stage_ip,
]


def run_all_rules(conn: sqlite3.Connection) -> dict:
    """Run every rule and return a per-rule count of newly created alerts."""
    results = {}
    for rule in ALL_RULES:
        results[rule.__name__] = rule(conn)
    conn.commit()
    return results
