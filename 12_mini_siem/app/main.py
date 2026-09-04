import json
from fastapi import Depends, FastAPI
import fastapi
from fastapi.responses import JSONResponse
from typing import Optional
from fastapi import Query
from app.models import Severity
from app.db import get_db, init_db
from app.models import Event
from app.rules import run_all_rules

app = FastAPI(title="Mini SIEM")


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.post("/ingest")
def ingest(event: Event, db=Depends(get_db)):
    """Validate an incoming event and store it. Returns the new row id."""
    cursor = db.execute(
        """
        INSERT INTO events
            (timestamp, source, event_type, severity, host, src_ip, message, raw)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.timestamp.isoformat(),
            event.source,
            event.event_type,
            event.severity.value,
            event.host,
            event.src_ip,
            event.message,
            json.dumps(event.raw) if event.raw is not None else None,
        ),
    )
    db.commit()
    return JSONResponse(
        status_code=201, content={"status": "stored", "id": cursor.lastrowid}
    )

@app.get("/events")
def list_events(
        db=Depends(get_db),
        source: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[Severity] = None,
        src_ip: Optional[str] = None,
        limit: int = Query(default=100, le=1000)
):
    # build the WHERE clause dynamically from whichever filters were provided
    clauses = []
    params = []

    if source is not None:
        clauses.append("source = ?")
        params.append(source)
    if event_type is not None:
        clauses.append("event_type = ?")
        params.append(event_type)
    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity.value)
    if src_ip is not None:
        clauses.append("src_ip = ?")
        params.append(src_ip)
    
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?"
    params.append(limit)

    rows = db.execute(sql, params).fetchall()

    events = []
    for row in rows:
        event = dict(row)
        # raw is stored as a JSON string, decode it back to an object
        event["raw"] = json.loads(event["raw"]) if event["raw"] else None
        events.append(event)

    return {"count": len(events), "events": events}


@app.post("/rules/run")
def run_rules(db=Depends(get_db)):
    """Run the correlation engine over stored events, creating alerts.

    Idempotent: alerts are de-duplicated by dedup_key, so calling this
    repeatedly won't create duplicate alerts for the same condition.
    """
    created = run_all_rules(db)
    total = sum(created.values())
    return {"new_alerts": total, "by_rule": created}


@app.get("/alerts")
def list_alerts(
    db=Depends(get_db),
    severity: Optional[Severity] = None,
    rule: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
):
    """Return generated alerts, newest first, with optional filters."""
    clauses = []
    params = []

    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity.value)
    if rule is not None:
        clauses.append("rule = ?")
        params.append(rule)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?"
    params.append(limit)

    rows = db.execute(sql, params).fetchall()
    alerts = [dict(row) for row in rows]
    return {"count": len(alerts), "alerts": alerts}





