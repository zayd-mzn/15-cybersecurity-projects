from datetime import date, datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Event(BaseModel):
    # required fields
    source: str
    event_type: str
    severity: Severity
    message: str

    # optional fields
    timestamp: datetime = Field(default_factory=_utcnow)
    host: str | None = None
    src_ip: str | None = None
    raw: dict | None = None
