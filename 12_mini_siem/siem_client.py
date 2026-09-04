import os
import httpx

SIEM_URL = os.environ.get("SIEM_URL", "http://127.0.0.1:8000/ingest")
TIMEOUT = float(os.environ.get("SIEM_TIMEOUT", "3.0"))


def send_event(
    source: str,
    event_type: str,
    severity: str,
    message: str,
    host: str | None = None,
    src_ip: str | None = None,
    raw: dict | None = None,
) -> bool:
    # send one event to the SIEM, true if succeeds false otherwise
    payload = {
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "message": message,
        "host": host,
        "src_ip": src_ip,
        "raw": raw,
    }
    payload = {k: v for k, v in payload.items() if v is not None}

    try:
        response = httpx.post(SIEM_URL, json=payload, timeout=TIMEOUT)
        response.raise_for_status()
        return True
    except httpx.HTTPError as e:
        print(f"[siem_client] failed to send event: {e}")
        return False
