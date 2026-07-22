"""Common normalized event shape used by all collectors."""
from datetime import datetime, timezone


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def make_event(source, host=None, event_type="generic", severity="info",
                message="", raw="", extra=None, ts=None):
    """Build a normalized event dict ready for db.insert_event(**event)."""
    return {
        "ts": ts or now_iso(),
        "source": source,
        "host": host,
        "event_type": event_type,
        "severity": severity,
        "message": message,
        "raw": raw,
        "extra": extra or {},
    }
