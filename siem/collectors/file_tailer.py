"""Tails arbitrary text or JSON-lines log files, resuming from the last
byte offset on restart (persisted in collector_state via db cursor)."""
import json
import logging
import os
import socket

from siem.normalize import make_event

log = logging.getLogger("siem.collectors.file_tail")

HOSTNAME = socket.gethostname()


def _process_text_line(db, source_name, line):
    event = make_event(
        source=source_name,
        host=HOSTNAME,
        event_type="log_line",
        severity="info",
        message=line,
        raw=line,
    )
    db.insert_event(**event)


def _process_json_line(db, source_name, line):
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        _process_text_line(db, source_name, line)
        return
    message = obj.get("message") or obj.get("msg") or json.dumps(obj)
    severity = str(obj.get("level") or obj.get("severity") or "info").lower()
    if severity not in ("critical", "error", "warning", "info"):
        severity = "info"
    event = make_event(
        source=source_name,
        host=obj.get("host") or HOSTNAME,
        event_type=obj.get("event_type") or "app_log",
        severity=severity,
        message=message,
        raw=line,
        extra=obj,
    )
    db.insert_event(**event)


def _tail_one(db, entry):
    path = entry["path"]
    fmt = entry.get("format", "text")
    source_name = entry.get("source_name") or os.path.basename(path)
    state_key = f"filetail:{path}"

    if not os.path.exists(path):
        return 0

    size = os.path.getsize(path)
    cursor = db.get_cursor(state_key)
    offset = int(cursor) if cursor else 0

    # File was truncated or rotated - start from the beginning again.
    if offset > size:
        offset = 0

    count = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(offset)
        for line in f:
            line = line.rstrip("\n\r")
            if not line:
                continue
            if fmt == "jsonl":
                _process_json_line(db, source_name, line)
            else:
                _process_text_line(db, source_name, line)
            count += 1
        new_offset = f.tell()

    db.set_cursor(state_key, str(new_offset))
    return count


def run(db, cfg):
    total = 0
    for entry in cfg.get("paths", []):
        try:
            total += _tail_one(db, entry)
        except Exception as e:
            log.warning("failed tailing %s: %s", entry.get("path"), e)
    return total
