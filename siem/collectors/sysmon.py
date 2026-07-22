"""Collector for the Sysmon operational log (Microsoft-Windows-Sysmon/Operational).

Requires Sysmon (https://learn.microsoft.com/sysinternals/downloads/sysmon)
to be installed separately - this collector just reads the channel it writes to.
"""
import logging
import socket

from siem.normalize import make_event
from siem.collectors import winevt_common as wc

log = logging.getLogger("siem.collectors.sysmon")

HOSTNAME = socket.gethostname()

EVENT_LABELS = {
    "1": "Process creation",
    "2": "File creation time changed",
    "3": "Network connection",
    "5": "Process terminated",
    "7": "Image loaded",
    "8": "CreateRemoteThread",
    "10": "Process accessed",
    "11": "File created",
    "12": "Registry object added/deleted",
    "13": "Registry value set",
    "17": "Pipe created",
    "18": "Pipe connected",
    "22": "DNS query",
    "23": "File deleted",
}

# Fields useful to surface per event id, in priority order.
FIELD_PRIORITY = [
    "Image", "CommandLine", "ParentImage", "ParentCommandLine",
    "User", "TargetFilename", "DestinationIp", "DestinationPort",
    "QueryName", "SourceImage", "TargetImage",
]


def _summarize(rendered):
    eid = rendered["event_id"]
    label = EVENT_LABELS.get(eid, f"Sysmon event {eid}")
    data = rendered["data"]
    bits = [f"{k}={data[k]}" for k in FIELD_PRIORITY if data.get(k)]
    message = f"[Sysmon] {label}" + (f" - {' '.join(bits[:3])}" if bits else "")
    return "info", message


def run(db, cfg):
    channel = cfg.get("channel", "Microsoft-Windows-Sysmon/Operational")
    if not wc.AVAILABLE:
        log.warning("pywin32 not available - sysmon collector disabled")
        return 0

    state_key = f"winevt:{channel}"
    bookmark = db.get_cursor(state_key)
    events, new_bookmark = wc.poll_channel(channel, bookmark)

    total = 0
    for rendered in events:
        sev, message = _summarize(rendered)
        event = make_event(
            source="sysmon",
            host=rendered["computer"] or HOSTNAME,
            event_type=f"sysmon:{rendered['event_id']}",
            severity=sev,
            message=message,
            raw=rendered["raw"],
            extra={"data": rendered["data"]},
            ts=rendered["time_created"],
        )
        db.insert_event(**event)
        total += 1

    if new_bookmark is not None:
        db.set_cursor(state_key, new_bookmark)
    return total
