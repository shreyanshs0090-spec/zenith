"""Collector for classic Windows Event Log channels (Security, System, Application)."""
import logging
import socket

from siem.normalize import make_event
from siem.collectors import winevt_common as wc

log = logging.getLogger("siem.collectors.windows_eventlog")

HOSTNAME = socket.gethostname()

# EventIDs worth flagging with a friendlier message / higher severity.
INTERESTING = {
    "4624": ("info", "Successful logon"),
    "4625": ("warning", "Failed logon"),
    "4634": ("info", "Logoff"),
    "4648": ("info", "Logon using explicit credentials"),
    "4672": ("info", "Special privileges assigned to new logon"),
    "4688": ("info", "New process created"),
    "4697": ("warning", "Service installed"),
    "4720": ("warning", "User account created"),
    "4722": ("info", "User account enabled"),
    "4724": ("warning", "Password reset attempted"),
    "4728": ("warning", "Member added to security-enabled global group"),
    "4732": ("warning", "Member added to security-enabled local group"),
    "4740": ("warning", "User account locked out"),
    "1102": ("critical", "Audit log cleared"),
    "7045": ("warning", "New service installed"),
}


def _summarize(channel, rendered):
    eid = rendered["event_id"]
    sev, label = INTERESTING.get(eid, (rendered["level"], rendered["provider"] or channel))
    data = rendered["data"]
    bits = []
    for key in ("TargetUserName", "SubjectUserName", "IpAddress", "ServiceName", "ImagePath"):
        if data.get(key):
            bits.append(f"{key}={data[key]}")
    detail = " ".join(bits)
    message = f"[{channel}] EventID {eid}: {label}" + (f" ({detail})" if detail else "")
    return sev, message


def run(db, cfg):
    """One polling pass over all configured channels. Returns number of events ingested."""
    channels = cfg.get("channels", ["Security", "System", "Application"])
    total = 0
    if not wc.AVAILABLE:
        log.warning("pywin32 not available - windows_eventlog collector disabled")
        return 0

    for channel in channels:
        state_key = f"winevt:{channel}"
        bookmark = db.get_cursor(state_key)
        events, new_bookmark = wc.poll_channel(channel, bookmark)
        for rendered in events:
            sev, message = _summarize(channel, rendered)
            event = make_event(
                source="windows_eventlog",
                host=rendered["computer"] or HOSTNAME,
                event_type=f"eventid:{rendered['event_id']}",
                severity=sev,
                message=message,
                raw=rendered["raw"],
                extra={"channel": channel, "provider": rendered["provider"], "data": rendered["data"]},
                ts=rendered["time_created"],
            )
            db.insert_event(**event)
            total += 1
        if new_bookmark is not None:
            db.set_cursor(state_key, new_bookmark)
    return total
