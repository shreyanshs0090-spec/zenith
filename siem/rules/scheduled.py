"""Runs user-defined scheduled alerts (saved SPL queries on an interval,
firing a real alert when they match enough results) - Zenith's equivalent
of Splunk's saved-search-based alerting, generalizing the hardcoded rules
in builtin.py."""
import logging
from datetime import datetime, timezone

from siem.search import spl

log = logging.getLogger("zenith.rules.scheduled")


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_ts(ts):
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def run_due(db, app_dir):
    """Evaluate every enabled alert definition whose interval has elapsed."""
    now = datetime.now(timezone.utc)
    for defn in db.list_alert_defs():
        if not defn.get("enabled"):
            continue
        last_run = _parse_ts(defn.get("last_run"))
        interval = defn.get("interval_seconds") or 300
        if last_run and (now - last_run).total_seconds() < interval:
            continue
        _evaluate(db, app_dir, defn)


def _evaluate(db, app_dir, defn):
    try:
        result = spl.run_query(db, defn["query"], app_dir=app_dir)
        count = len(result["rows"])
        threshold = defn.get("trigger_count") or 1
        if count >= threshold:
            event_ids = [r.get("id") for r in result["rows"] if r.get("id") is not None][:50]
            db.insert_alert(
                ts=_now_iso(),
                rule=f"saved:{defn['name']}",
                severity=defn.get("severity") or "warning",
                title=f"Scheduled alert '{defn['name']}' matched {count} result(s)",
                description=f"Query: {defn['query']}",
                event_ids=event_ids,
            )
    except Exception:
        log.exception("scheduled alert '%s' failed to run", defn.get("name"))
    finally:
        db.set_alert_def_last_run(defn["id"], _now_iso())
