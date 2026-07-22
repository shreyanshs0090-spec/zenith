"""Detection engine: periodically runs enabled rules over newly ingested events."""
import logging

from siem.rules.builtin import RULES

log = logging.getLogger("siem.rules.engine")

ENGINE_CURSOR_KEY = "rule_engine:last_event_id"


def run_once(db, rules_cfg):
    last_id_str = db.get_cursor(ENGINE_CURSOR_KEY)
    last_id = int(last_id_str) if last_id_str else 0

    new_events = db.events_since(last_id, limit=5000)
    max_id = new_events[-1]["id"] if new_events else last_id

    for rule_name, rule_fn in RULES.items():
        cfg = rules_cfg.get(rule_name, {})
        if not cfg.get("enabled", True):
            continue
        try:
            rule_fn(db, cfg, new_events)
        except Exception as e:
            log.exception("rule %s raised an error: %s", rule_name, e)

    if max_id != last_id:
        db.set_cursor(ENGINE_CURSOR_KEY, str(max_id))

    return len(new_events)
