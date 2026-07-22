"""Starter detection rules for the home SOC lab SIEM.

Each rule is a function `check(db, cfg, new_events) -> None` that may call
db.insert_alert(...) when it finds something interesting. Rules are free to
query the database directly (e.g. for sliding-window counts) rather than
relying solely on the batch of events just ingested.
"""
import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

log = logging.getLogger("siem.rules")

COOLDOWN_MINUTES = 10  # avoid re-alerting on the same condition too often


def _now():
    return datetime.now(timezone.utc)


def _parse_ts(ts):
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return _now()


def _cooldown_ok(db, rule, key):
    state_key = f"rulecooldown:{rule}:{key}"
    last = db.get_cursor(state_key)
    if last:
        last_dt = _parse_ts(last)
        if _now() - last_dt < timedelta(minutes=COOLDOWN_MINUTES):
            return False
    db.set_cursor(state_key, _now().isoformat(timespec="seconds"))
    return True


# ---------------------------------------------------------------------------
# 1. Brute-force logon detection
# ---------------------------------------------------------------------------
FAILED_LOGIN_PATTERNS = [
    re.compile(r"failed password", re.I),
    re.compile(r"authentication failure", re.I),
    re.compile(r"invalid user", re.I),
]


def brute_force_logon(db, cfg, new_events):
    threshold = cfg.get("threshold", 5)
    window_seconds = cfg.get("window_seconds", 120)
    since = (_now() - timedelta(seconds=window_seconds)).isoformat(timespec="seconds")

    candidates = defaultdict(int)  # key -> count
    sample_ids = defaultdict(list)

    for e in new_events:
        is_failed_win = e["event_type"] == "eventid:4625"
        is_failed_syslog = e["source"] == "syslog" and any(p.search(e["message"] or "") for p in FAILED_LOGIN_PATTERNS)
        if not (is_failed_win or is_failed_syslog):
            continue
        key = e.get("host") or "unknown"
        candidates[key] += 1
        sample_ids[key].append(e["id"])

    for key, batch_count in candidates.items():
        rows = db.recent_events(limit=500, source=None)
        total = 0
        ids = []
        for r in rows:
            if r["ts"] < since:
                break
            is_failed_win = r["event_type"] == "eventid:4625"
            is_failed_syslog = r["source"] == "syslog" and any(p.search(r["message"] or "") for p in FAILED_LOGIN_PATTERNS)
            if (is_failed_win or is_failed_syslog) and (r.get("host") or "unknown") == key:
                total += 1
                ids.append(r["id"])
        if total >= threshold and _cooldown_ok(db, "brute_force_logon", key):
            db.insert_alert(
                ts=_now().isoformat(timespec="seconds"),
                rule="brute_force_logon",
                severity="warning",
                title=f"Possible brute-force logon against {key}",
                description=f"{total} failed logon attempts from/against '{key}' within {window_seconds}s "
                            f"(threshold {threshold}).",
                event_ids=ids[:50],
            )


# ---------------------------------------------------------------------------
# 2. New admin / privileged account activity
# ---------------------------------------------------------------------------
ADMIN_EVENT_IDS = {
    "eventid:4720": "User account created",
    "eventid:4732": "Member added to a local security group (possibly Administrators)",
    "eventid:4728": "Member added to a global security group",
    "eventid:4756": "Member added to a universal security group",
}


def new_admin_account(db, cfg, new_events):
    for e in new_events:
        label = ADMIN_EVENT_IDS.get(e["event_type"])
        if not label:
            continue
        key = f"{e['event_type']}:{e['id']}"
        if _cooldown_ok(db, "new_admin_account", key):
            db.insert_alert(
                ts=_now().isoformat(timespec="seconds"),
                rule="new_admin_account",
                severity="warning",
                title=label,
                description=e["message"],
                event_ids=[e["id"]],
            )


# ---------------------------------------------------------------------------
# 3. Suspicious process execution (Sysmon EID 1 / Security 4688)
# ---------------------------------------------------------------------------
SUSPICIOUS_CMDLINE_PATTERNS = [
    re.compile(r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I),
    re.compile(r"-nop\b.*-w(indowstyle)?\s+hidden", re.I),
    re.compile(r"certutil.*-decode", re.I),
    re.compile(r"certutil.*-urlcache", re.I),
    re.compile(r"mshta\s+https?://", re.I),
    re.compile(r"regsvr32\s+/i:https?://", re.I),
    re.compile(r"rundll32.*https?://", re.I),
    re.compile(r"bitsadmin\s+/transfer", re.I),
    re.compile(r"iex\s*\(.*downloadstring", re.I),
    re.compile(r"invoke-expression", re.I),
    re.compile(r"invoke-webrequest.*-outfile", re.I),
    re.compile(r"vssadmin\s+delete\s+shadows", re.I),
    re.compile(r"wevtutil\s+cl\b", re.I),
]


def suspicious_process(db, cfg, new_events):
    for e in new_events:
        if e["source"] not in ("sysmon",) and e["event_type"] != "eventid:4688":
            continue
        message = e["message"] or ""
        raw = e["raw"] or ""
        haystack = f"{message}\n{raw}"
        for pattern in SUSPICIOUS_CMDLINE_PATTERNS:
            if pattern.search(haystack):
                key = f"{e['id']}"
                if _cooldown_ok(db, "suspicious_process", key):
                    db.insert_alert(
                        ts=_now().isoformat(timespec="seconds"),
                        rule="suspicious_process",
                        severity="critical",
                        title="Suspicious process / command line detected",
                        description=f"Matched pattern '{pattern.pattern}' in event: {message[:300]}",
                        event_ids=[e["id"]],
                    )
                break


# ---------------------------------------------------------------------------
# 4. Port scan detection (heuristic over syslog / firewall-style messages)
# ---------------------------------------------------------------------------
PORT_RE = re.compile(r"\b(?:dpt|dst_port|port)[=: ](\d{1,5})\b", re.I)
SRC_IP_RE = re.compile(r"\b(?:src|source|from)[=: ]?(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _extract_src_and_port(event):
    text = f"{event.get('message') or ''} {event.get('raw') or ''}"
    port_m = PORT_RE.search(text)
    if not port_m:
        return None, None
    src_m = SRC_IP_RE.search(text)
    src = src_m.group(1) if src_m else None
    if not src:
        ip_m = IP_RE.search(text)
        src = ip_m.group(1) if ip_m else event.get("host")
    return src, port_m.group(1)


def port_scan(db, cfg, new_events):
    threshold = cfg.get("distinct_ports_threshold", 15)
    window_seconds = cfg.get("window_seconds", 60)
    since = (_now() - timedelta(seconds=window_seconds)).isoformat(timespec="seconds")

    touched_srcs = set()
    for e in new_events:
        if e["source"] != "syslog":
            continue
        src, port = _extract_src_and_port(e)
        if src and port:
            touched_srcs.add(src)

    if not touched_srcs:
        return

    rows = [r for r in db.recent_events(limit=2000, source="syslog") if r["ts"] >= since]
    ports_by_src = defaultdict(set)
    ids_by_src = defaultdict(list)
    for r in rows:
        src, port = _extract_src_and_port(r)
        if src and port:
            ports_by_src[src].add(port)
            ids_by_src[src].append(r["id"])

    for src in touched_srcs:
        distinct = len(ports_by_src.get(src, set()))
        if distinct >= threshold and _cooldown_ok(db, "port_scan", src):
            db.insert_alert(
                ts=_now().isoformat(timespec="seconds"),
                rule="port_scan",
                severity="warning",
                title=f"Possible port scan from {src}",
                description=f"{src} touched {distinct} distinct ports within {window_seconds}s "
                            f"(threshold {threshold}).",
                event_ids=ids_by_src[src][:50],
            )


# ---------------------------------------------------------------------------
# 5. Log source went silent (heartbeat / dead collector detection)
# ---------------------------------------------------------------------------
def source_silent(db, cfg, new_events):
    silence_minutes = cfg.get("silence_minutes", 15)
    cutoff = _now() - timedelta(minutes=silence_minutes)

    for row in db.source_last_seen():
        source = row["source"]
        last_ts = row["last_ts"]
        if not last_ts:
            continue
        if _parse_ts(last_ts) < cutoff and _cooldown_ok(db, "source_silent", source):
            db.insert_alert(
                ts=_now().isoformat(timespec="seconds"),
                rule="source_silent",
                severity="info",
                title=f"Log source '{source}' has gone quiet",
                description=f"No events from '{source}' since {last_ts} "
                            f"(threshold {silence_minutes} minutes). Check the collector / forwarder.",
                event_ids=[],
            )


RULES = {
    "brute_force_logon": brute_force_logon,
    "new_admin_account": new_admin_account,
    "suspicious_process": suspicious_process,
    "port_scan": port_scan,
    "source_silent": source_silent,
}
