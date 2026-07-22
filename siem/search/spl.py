"""A small Splunk-SPL-inspired search language for Zenith.

Supports a search stage followed by piped commands, e.g.:

    source=syslog severity=warning | stats count by host
    error OR failed NOT syslog | table ts,source,message
    * | timechart span=1h count by source
    event_type=eventid:4625 | top host limit=5
    src_ip=* | lookup known_hosts.csv src_ip OUTPUT hostname | table src_ip,hostname

This is intentionally a subset - no subsearches, no eval(), no joins across
indexes - but it covers real filtering + aggregation + charting needs for a
home lab.
"""
import json
import re
from collections import defaultdict
from datetime import datetime, timezone

from siem.search import lookups as lookups_mod

DEFAULT_COLUMNS = ["ts", "source", "host", "event_type", "severity", "message"]

KV_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_.]*)=("[^"]*"|\S+)')
SPAN_RE = re.compile(r"^(\d+)\s*(s|sec|m|min|h|hr|d)$", re.I)
SPAN_UNITS = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600, "d": 86400}

COMPARISON_OPS = ["!=", ">=", "<=", "=", ">", "<"]


class SearchError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Tokenizing / splitting
# ---------------------------------------------------------------------------
def split_pipeline(query):
    stages, buf, in_q, qc = [], [], False, None
    for ch in query:
        if in_q:
            buf.append(ch)
            if ch == qc:
                in_q = False
            continue
        if ch in ("'", '"'):
            in_q, qc = True, ch
            buf.append(ch)
            continue
        if ch == "|":
            stages.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    stages.append("".join(buf).strip())
    return [s for s in stages if s != ""]


def tokenize(text):
    tokens, buf, in_q, qc = [], [], False, None
    for ch in text:
        if in_q:
            buf.append(ch)
            if ch == qc:
                in_q = False
            continue
        if ch in ("'", '"'):
            in_q, qc = True, ch
            buf.append(ch)
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def strip_quotes(s):
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


# ---------------------------------------------------------------------------
# Field extraction (Splunk-style automatic field discovery)
# ---------------------------------------------------------------------------
def _flatten(prefix, obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else k
            _flatten(key, v, out)
    elif isinstance(obj, list):
        if obj and not isinstance(obj[0], (dict, list)):
            out[prefix] = ", ".join(str(x) for x in obj)
    else:
        if prefix and prefix not in out:
            out[prefix] = obj


def get_fields(event):
    fields = {
        "id": event.get("id"),
        "ts": event.get("ts"),
        "source": event.get("source"),
        "host": event.get("host"),
        "event_type": event.get("event_type"),
        "severity": event.get("severity"),
        "message": event.get("message"),
    }
    extra = event.get("extra")
    if extra:
        try:
            obj = json.loads(extra) if isinstance(extra, str) else extra
        except (ValueError, TypeError):
            obj = None
        if isinstance(obj, dict):
            # Collectors nest per-event fields under "data" (Windows EventData /
            # Sysmon fields) - promote those to top level so users can search
            # TargetUserName=... instead of needing to know our internal shape.
            data_wrapper = obj.pop("data", None)
            _flatten("", obj, fields)
            if isinstance(data_wrapper, dict):
                _flatten("", data_wrapper, fields)

    text = f"{event.get('message') or ''} {event.get('raw') or ''}"
    for m in KV_RE.finditer(text):
        k, v = m.group(1), strip_quotes(m.group(2))
        fields.setdefault(k, v)
    return fields


# ---------------------------------------------------------------------------
# Search-stage predicate parsing & matching
# ---------------------------------------------------------------------------
def _parse_predicate(token):
    negate = False
    if token.upper() == "NOT":
        return {"kind": "not_marker"}
    for op in COMPARISON_OPS:
        idx = token.find(op)
        if idx > 0:
            field = token[:idx]
            value = strip_quotes(token[idx + len(op):])
            if re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", field):
                return {"kind": "field", "field": field, "op": op, "value": value, "negate": negate}
    return {"kind": "text", "value": strip_quotes(token), "negate": negate}


def parse_search_predicates(tokens):
    """Returns OR-of-AND-groups: [[predicate, ...], [predicate, ...], ...]."""
    groups, current = [], []
    pending_negate = False
    for tok in tokens:
        if tok.upper() == "OR":
            if current:
                groups.append(current)
            current = []
            continue
        if tok.upper() == "AND":
            continue
        if tok.upper() == "NOT":
            pending_negate = True
            continue
        pred = _parse_predicate(tok)
        if pred["kind"] == "not_marker":
            pending_negate = True
            continue
        if pending_negate:
            pred["negate"] = True
            pending_negate = False
        current.append(pred)
    if current:
        groups.append(current)
    return groups


def _to_float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _wildcard_match(value, pattern):
    if "*" in pattern:
        regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
        return re.match(regex, value, re.I) is not None
    return value.lower() == pattern.lower()


def _predicate_matches(fields, pred):
    if pred["kind"] == "text":
        haystack = " ".join(str(v) for v in fields.values() if v is not None)
        hit = pred["value"].lower() in haystack.lower()
    else:
        actual = fields.get(pred["field"])
        op, value = pred["op"], pred["value"]
        if op == "=":
            hit = actual is not None and _wildcard_match(str(actual), value)
        elif op == "!=":
            hit = actual is None or not _wildcard_match(str(actual), value)
        else:
            a_num, v_num = _to_float(actual), _to_float(value)
            if a_num is None or v_num is None:
                hit = False
            elif op == ">":
                hit = a_num > v_num
            elif op == ">=":
                hit = a_num >= v_num
            elif op == "<":
                hit = a_num < v_num
            elif op == "<=":
                hit = a_num <= v_num
            else:
                hit = False
    return (not hit) if pred.get("negate") else hit


def match_groups(fields, groups):
    if not groups:
        return True
    return any(all(_predicate_matches(fields, p) for p in group) for group in groups)


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------
def parse_ts(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_span_seconds(text, default=3600):
    if not text:
        return default
    m = SPAN_RE.match(text.strip())
    if not m:
        return default
    n, unit = m.groups()
    return int(n) * SPAN_UNITS[unit.lower()]


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------
AGG_RE = re.compile(
    r"^(count|sum|avg|min|max|dc)\s*(?:\(\s*([A-Za-z0-9_.]+)\s*\))?\s*(?:as\s+([A-Za-z0-9_.]+))?$",
    re.I,
)


def parse_agg_specs(text):
    specs = []
    for part in [p.strip() for p in text.split(",") if p.strip()]:
        m = AGG_RE.match(part)
        if not m:
            raise SearchError(f"could not parse aggregate: '{part}'")
        func, field, alias = m.group(1).lower(), m.group(2), m.group(3)
        default_alias = func if field is None else f"{func}({field})"
        specs.append({"func": func, "field": field, "alias": alias or default_alias})
    return specs


def compute_agg(spec, rows):
    func, field = spec["func"], spec["field"]
    if func == "count":
        if field is None:
            return len(rows)
        return sum(1 for r in rows if r.get(field) not in (None, ""))
    values = [r.get(field) for r in rows if r.get(field) not in (None, "")]
    if func == "dc":
        return len({str(v) for v in values})
    nums = [n for n in (_to_float(v) for v in values) if n is not None]
    if not nums:
        return None
    if func == "sum":
        return sum(nums)
    if func == "avg":
        return round(sum(nums) / len(nums), 3)
    if func == "min":
        return min(nums)
    if func == "max":
        return max(nums)
    return None


def split_by_clause(text):
    parts = re.split(r"\bby\b", text, maxsplit=1, flags=re.I)
    agg_text = parts[0].strip()
    by_text = parts[1].strip() if len(parts) > 1 else None
    by_fields = [f.strip() for f in by_text.split(",")] if by_text else []
    return agg_text, by_fields


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def cmd_stats(arg_text, result):
    agg_text, by_fields = split_by_clause(arg_text)
    specs = parse_agg_specs(agg_text or "count")

    groups = defaultdict(list)
    for row in result["rows"]:
        key = tuple(row.get(f) for f in by_fields)
        groups[key].append(row)

    out_rows = []
    for key, rows in groups.items():
        out = dict(zip(by_fields, key))
        for spec in specs:
            out[spec["alias"]] = compute_agg(spec, rows)
        out_rows.append(out)

    columns = by_fields + [s["alias"] for s in specs]
    return {"rows": out_rows, "columns": columns, "chart": None}


def cmd_timechart(arg_text, result):
    span_m = re.search(r"\bspan\s*=\s*(\S+)", arg_text, re.I)
    span_seconds = parse_span_seconds(span_m.group(1) if span_m else None)
    rest = re.sub(r"\bspan\s*=\s*\S+", "", arg_text, flags=re.I).strip()

    agg_text, by_fields = split_by_clause(rest or "count")
    specs = parse_agg_specs(agg_text or "count")
    by_field = by_fields[0] if by_fields else None

    rows = [r for r in result["rows"] if parse_ts(r.get("ts")) is not None]
    if not rows:
        return {"rows": [], "columns": ["_time"], "chart": {"kind": "line", "x": [], "series": {}}}

    epochs = [parse_ts(r["ts"]).timestamp() for r in rows]
    min_bucket = int(min(epochs) // span_seconds) * span_seconds
    max_bucket = int(max(epochs) // span_seconds) * span_seconds
    buckets = list(range(min_bucket, max_bucket + span_seconds, span_seconds))

    spec = specs[0]
    grouped = defaultdict(list)
    for r in rows:
        epoch = parse_ts(r["ts"]).timestamp()
        bucket = int(epoch // span_seconds) * span_seconds
        series_val = str(r.get(by_field)) if by_field else spec["alias"]
        grouped[(bucket, series_val)].append(r)

    if by_field:
        series_keys = sorted({k[1] for k in grouped.keys()})
    else:
        series_keys = [spec["alias"]]

    out_rows = []
    series_data = {sk: [] for sk in series_keys}
    x_labels = []
    for b in buckets:
        iso = datetime.fromtimestamp(b, tz=timezone.utc).isoformat(timespec="seconds")
        x_labels.append(iso)
        row_out = {"_time": iso}
        for sk in series_keys:
            grp = grouped.get((b, sk), [])
            val = compute_agg(spec, grp) if grp else 0
            val = val if val is not None else 0
            row_out[sk] = val
            series_data[sk].append(val)
        out_rows.append(row_out)

    return {
        "rows": out_rows,
        "columns": ["_time"] + series_keys,
        "chart": {"kind": "line", "x": x_labels, "series": series_data},
    }


def cmd_sort(arg_text, result):
    keys = [k.strip() for k in arg_text.split(",") if k.strip()]
    rows = list(result["rows"])
    for key in reversed(keys):
        desc = key.startswith("-")
        field = key.lstrip("+-")

        def sort_key(r, field=field):
            v = r.get(field)
            n = _to_float(v)
            return (0, n) if n is not None else (1, str(v) if v is not None else "")

        rows.sort(key=sort_key, reverse=desc)
    return {**result, "rows": rows}


def cmd_head(arg_text, result):
    n = int(arg_text.strip()) if arg_text.strip().isdigit() else 10
    return {**result, "rows": result["rows"][:n]}


def cmd_tail(arg_text, result):
    n = int(arg_text.strip()) if arg_text.strip().isdigit() else 10
    return {**result, "rows": result["rows"][-n:]}


def cmd_table(arg_text, result):
    fields = [f.strip() for f in re.split(r"[,\s]+", arg_text.strip()) if f.strip()]
    rows = [{f: r.get(f) for f in fields} for r in result["rows"]]
    return {"rows": rows, "columns": fields, "chart": None}


def cmd_where(arg_text, result):
    tokens = tokenize(arg_text)
    groups = parse_search_predicates(tokens)
    rows = [r for r in result["rows"] if match_groups(r, groups)]
    return {**result, "rows": rows}


def cmd_rename(arg_text, result):
    pairs = []
    for part in arg_text.split(","):
        m = re.match(r"^\s*([A-Za-z0-9_.]+)\s+as\s+([A-Za-z0-9_.]+)\s*$", part, re.I)
        if m:
            pairs.append((m.group(1), m.group(2)))
    rows = []
    for r in result["rows"]:
        new_row = dict(r)
        for old, new in pairs:
            if old in new_row:
                new_row[new] = new_row.pop(old)
        rows.append(new_row)
    columns = result.get("columns")
    if columns:
        rename_map = dict(pairs)
        columns = [rename_map.get(c, c) for c in columns]
    return {**result, "rows": rows, "columns": columns}


def cmd_dedup(arg_text, result):
    fields = [f.strip() for f in arg_text.split(",") if f.strip()]
    seen = set()
    rows = []
    for r in result["rows"]:
        key = tuple(r.get(f) for f in fields) if fields else tuple(r.items())
        if key not in seen:
            seen.add(key)
            rows.append(r)
    return {**result, "rows": rows}


def cmd_top(arg_text, result):
    limit_m = re.search(r"\blimit\s*=\s*(\d+)", arg_text, re.I)
    limit = int(limit_m.group(1)) if limit_m else 10
    rest = re.sub(r"\blimit\s*=\s*\d+", "", arg_text, flags=re.I).strip()
    by_fields = [f.strip() for f in rest.split(",") if f.strip()]
    if not by_fields:
        raise SearchError("top requires at least one field")

    stats_result = cmd_stats(f"count by {', '.join(by_fields)}", result)
    sorted_result = cmd_sort("-count", stats_result)
    return cmd_head(str(limit), sorted_result)


def cmd_lookup(arg_text, result, app_dir):
    """lookup <table.csv> <event_field> [AS <csv_key_column>] [OUTPUT f1,f2,...]

    If the CSV's key column has the same name as the event field, `AS` can be
    omitted (e.g. `lookup known_hosts.csv ip OUTPUT hostname`); otherwise map
    the event-side field name to the CSV's column name with AS
    (e.g. `lookup known_hosts.csv host AS ip OUTPUT hostname`).
    """
    tokens = tokenize(arg_text)
    if len(tokens) < 2:
        raise SearchError("usage: lookup <table.csv> <field> [AS <csv_column>] [OUTPUT field1,field2,...]")
    table_name, event_field = tokens[0], tokens[1]
    idx = 2
    csv_key_field = event_field
    if len(tokens) > idx and tokens[idx].upper() == "AS":
        csv_key_field = tokens[idx + 1]
        idx += 2
    output_fields = None
    if len(tokens) > idx and tokens[idx].upper() == "OUTPUT":
        output_fields = [f.strip() for f in " ".join(tokens[idx + 1:]).split(",") if f.strip()]

    table = lookups_mod.load_table(app_dir, table_name, csv_key_field)
    rows = []
    for r in result["rows"]:
        new_row = dict(r)
        key = str(r.get(event_field, "")).strip().lower()
        match = table.get(key)
        if match:
            fields_to_add = output_fields or [k for k in match.keys() if k != csv_key_field]
            for f in fields_to_add:
                if f in match:
                    new_row[f] = match[f]
        rows.append(new_row)
    columns = result.get("columns")
    return {**result, "rows": rows, "columns": columns}


COMMANDS = {
    "stats": cmd_stats,
    "timechart": cmd_timechart,
    "sort": cmd_sort,
    "head": cmd_head,
    "tail": cmd_tail,
    "table": cmd_table,
    "where": cmd_where,
    "rename": cmd_rename,
    "dedup": cmd_dedup,
    "top": cmd_top,
}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def run_query(db, query_string, app_dir=None, event_limit=10000):
    query_string = (query_string or "*").strip() or "*"
    stages = split_pipeline(query_string)
    if not stages:
        stages = ["*"]

    first_tokens = tokenize(stages[0])
    if first_tokens and first_tokens[0].lower() == "search":
        first_tokens = first_tokens[1:]
    if first_tokens == ["*"]:
        first_tokens = []
    groups = parse_search_predicates(first_tokens)

    raw_events = db.recent_events(limit=event_limit)
    raw_events.reverse()  # chronological order

    rows = []
    for e in raw_events:
        fields = get_fields(e)
        if match_groups(fields, groups):
            rows.append(fields)

    result = {"rows": rows, "columns": None, "chart": None}

    for stage in stages[1:]:
        m = re.match(r"^(\w+)\s*(.*)$", stage, re.S)
        if not m:
            continue
        cmd, arg_text = m.group(1).lower(), m.group(2).strip()
        if cmd == "lookup":
            result = cmd_lookup(arg_text, result, app_dir)
        elif cmd in COMMANDS:
            result = COMMANDS[cmd](arg_text, result)
        else:
            raise SearchError(f"unknown command: '{cmd}'")

    if result["columns"] is None:
        result["columns"] = DEFAULT_COLUMNS
        # newest first for the plain "no pipeline" search view
        result["rows"] = list(reversed(result["rows"]))

    return result
