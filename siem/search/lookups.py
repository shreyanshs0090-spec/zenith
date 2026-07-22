"""CSV lookup tables (Splunk-style `| lookup` command support).

Any CSV file dropped in the `lookups/` directory (next to config.yaml) is
available by filename, e.g. `lookups/known_hosts.csv` -> `known_hosts.csv`.
"""
import csv
import logging
import time
from pathlib import Path

log = logging.getLogger("zenith.search.lookups")

_CACHE = {}  # name -> (mtime, {key_value: row_dict})
_CACHE_TTL = 5  # seconds - cheap enough to just re-stat, avoids stale edits


def _lookups_dir(app_dir):
    return Path(app_dir) / "lookups"


def load_table(app_dir, name, key_field):
    """Returns {key_value: row_dict} for the given CSV, keyed by `key_field`
    (case-insensitive lookups on the key values)."""
    path = _lookups_dir(app_dir) / name
    if not path.exists():
        return {}

    mtime = path.stat().st_mtime
    cached = _CACHE.get(name)
    if cached and cached[0] == mtime:
        return cached[1]

    table = {}
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or key_field not in reader.fieldnames:
            log.warning("lookup table %s has no column '%s' (columns: %s)",
                        name, key_field, reader.fieldnames)
            return {}
        for row in reader:
            key = (row.get(key_field) or "").strip().lower()
            if key:
                table[key] = row

    _CACHE[name] = (mtime, table)
    return table


def available_tables(app_dir):
    d = _lookups_dir(app_dir)
    if not d.exists():
        return []
    return sorted(p.name for p in d.glob("*.csv"))
