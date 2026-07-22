"""SQLite storage layer for the home SIEM."""
import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    source TEXT NOT NULL,
    host TEXT,
    event_type TEXT,
    severity TEXT,
    message TEXT,
    raw TEXT,
    extra TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT,
    title TEXT,
    description TEXT,
    event_ids TEXT,
    acknowledged INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS collector_state (
    name TEXT PRIMARY KEY,
    last_seen TEXT,
    cursor TEXT
);

CREATE TABLE IF NOT EXISTS saved_searches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    query TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_defs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    query TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 300,
    trigger_count INTEGER NOT NULL DEFAULT 1,
    severity TEXT NOT NULL DEFAULT 'warning',
    description TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dashboard_panels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    query TEXT NOT NULL,
    chart_type TEXT NOT NULL DEFAULT 'bar',
    position INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""

_lock = threading.Lock()


class Database:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._local = threading.local()
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def conn(self):
        if not hasattr(self._local, "conn"):
            self._local.conn = self._connect()
        return self._local.conn

    def insert_event(self, ts, source, host, event_type, severity, message, raw, extra=None):
        with _lock:
            c = self.conn()
            cur = c.execute(
                "INSERT INTO events (ts, source, host, event_type, severity, message, raw, extra) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ts, source, host, event_type, severity, message, raw,
                 json.dumps(extra) if extra is not None else None),
            )
            c.commit()
            return cur.lastrowid

    def insert_alert(self, ts, rule, severity, title, description, event_ids=None):
        with _lock:
            c = self.conn()
            cur = c.execute(
                "INSERT INTO alerts (ts, rule, severity, title, description, event_ids) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (ts, rule, severity, title, description,
                 json.dumps(event_ids) if event_ids is not None else None),
            )
            c.commit()
            return cur.lastrowid

    def recent_events(self, limit=200, source=None, event_type=None, q=None):
        query = "SELECT * FROM events WHERE 1=1"
        params = []
        if source:
            query += " AND source = ?"
            params.append(source)
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        if q:
            query += " AND (message LIKE ? OR raw LIKE ?)"
            params.extend([f"%{q}%", f"%{q}%"])
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with _lock:
            rows = self.conn().execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def events_since(self, since_id, limit=5000):
        with _lock:
            rows = self.conn().execute(
                "SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT ?",
                (since_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def max_event_id(self):
        with _lock:
            row = self.conn().execute("SELECT COALESCE(MAX(id), 0) AS m FROM events").fetchone()
        return row["m"]

    def recent_alerts(self, limit=200, acknowledged=None):
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if acknowledged is not None:
            query += " AND acknowledged = ?"
            params.append(1 if acknowledged else 0)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with _lock:
            rows = self.conn().execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def acknowledge_alert(self, alert_id):
        with _lock:
            c = self.conn()
            c.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
            c.commit()

    def stats(self):
        with _lock:
            c = self.conn()
            total_events = c.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
            total_alerts = c.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"]
            open_alerts = c.execute("SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0").fetchone()["n"]
            by_source = c.execute(
                "SELECT source, COUNT(*) AS n FROM events GROUP BY source ORDER BY n DESC"
            ).fetchall()
            by_severity = c.execute(
                "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
            ).fetchall()
        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "by_source": [dict(r) for r in by_source],
            "by_severity": [dict(r) for r in by_severity],
        }

    def get_cursor(self, name):
        with _lock:
            row = self.conn().execute(
                "SELECT cursor FROM collector_state WHERE name = ?", (name,)
            ).fetchone()
        return row["cursor"] if row else None

    def set_cursor(self, name, cursor):
        with _lock:
            c = self.conn()
            c.execute(
                "INSERT INTO collector_state (name, cursor, last_seen) VALUES (?, ?, datetime('now')) "
                "ON CONFLICT(name) DO UPDATE SET cursor = excluded.cursor, last_seen = excluded.last_seen",
                (name, cursor),
            )
            c.commit()

    def source_last_seen(self):
        with _lock:
            rows = self.conn().execute(
                "SELECT source, MAX(ts) AS last_ts FROM events GROUP BY source"
            ).fetchall()
        return [dict(r) for r in rows]

    # -- saved searches ----------------------------------------------------
    def create_saved_search(self, name, query):
        with _lock:
            c = self.conn()
            cur = c.execute(
                "INSERT INTO saved_searches (name, query, created_at) VALUES (?, ?, datetime('now'))",
                (name, query),
            )
            c.commit()
            return cur.lastrowid

    def list_saved_searches(self):
        with _lock:
            rows = self.conn().execute("SELECT * FROM saved_searches ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def get_saved_search(self, search_id):
        with _lock:
            row = self.conn().execute("SELECT * FROM saved_searches WHERE id = ?", (search_id,)).fetchone()
        return dict(row) if row else None

    def delete_saved_search(self, search_id):
        with _lock:
            c = self.conn()
            c.execute("DELETE FROM saved_searches WHERE id = ?", (search_id,))
            c.commit()

    # -- scheduled alert definitions ----------------------------------------
    def create_alert_def(self, name, query, interval_seconds, trigger_count, severity, description):
        with _lock:
            c = self.conn()
            cur = c.execute(
                "INSERT INTO alert_defs (name, query, interval_seconds, trigger_count, severity, "
                "description, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'))",
                (name, query, interval_seconds, trigger_count, severity, description),
            )
            c.commit()
            return cur.lastrowid

    def list_alert_defs(self):
        with _lock:
            rows = self.conn().execute("SELECT * FROM alert_defs ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def get_alert_def(self, alert_def_id):
        with _lock:
            row = self.conn().execute("SELECT * FROM alert_defs WHERE id = ?", (alert_def_id,)).fetchone()
        return dict(row) if row else None

    def set_alert_def_enabled(self, alert_def_id, enabled):
        with _lock:
            c = self.conn()
            c.execute("UPDATE alert_defs SET enabled = ? WHERE id = ?", (1 if enabled else 0, alert_def_id))
            c.commit()

    def set_alert_def_last_run(self, alert_def_id, ts):
        with _lock:
            c = self.conn()
            c.execute("UPDATE alert_defs SET last_run = ? WHERE id = ?", (ts, alert_def_id))
            c.commit()

    def delete_alert_def(self, alert_def_id):
        with _lock:
            c = self.conn()
            c.execute("DELETE FROM alert_defs WHERE id = ?", (alert_def_id,))
            c.commit()

    # -- dashboard panels ----------------------------------------------------
    def create_dashboard_panel(self, title, query, chart_type, position=0):
        with _lock:
            c = self.conn()
            cur = c.execute(
                "INSERT INTO dashboard_panels (title, query, chart_type, position, created_at) "
                "VALUES (?, ?, ?, ?, datetime('now'))",
                (title, query, chart_type, position),
            )
            c.commit()
            return cur.lastrowid

    def list_dashboard_panels(self):
        with _lock:
            rows = self.conn().execute(
                "SELECT * FROM dashboard_panels ORDER BY position ASC, id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_dashboard_panel(self, panel_id):
        with _lock:
            c = self.conn()
            c.execute("DELETE FROM dashboard_panels WHERE id = ?", (panel_id,))
            c.commit()
