"""Zenith - Home SOC Lab SIEM - entrypoint.

Starts:
  - background collector loop (windows event log, sysmon, file tail - polled)
  - background syslog listener (UDP + TCP, event-driven)
  - background detection rule engine loop
  - Flask web dashboard (background thread)
  - system tray icon (main thread) - Open Dashboard / Exit

Works both run from source (`python main.py`) and as a frozen PyInstaller
exe. When frozen, bundled read-only resources (templates/static/default
config) live under `sys._MEIPASS`, while user-editable/writable data
(config.yaml, data/, logs/) live next to the exe itself.
"""
import logging
import sys
import threading
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path

import yaml

from siem.db import Database
from siem.collectors import windows_eventlog, sysmon, file_tailer, syslog_listener
from siem.rules.engine import run_once as run_rules_once
from siem.rules import scheduled as scheduled_alerts
from siem.web.app import create_app

APP_NAME = "Zenith"

FROZEN = getattr(sys, "frozen", False)

# RESOURCE_DIR: bundled, read-only (templates/static/default config.yaml).
# APP_DIR: where the exe lives (or the repo root when run from source) -
# this is where config.yaml, data/, and logs/ actually live and persist.
if FROZEN:
    RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    APP_DIR = Path(sys.executable).resolve().parent
else:
    RESOURCE_DIR = Path(__file__).resolve().parent
    APP_DIR = RESOURCE_DIR


def ensure_user_config():
    dst = APP_DIR / "config.yaml"
    src = RESOURCE_DIR / "config.yaml"
    if not dst.exists() and src.exists() and src.resolve() != dst.resolve():
        dst.write_bytes(src.read_bytes())
    return dst


def ensure_user_lookups():
    dst_dir = APP_DIR / "lookups"
    src_dir = RESOURCE_DIR / "lookups"
    if dst_dir.resolve() == src_dir.resolve():
        return
    if not src_dir.exists():
        return
    dst_dir.mkdir(parents=True, exist_ok=True)
    for src_file in src_dir.glob("*.csv"):
        dst_file = dst_dir / src_file.name
        if not dst_file.exists():
            dst_file.write_bytes(src_file.read_bytes())


def setup_logging():
    logs_dir = APP_DIR / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    handlers = [RotatingFileHandler(logs_dir / "zenith.log", maxBytes=5_000_000,
                                     backupCount=3, encoding="utf-8")]
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        handlers=handlers,
    )


setup_logging()
log = logging.getLogger("zenith.main")


def load_config():
    config_path = ensure_user_config()
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def polling_loop(db, cfg, stop_event):
    collectors_cfg = cfg.get("collectors", {})
    rules_cfg = cfg.get("rules", {})

    weventlog_cfg = collectors_cfg.get("windows_eventlog", {})
    sysmon_cfg = collectors_cfg.get("sysmon", {})
    filetail_cfg = collectors_cfg.get("file_tail", {})

    poll_interval = min(
        weventlog_cfg.get("poll_interval_seconds", 5),
        sysmon_cfg.get("poll_interval_seconds", 5),
        filetail_cfg.get("poll_interval_seconds", 2),
    )
    poll_interval = max(poll_interval, 1)

    while not stop_event.is_set():
        try:
            if weventlog_cfg.get("enabled", True):
                windows_eventlog.run(db, weventlog_cfg)
            if sysmon_cfg.get("enabled", True):
                sysmon.run(db, sysmon_cfg)
            if filetail_cfg.get("enabled", True):
                file_tailer.run(db, filetail_cfg)

            run_rules_once(db, rules_cfg)
            scheduled_alerts.run_due(db, APP_DIR)
        except Exception:
            log.exception("error in polling loop")

        stop_event.wait(poll_interval)


def run_web(app, host, port):
    try:
        app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
    except Exception:
        log.exception("web server stopped unexpectedly")


def main():
    cfg = load_config()
    ensure_user_lookups()

    db_path = APP_DIR / cfg.get("database", {}).get("path", "data/siem.db")
    db = Database(str(db_path))

    stop_event = threading.Event()

    syslog_cfg = cfg.get("collectors", {}).get("syslog", {})
    if syslog_cfg.get("enabled", True):
        syslog_listener.start(db, syslog_cfg, stop_event)

    t_poll = threading.Thread(target=polling_loop, args=(db, cfg, stop_event), daemon=True)
    t_poll.start()

    web_cfg = cfg.get("web", {})
    host = web_cfg.get("host", "127.0.0.1")
    port = web_cfg.get("port", 5000)
    dashboard_url = f"http://{host}:{port}"

    app = create_app(
        db,
        app_dir=APP_DIR,
        template_folder=str(RESOURCE_DIR / "siem" / "web" / "templates"),
        static_folder=str(RESOURCE_DIR / "siem" / "web" / "static"),
    )
    t_web = threading.Thread(target=run_web, args=(app, host, port), daemon=True)
    t_web.start()

    log.info("%s dashboard: %s", APP_NAME, dashboard_url)

    # Give the web server a moment to bind, then pop the dashboard open.
    threading.Timer(1.2, lambda: webbrowser.open(dashboard_url)).start()

    try:
        from siem import tray
        tray.run(APP_NAME, dashboard_url, stop_event)
    except ImportError:
        log.warning("pystray/Pillow not available - running without a tray icon; Ctrl+C to quit")
        try:
            stop_event.wait()
        except KeyboardInterrupt:
            pass
    finally:
        stop_event.set()
        log.info("%s shutting down", APP_NAME)


if __name__ == "__main__":
    main()
