"""Syslog collector - listens on UDP/TCP for RFC3164 and RFC5424 style messages.

Point your router, firewall (e.g. pfSense/OPNsense), NAS, or any *nix box's
rsyslog/syslog-ng at this host on the configured port to forward logs here.
"""
import logging
import re
import socket
import threading
from datetime import datetime, timezone

from siem.normalize import make_event

log = logging.getLogger("siem.collectors.syslog")

FACILITY_SEVERITY_RE = re.compile(r"^<(\d+)>")
# RFC5424: <PRI>VERSION TIMESTAMP HOST APP PROCID MSGID STRUCTURED-DATA MSG
RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<ver>\d+)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s+(?P<rest>.*)$"
)
# RFC3164: <PRI>Mon dd hh:mm:ss host tag: msg
RFC3164_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<tag>[^:\[]+)\[?\d*\]?:?\s*(?P<msg>.*)$"
)

SEVERITY_NAMES = ["emerg", "alert", "critical", "error", "warning", "notice", "info", "debug"]
SEVERITY_MAP = {
    "emerg": "critical", "alert": "critical", "critical": "critical",
    "error": "error", "warning": "warning", "notice": "info",
    "info": "info", "debug": "info",
}


def parse_syslog_line(raw, source_addr):
    raw = raw.strip()
    if not raw:
        return None

    pri = 13  # default: user.notice
    m = FACILITY_SEVERITY_RE.match(raw)
    if m:
        pri = int(m.group(1))
    severity_num = pri & 0x07
    facility_num = pri >> 3
    severity_name = SEVERITY_NAMES[severity_num] if severity_num < len(SEVERITY_NAMES) else "info"

    m5424 = RFC5424_RE.match(raw)
    if m5424:
        host = m5424.group("host")
        app = m5424.group("app")
        msg = m5424.group("rest")
        return {
            "host": host if host != "-" else source_addr,
            "tag": app if app != "-" else None,
            "message": msg,
            "severity": SEVERITY_MAP.get(severity_name, "info"),
            "facility": facility_num,
        }

    m3164 = RFC3164_RE.match(raw)
    if m3164:
        host = m3164.group("host")
        tag = m3164.group("tag").strip()
        msg = m3164.group("msg")
        return {
            "host": host,
            "tag": tag,
            "message": msg,
            "severity": SEVERITY_MAP.get(severity_name, "info"),
            "facility": facility_num,
        }

    # Fallback: no recognizable header, just store the raw line
    return {
        "host": source_addr,
        "tag": None,
        "message": raw,
        "severity": SEVERITY_MAP.get(severity_name, "info"),
        "facility": facility_num,
    }


def _handle_line(db, raw, addr):
    parsed = parse_syslog_line(raw, addr)
    if not parsed:
        return
    event = make_event(
        source="syslog",
        host=parsed["host"],
        event_type=f"syslog:{parsed['tag'] or 'unknown'}",
        severity=parsed["severity"],
        message=parsed["message"],
        raw=raw,
        extra={"tag": parsed["tag"], "facility": parsed["facility"], "src_addr": addr},
    )
    db.insert_event(**event)


def _udp_server(db, host, port, stop_event):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(1.0)
    log.info("syslog UDP listening on %s:%s", host, port)
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            _handle_line(db, data.decode("utf-8", errors="replace"), addr[0])
        except Exception as e:
            log.warning("failed to process UDP syslog line: %s", e)
    sock.close()


def _tcp_client(db, conn, addr):
    buf = b""
    conn.settimeout(60)
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.strip():
                    _handle_line(db, line.decode("utf-8", errors="replace"), addr[0])
    except (socket.timeout, ConnectionResetError):
        pass
    finally:
        conn.close()


def _tcp_server(db, host, port, stop_event):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(20)
    sock.settimeout(1.0)
    log.info("syslog TCP listening on %s:%s", host, port)
    while not stop_event.is_set():
        try:
            conn, addr = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        t = threading.Thread(target=_tcp_client, args=(db, conn, addr), daemon=True)
        t.start()
    sock.close()


def start(db, cfg, stop_event):
    """Starts UDP and TCP syslog listeners in background threads. Returns thread list."""
    threads = []
    host = cfg.get("bind_host", "0.0.0.0")
    udp_port = cfg.get("udp_port", 5514)
    tcp_port = cfg.get("tcp_port", 5514)

    t_udp = threading.Thread(target=_udp_server, args=(db, host, udp_port, stop_event), daemon=True)
    t_udp.start()
    threads.append(t_udp)

    t_tcp = threading.Thread(target=_tcp_server, args=(db, host, tcp_port, stop_event), daemon=True)
    t_tcp.start()
    threads.append(t_tcp)

    return threads
