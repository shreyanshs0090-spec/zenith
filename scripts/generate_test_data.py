"""Generates synthetic log activity to sanity-check collectors and detection
rules in the home SIEM: appends to the sample file-tail sources and fires a
few UDP syslog packets simulating a brute-force login and a port scan.
"""
import json
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def append_auth_log():
    path = BASE_DIR / "logs" / "sample_auth.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"{now} sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51122 ssh2\n")
        f.write(f"{now} sshd[1234]: Accepted password for shrey from 192.168.1.20 port 51190 ssh2\n")
    print(f"appended to {path}")


def append_app_log():
    path = BASE_DIR / "logs" / "sample_app.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": now, "level": "info", "message": "sample app started", "host": "labbox"}) + "\n")
        f.write(json.dumps({"ts": now, "level": "error", "message": "sample app hiccup", "host": "labbox"}) + "\n")
    print(f"appended to {path}")


def send_syslog_bruteforce(host="127.0.0.1", port=5514, count=6):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(count):
        msg = f"<38>sshd[999]: Failed password for root from 198.51.100.23 port 4000{i} ssh2"
        sock.sendto(msg.encode(), (host, port))
        time.sleep(0.05)
    sock.close()
    print(f"sent {count} simulated failed-login syslog packets to {host}:{port}")


def send_syslog_portscan(host="127.0.0.1", port=5514, count=20):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(count):
        msg = f"<134>kernel: BLOCK IN src=198.51.100.99 dst=192.168.1.1 DPT={2000 + i} PROTO=TCP"
        sock.sendto(msg.encode(), (host, port))
        time.sleep(0.02)
    sock.close()
    print(f"sent {count} simulated port-scan syslog packets to {host}:{port}")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode in ("all", "files"):
        append_auth_log()
        append_app_log()
    if mode in ("all", "bruteforce"):
        send_syslog_bruteforce()
    if mode in ("all", "portscan"):
        send_syslog_portscan()
