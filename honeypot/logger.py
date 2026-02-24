"""
Structured JSON logger for all honeypot activity.
Writes one JSON object per line (NDJSON format) for easy parsing.
"""

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
import config
from honeypot.session import HoneypotSession


def _enrich_ip(ip: str) -> dict:
    """Fetch GeoIP and ASN info for an attacker IP."""
    try:
        import requests
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=country,regionName,city,isp,org,as", timeout=3)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return {}


class SessionLogger:
    """Thread-safe logger that writes structured JSON to a log file."""

    def __init__(self):
        self._lock = threading.Lock()
        log_path = Path(config.LOG_FILE)
        log_path.parent.mkdir(parents=True, exist_ok=True)

    def _write(self, record: dict):
        record["logged_at"] = datetime.now(timezone.utc).isoformat()
        with self._lock:
            with open(config.LOG_FILE, "a") as f:
                f.write(json.dumps(record) + "\n")

    def log_auth_attempt(self, ip: str, username: str, password: str):
        record = {
            "event": "auth_attempt",
            "ip": ip,
            "username": username,
            "password": password,
            "geo": _enrich_ip(ip),
        }
        self._write(record)
        print(f"  [AUTH] {ip} → {username}:{password}")

    def log_command(self, ip: str, command: str):
        record = {
            "event": "command",
            "ip": ip,
            "command": command,
        }
        self._write(record)
        print(f"  [CMD]  {ip} → {command}")

    def log_session_end(self, session: HoneypotSession):
        record = {
            "event": "session_end",
            **session.to_dict(),
            "geo": _enrich_ip(session.client_ip),
        }
        self._write(record)
        print(f"  [END]  {session.client_ip} | {session.duration_seconds:.1f}s | "
              f"{session.credential_count} creds | {session.command_count} cmds")