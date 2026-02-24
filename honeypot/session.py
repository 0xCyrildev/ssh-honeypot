"""
Session tracking for individual attacker connections.
"""

from datetime import datetime, timezone
from typing import Optional


class HoneypotSession:
    """Tracks all activity for a single attacker session."""

    def __init__(self, client_ip: str):
        self.client_ip = client_ip
        self.start_time = datetime.now(timezone.utc)
        self.end_time: Optional[datetime] = None
        self.credentials: list[dict] = []
        self.commands: list[dict] = []

    def log_credential(self, username: str, password: str):
        self.credentials.append({
            "username": username,
            "password": password,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

    def log_command(self, command: str):
        self.commands.append({
            "command": command,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

    def end_session(self):
        self.end_time = datetime.now(timezone.utc)

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.end_time:
            return (self.end_time - self.start_time).total_seconds()
        return None

    def to_dict(self) -> dict:
        return {
            "client_ip": self.client_ip,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration_seconds": self.duration_seconds,
            "credentials": self.credentials,
            "commands": self.commands,
            "credential_count": len(self.credentials),
            "command_count": len(self.commands),
        }