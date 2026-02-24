"""
Honeypot configuration — edit these values before running.
"""

# ── Server ──────────────────────────────────────────────
BIND_HOST = "0.0.0.0"
BIND_PORT = 2222          # Use 2222 locally; forward port 22 → 2222 in production
MAX_CONNECTIONS = 50
AUTH_TIMEOUT = 30         # Seconds to wait for auth/shell

# ── SSH Identity ─────────────────────────────────────────
SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
FAKE_PROMPT = "root@ubuntu:~# "

# ── Logging ──────────────────────────────────────────────
LOG_FILE = "data/honeypot.log"

# ── Alerting ─────────────────────────────────────────────
ALERTS_ENABLED = True

# Discord: paste your webhook URL here (or leave empty to disable)
DISCORD_WEBHOOK_URL = ""

# Telegram: paste your bot token and chat ID (or leave empty to disable)
TELEGRAM_BOT_TOKEN = ""
TELEGRAM_CHAT_ID = ""