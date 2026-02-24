"""
Real-time alerting via Discord webhook or Telegram bot.
Configure which one to use in config.py.
"""

import requests
import threading
import config


class Alerter:
    """Sends real-time alerts for honeypot events."""

    def __init__(self):
        self._lock = threading.Lock()

    def send_alert(self, message: str):
        """Fire-and-forget alert in a background thread."""
        if not config.ALERTS_ENABLED:
            return
        thread = threading.Thread(target=self._dispatch, args=(message,), daemon=True)
        thread.start()

    def _dispatch(self, message: str):
        try:
            if config.DISCORD_WEBHOOK_URL:
                self._send_discord(message)
            if config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID:
                self._send_telegram(message)
        except Exception as e:
            print(f"[-] Alert failed: {e}")

    def _send_discord(self, message: str):
        payload = {"content": message, "username": "SSH Honeypot"}
        requests.post(config.DISCORD_WEBHOOK_URL, json=payload, timeout=5)

    def _send_telegram(self, message: str):
        url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
        payload = {
            "chat_id": config.TELEGRAM_CHAT_ID,
            "text": message,
            "parse_mode": "Markdown"
        }
        requests.post(url, json=payload, timeout=5)