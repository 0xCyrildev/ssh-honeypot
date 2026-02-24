#!/usr/bin/env python3
"""
SSH Honeypot — main entrypoint.
Run with: python main.py
"""

from honeypot.server import start_server

if __name__ == "__main__":
    start_server()