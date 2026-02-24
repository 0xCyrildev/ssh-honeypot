"""
SSH Honeypot Server
Emulates an SSH service to capture attacker credentials and commands.
"""

import socket
import threading
import paramiko
import logging
from honeypot.session import HoneypotSession
from honeypot.logger import SessionLogger
from honeypot.alerter import Alerter
import config

# Suppress paramiko's own logging noise
logging.getLogger("paramiko").setLevel(logging.WARNING)


class SSHHoneypot(paramiko.ServerInterface):
    """Handles individual SSH connections and authentication."""

    def __init__(self, client_ip: str, logger: SessionLogger, alerter: Alerter):
        self.client_ip = client_ip
        self.logger = logger
        self.alerter = alerter
        self.session = HoneypotSession(client_ip)
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        """Log every credential attempt, always reject."""
        self.session.log_credential(username, password)
        self.logger.log_auth_attempt(self.client_ip, username, password)
        self.alerter.send_alert(
            f"🔐 Auth attempt from {self.client_ip}\n"
            f"User: `{username}` | Pass: `{password}`"
        )
        # Always fail auth — we never let them in for real
        return paramiko.AUTH_FAILED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def get_allowed_auths(self, username):
        return "password"


def handle_connection(client_socket: socket.socket, client_addr: tuple, logger: SessionLogger, alerter: Alerter):
    """Handle a single incoming SSH connection in its own thread."""
    client_ip = client_addr[0]
    print(f"[+] New connection from {client_ip}")

    transport = None
    try:
        transport = paramiko.Transport(client_socket)
        transport.local_version = config.SSH_BANNER
        transport.add_server_key(paramiko.RSAKey.generate(2048))

        honeypot = SSHHoneypot(client_ip, logger, alerter)

        transport.start_server(server=honeypot)

        channel = transport.accept(config.AUTH_TIMEOUT)
        if channel is None:
            return

        # Wait for shell request
        honeypot.event.wait(config.AUTH_TIMEOUT)

        # Send a fake shell prompt and capture commands
        channel.send(f"\r\nWelcome to Ubuntu 22.04.3 LTS\r\n\r\n{config.FAKE_PROMPT}")

        session = honeypot.session
        command_buffer = ""

        while True:
            try:
                data = channel.recv(1024)
                if not data:
                    break

                char = data.decode("utf-8", errors="ignore")

                if char in ("\r", "\n"):
                    command = command_buffer.strip()
                    if command:
                        session.log_command(command)
                        logger.log_command(client_ip, command)
                        alerter.send_alert(f"💻 Command from {client_ip}: `{command}`")
                        response = fake_command_response(command)
                        channel.send(f"\r\n{response}\r\n{config.FAKE_PROMPT}")
                    else:
                        channel.send(f"\r\n{config.FAKE_PROMPT}")
                    command_buffer = ""
                elif char == "\x7f":  # Backspace
                    command_buffer = command_buffer[:-1]
                else:
                    command_buffer += char
                    channel.send(char)  # Echo character back

            except Exception:
                break

        session.end_session()
        logger.log_session_end(session)

    except Exception as e:
        print(f"[-] Connection error from {client_ip}: {e}")
    finally:
        if transport:
            transport.close()
        client_socket.close()


def fake_command_response(command: str) -> str:
    """Return plausible fake output for common attacker commands."""
    cmd = command.lower().split()[0] if command else ""
    responses = {
        "whoami": "root",
        "id": "uid=0(root) gid=0(root) groups=0(root)",
        "uname": "Linux ubuntu-server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
        "uname -a": "Linux ubuntu-server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
        "pwd": "/root",
        "ls": "snap  .bashrc  .profile  .ssh",
        "ls -la": "total 28\ndrwx------ 3 root root 4096 Jan 10 08:22 .\ndrwxr-xr-x 20 root root 4096 Jan 10 08:22 ..\n-rw-r--r-- 1 root root 3106 Jan 10 08:22 .bashrc",
        "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.2.15  netmask 255.255.255.0",
        "ip a": "1: lo: <LOOPBACK,UP,LOWER_UP>\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>\n    inet 10.0.2.15/24",
        "ps aux": "root         1  0.0  0.1  systemd\nroot       512  0.0  0.1  sshd",
        "w": " 08:22:01 up 2 days,  3:14,  1 user,  load average: 0.00, 0.00, 0.00",
        "uptime": " 08:22:01 up 2 days,  3:14,  1 user,  load average: 0.00, 0.00, 0.00",
        "history": "    1  ls\n    2  cd /tmp\n    3  uname -a",
        "exit": "",
        "logout": "",
    }
    return responses.get(command.strip(), responses.get(cmd, f"bash: {cmd}: command not found"))


def start_server():
    """Start the SSH honeypot listener."""
    logger = SessionLogger()
    alerter = Alerter()

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((config.BIND_HOST, config.BIND_PORT))
    server_socket.listen(config.MAX_CONNECTIONS)

    print(f"[*] SSH Honeypot listening on {config.BIND_HOST}:{config.BIND_PORT}")
    print(f"[*] Logging to {config.LOG_FILE}")

    while True:
        try:
            client_socket, client_addr = server_socket.accept()
            thread = threading.Thread(
                target=handle_connection,
                args=(client_socket, client_addr, logger, alerter),
                daemon=True
            )
            thread.start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down honeypot.")
            break
        except Exception as e:
            print(f"[-] Server error: {e}")

    server_socket.close()