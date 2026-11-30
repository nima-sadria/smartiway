#!/usr/bin/env python3
"""Start or stop the SMTP client from its extracted package directory."""

import argparse
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys


PACKAGE = Path(__file__).resolve().parent
CONTROL = PACKAGE / ".smtp-tunnel-control"


def start():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.25)
        token = secrets.token_hex(32)
        try:
            fd = os.open(CONTROL, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            sys.exit("This tunnel is already starting or running. Use the stop command first.")

        process = None
        try:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                json.dump({"port": listener.getsockname()[1], "token": token}, stream)
            process = subprocess.Popen([sys.executable, "client.py", "-c", "config.yaml"], cwd=PACKAGE)
            while process.poll() is None:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                with connection:
                    connection.settimeout(1)
                    try:
                        received = connection.makefile("rb")
                        with received:
                            message = received.readline(66)
                        if hmac.compare_digest(message, token.encode("ascii") + b"\n"):
                            connection.sendall(b"stopping\n")
                            break
                    except OSError:
                        continue
            return process.poll() or 0
        except KeyboardInterrupt:
            return 0
        finally:
            try:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            finally:
                CONTROL.unlink(missing_ok=True)


def stop():
    try:
        state = CONTROL.read_text(encoding="ascii")
    except FileNotFoundError:
        print("SMTP tunnel is already stopped.")
        return
    try:
        settings = json.loads(state)
        with socket.create_connection(("127.0.0.1", settings["port"]), timeout=3) as connection:
            connection.sendall(settings["token"].encode("ascii") + b"\n")
            with connection.makefile("rb") as reply:
                if reply.readline(16) != b"stopping\n":
                    sys.exit("The running client did not accept the stop request.")
        print("SMTP tunnel stop requested.")
    except ConnectionRefusedError:
        if CONTROL.exists() and CONTROL.read_text(encoding="ascii") == state:
            CONTROL.unlink(missing_ok=True)
        print("SMTP tunnel is already stopped.")
    except (KeyError, ValueError, OSError):
        sys.exit("Could not stop the SMTP tunnel. Try again or press Ctrl+C in its terminal.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "stop"))
    args = parser.parse_args()
    sys.exit(start() if args.action == "start" else stop())
