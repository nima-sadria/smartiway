#!/usr/bin/env python3
"""
Mieru & Multi-Tunnel Web UI - Unified Management Panel
Services:
1. Mieru Proxy (mita) - Ports 9000-9010 (TCP & UDP)
2. sshuttle VPN - Ports 22, 2222 (TCP)
3. SMTP Tunnel Proxy - Port 587 (TCP)
4. Universal Single Subscription Hub for All Inbounds (/sub/<token>)
5. Nginx Reverse Proxy & Nginx UI (Port 8090)
"""

import argparse
import base64
import getpass
import html
import ipaddress
import os
import re
import sys
import json
import time
import hmac
import socket
import secrets
import shutil
import shlex
import hashlib
import tempfile
import threading
import subprocess
import urllib.parse
import io
import zipfile
import yaml
import uuid
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

from security_storage import CredentialVault, PASSWORD_HASHER, atomic_write, verify_argon_hash, write_json

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
STATIC_DIR = os.path.join(BASE_DIR, "static")
BRAND_ASSETS = {
    "/favicon.ico": "icon-light.png",
    "/brand/icon-light.png": "icon-light.png",
    "/brand/icon-dark.png": "icon-dark.png",
    "/brand/wordmark-light.png": "wordmark-light.png",
    "/brand/wordmark-dark.png": "wordmark-dark.png",
}
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
USERS_META_FILE = os.path.join(DATA_DIR, "users_meta.json")
VAULT = CredentialVault(os.environ.get(
    "SMARTIWAY_CREDENTIAL_KEY",
    os.path.join(os.path.expanduser("~"), ".config", "smartiway", "credentials.key"),
))
USER_CHANGES_LOCK = threading.RLock()
CONFIG_LOCK = threading.RLock()
USER_ID = re.compile(r"[0-9a-f]{32}")
SUBSCRIPTION_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
SSH_ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]{1,31}")
MAX_BODY_BYTES = 1024 * 1024

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

# ---------------------------------------------------------
# Configuration & Metadata Management
# ---------------------------------------------------------

DEFAULT_CONFIG = {
    "host": "127.0.0.1",
    "port": 8088,
    "admin_username": "admin",
    "admin_password_hash": "",
    "admin_salt": "",
    "api_token": "",
    "server_host_override": "",
    "tls_certificate": "",
    "tls_key": "",
    "panel_path": "/portal",
    "session_timeout_days": 7,
    "public_origin": "",
    "trusted_proxies": [],
    "manage_ssh": True
}

def verify_password(password: str, config: dict) -> bool:
    if not isinstance(password, str) or not 0 < len(password) <= 1024:
        return False
    encoded = config.get("admin_password_hash", "")
    if encoded.startswith("$argon2id$"):
        return verify_argon_hash(encoded, password)
    salt = config.get("admin_salt", "")
    if not salt or not encoded:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return hmac.compare_digest(candidate.hex(), encoded)


def set_admin_password(config, password):
    config["admin_password_hash"] = PASSWORD_HASHER.hash(password)
    config.pop("admin_salt", None)


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, encoding="utf-8") as stream:
            cfg.update(json.load(stream))
    return cfg


def save_config(cfg: dict):
    write_json(CONFIG_FILE, cfg)


def load_users_meta() -> dict:
    if not os.path.exists(USERS_META_FILE):
        return {}
    with open(USERS_META_FILE, encoding="utf-8") as stream:
        return json.load(stream)


def save_users_meta(meta: dict):
    write_json(USERS_META_FILE, meta)


INBOUND_LABELS = {
    "vless": "VLESS", "trojan": "Trojan", "vmess": "VMess",
    "shadowsocks": "Shadowsocks", "mieru": "Mieru (TCP / UDP)",
    "https-proxy": "HTTPS CONNECT", "ssh": "SSH / sshuttle", "smtp": "SMTP Tunnel",
}
SING_BOX_INBOUNDS = frozenset(("vless", "trojan", "vmess", "shadowsocks", "https-proxy"))
NODE_INBOUNDS = {1: "vless", 2: "trojan", 3: "vmess", 4: "shadowsocks"}
NODE_CLIENT_ROUTES = re.compile(r"/panel/api/clients/(?:add|onlines|lastOnline|(?:update|del)/[^/]+|[^/]+/(?:attach|detach))")
NODE_UPDATE_PATH = "/panel/api/server/updatePanel"
NODE_UPDATE_PERMISSION = "/opt/smartiway-stack/state/allow-node-core-update"


def assigned_inbounds(record):
    return record.get("inbounds", INBOUND_LABELS.keys())


def validate_inbound_selection(value, username):
    if not isinstance(value, list) or not value or any(
        not isinstance(item, str) or item not in INBOUND_LABELS for item in value
    ) or len(set(value)) != len(value):
        raise ValueError("Select one or more different supported inbounds.")
    if "ssh" in value and not SSH_ACCOUNT.fullmatch(username):
        raise ValueError("SSH requires a lowercase Linux account name.")
    return [key for key in INBOUND_LABELS if key in value]


def inbound_options():
    mita, sing_box = unit_running(MitaCLI.SERVICE_NAME), unit_running(SingBoxManager.SERVICE_NAME)
    available = {"mieru": mita, "ssh": CONFIG["manage_ssh"] and SshuttleManager.get_status() == "RUNNING",
                 "smtp": unit_running(SmtpTunnelManager.SERVICE_NAME)}
    available.update({key: sing_box for key in SING_BOX_INBOUNDS})
    available["https-proxy"] = sing_box and bool(tls_files())
    return [{"id": key, "label": label, "available": available[key]} for key, label in INBOUND_LABELS.items()]


def make_user_record(username, notes):
    return {
        "name": username,
        "id": secrets.token_hex(16),
        "notes": notes,
        "sync_pending": True,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def rotate_subscription(record):
    token = secrets.token_urlsafe(32)
    record["subscription_ciphertext"] = VAULT.seal(token, record["id"] + ":subscription")
    record["subscription_digest"] = hashlib.sha256(token.encode("ascii")).hexdigest()


def store_protocol_secret(record, password):
    record["protocol_ciphertext"] = VAULT.seal(password, record["id"] + ":protocol")
    if "uuid_ciphertext" not in record:
        record["uuid_ciphertext"] = VAULT.seal(str(uuid.uuid4()), record["id"] + ":uuid")


def protocol_secret(record):
    return VAULT.open(record["protocol_ciphertext"], record["id"] + ":protocol")


def protocol_uuid(record):
    return VAULT.open(record["uuid_ciphertext"], record["id"] + ":uuid")


def subscription_token(record):
    return VAULT.open(record["subscription_ciphertext"], record["id"] + ":subscription")


def resolve_user(meta, user_id):
    if not USER_ID.fullmatch(user_id):
        return None
    return next((name for name, record in meta.items() if record["id"] == user_id), None)


def resolve_subscription(meta, token):
    if not SUBSCRIPTION_TOKEN.fullmatch(token):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    return next((name for name, record in meta.items()
                 if not record.get("deletion_pending") and hmac.compare_digest(record.get("subscription_digest", ""), digest)), None)


def validate_user_store(meta):
    VAULT.cipher()
    for username, record in meta.items():
        if "password" in record or "sub_token" in record or not USER_ID.fullmatch(record.get("id", "")):
            raise ValueError("Legacy user data found. Run the offline migrate-credentials command.")
        protocol_secret(record)
        protocol_uuid(record)
        if "inbounds" in record:
            validate_inbound_selection(record["inbounds"], username)
        if "subscription_ciphertext" in record:
            digest = hashlib.sha256(subscription_token(record).encode("ascii")).hexdigest()
            if not hmac.compare_digest(record.get("subscription_digest", ""), digest):
                raise ValueError("Stored subscription credential failed verification.")


def migrate_credentials():
    meta = load_users_meta()
    legacy = [name for name, record in meta.items()
              if "password" in record or "sub_token" in record or "id" not in record]
    if not legacy:
        validate_user_store(meta)
        return 0

    if any("protocol_ciphertext" in record for record in meta.values()):
        VAULT.cipher()
    else:
        VAULT.initialize()
    original = json.dumps(meta)
    for name in legacy:
        record = meta[name]
        password = record.pop("password", "")
        if not password:
            raise ValueError("A legacy record lacks a protocol secret. Restore it before migrating.")
        record.pop("sub_token", None)
        record["id"] = secrets.token_hex(16)
        store_protocol_secret(record, password)
        rotate_subscription(record)
        record["sync_pending"] = True
    validate_user_store(meta)
    backup_purpose = "users-meta-migration-backup"
    backup = VAULT.seal(original, backup_purpose)
    if VAULT.open(backup, backup_purpose) != original:
        raise ValueError("Could not verify the encrypted migration backup.")
    write_json(os.fspath(USERS_META_FILE) + ".migration.enc", {"ciphertext": backup})
    save_users_meta(meta)
    return len(legacy)


def valid_account_name(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@+-]{1,63}", value))


def valid_protocol_secret(value):
    return isinstance(value, str) and 10 <= len(value) <= 256 and not any(
        ord(char) < 32 or ord(char) == 127 for char in value
    )


def parse_byte_size(s: str) -> int:
    if not s or s == "-":
        return 0
    s = s.strip().upper()
    try:
        units = {
            "B": 1,
            "KIB": 1024, "KB": 1000,
            "MIB": 1024**2, "MB": 1000**2,
            "GIB": 1024**3, "GB": 1000**3
        }
        for u, mul in sorted(units.items(), key=lambda x: -len(x[0])):
            if s.endswith(u):
                val = float(s[:-len(u)].strip())
                return int(val * mul)
        return int(float(s))
    except Exception:
        return 0

CONFIG = load_config()


def url_host(host):
    return "[" + host + "]" if ":" in host else host


def public_origin():
    if CONFIG.get("public_origin"):
        return CONFIG["public_origin"]
    host = get_server_ip()
    if host in ("localhost", "127.0.0.1", "::1"):
        return f"http://{url_host(host)}:{CONFIG['port']}"
    return "https://" + url_host(host)


def run_diagnostic(*args, timeout=4):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def unit_running(name):
    result = run_diagnostic("systemctl", "show", "--property=ActiveState,NetworkNamespacePath,PrivateNetwork", name)
    if result is None or result.returncode != 0:
        return False
    properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if properties.get("ActiveState") != "active":
        return False
    namespace = properties.get("NetworkNamespacePath")
    if not namespace:
        return properties.get("PrivateNetwork") != "yes"
    try:
        return os.path.samefile(namespace, "/proc/self/ns/net")
    except OSError:
        return False


def status_label(active):
    return "RUNNING" if active else "STOPPED"


def tls_files():
    cert, key = CONFIG["tls_certificate"], CONFIG["tls_key"]
    return (cert, key) if cert and key and os.path.isfile(cert) and os.path.isfile(key) else None


# ---------------------------------------------------------
# Mita CLI Manager (Service 1: Mieru)
# ---------------------------------------------------------

class MitaCLI:
    SERVICE_NAME = os.environ.get("SMARTIWAY_MITA_UNIT", "mita")

    @staticmethod
    def run_cmd(cmd_list: list[str], timeout: int = 10) -> str:
        res = subprocess.run(cmd_list, capture_output=True, text=True, timeout=timeout)
        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip() or f"Command failed with code {res.returncode}"
            raise RuntimeError(err)
        return res.stdout

    @classmethod
    def get_status(cls) -> str:
        try:
            out = cls.run_cmd(["mita", "status"], timeout=4).strip()
            if "RUNNING" in out:
                return "RUNNING"
            elif "STOPPED" in out:
                return "STOPPED"
            return out
        except Exception:
            return "STOPPED / OFFLINE"

    @classmethod
    def get_config(cls) -> dict:
        try:
            out = cls.run_cmd(["mita", "describe", "config"], timeout=4)
            return json.loads(out)
        except Exception as e:
            return {"portBindings": [], "users": [], "error": str(e)}

    @classmethod
    def get_users_stats(cls) -> dict:
        try:
            out = cls.run_cmd(["mita", "get", "users"], timeout=4)
            lines = [l.strip() for l in out.strip().split("\n") if l.strip()]
            if len(lines) < 2:
                return {}
            stats = {}
            for line in lines[1:]:
                p = line.split()
                if p:
                    stats[p[0]] = {
                        "lastActive": p[1] if len(p) > 1 else "-",
                        "1DayDown": p[2] if len(p) > 2 else "-",
                        "1DayUp": p[3] if len(p) > 3 else "-",
                        "7DaysDown": p[4] if len(p) > 4 else "-",
                        "7DaysUp": p[5] if len(p) > 5 else "-",
                        "30DaysDown": p[6] if len(p) > 6 else "-",
                        "30DaysUp": p[7] if len(p) > 7 else "-"
                    }
            return stats
        except Exception:
            return {}

    @classmethod
    def get_metrics(cls) -> dict:
        try:
            out = cls.run_cmd(["mita", "get", "metrics"], timeout=4)
            return json.loads(out)
        except Exception:
            return {}

    @classmethod
    def get_connections(cls) -> list[dict]:
        try:
            out = cls.run_cmd(["mita", "get", "connections"], timeout=4)
            lines = [l.strip() for l in out.strip().split("\n") if l.strip()]
            if len(lines) < 2:
                return []
            headers = lines[0].split()
            conns = []
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= len(headers):
                    conns.append(dict(zip(headers, parts)))
            return conns
        except Exception:
            return []

    @classmethod
    def reload_server(cls):
        cls.run_cmd(["mita", "reload"], timeout=5)

    @classmethod
    def restart_server(cls):
        cls.run_cmd(["systemctl", "restart", cls.SERVICE_NAME], timeout=10)

    @classmethod
    def apply_user(cls, username: str, password: str):
        payload = {
            "users": [
                {
                    "name": username,
                    "password": password
                }
            ]
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(payload, f)
            temp_path = f.name
        
        try:
            cls.run_cmd(["mita", "apply", "config", temp_path], timeout=5)
            cls.reload_server()
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    @classmethod
    def delete_user(cls, username: str):
        cfg = cls.run_cmd(["mita", "describe", "config"])
        if any(entry.get("name") == username for entry in json.loads(cfg).get("users", [])):
            cls.run_cmd(["mita", "delete", "user", username], timeout=5)
        cls.reload_server()

    @classmethod
    def get_logs(cls, lines: int = 50) -> str:
        try:
            res = subprocess.run(["journalctl", "-u", "mita", "-n", str(lines), "--no-pager"],
                                 capture_output=True, text=True, timeout=5)
            return res.stdout or res.stderr
        except Exception as e:
            return str(e)


# ---------------------------------------------------------
# Sshuttle Service Manager (Service 2: sshuttle)
# ---------------------------------------------------------

class SshuttleManager:
    SERVICE_NAME = os.environ.get("SMARTIWAY_SSH_UNIT", "ssh")

    @classmethod
    def get_status(cls):
        return status_label(unit_running(cls.SERVICE_NAME) or
                            (cls.SERVICE_NAME == "ssh" and unit_running("ssh.socket")))

    @staticmethod
    def existing_account(username):
        import pwd

        try:
            return pwd.getpwnam(username)
        except KeyError:
            return None

    @staticmethod
    def owned_account(account, user_id):
        return account is not None and account.pw_uid >= 1000 and account.pw_gecos == f"SmartiWay {user_id}"

    @classmethod
    def apply_user(cls, username: str, password: str, user_id: str):
        if not SSH_ACCOUNT.fullmatch(username) or not valid_protocol_secret(password):
            raise ValueError("Invalid SSH credentials")
        account = cls.existing_account(username)
        if account and not cls.owned_account(account, user_id):
            raise ValueError("Existing SSH account is outside SmartiWay management")
        if not account:
            subprocess.run(["groupadd", "-f", "sshuttle-users"], check=True, capture_output=True, timeout=5)
            home_options = []
            if home_root := os.environ.get("SMARTIWAY_SSH_HOME_ROOT"):
                home = os.path.join(home_root, user_id)
                if os.path.lexists(home):
                    raise ValueError("The managed SSH home already exists.")
                home_options = ["--home-dir", home]
            subprocess.run(["useradd", "-m", "-s", "/bin/bash", "-g", "sshuttle-users",
                            "-c", f"SmartiWay {user_id}", *home_options, "--", username],
                           check=True, capture_output=True, timeout=5)
        subprocess.run(["chpasswd"], input=f"{username}:{password}\n", text=True,
                       check=True, capture_output=True, timeout=5)

    @classmethod
    def delete_user(cls, username: str, user_id: str):
        account = cls.existing_account(username)
        if cls.owned_account(account, user_id):
            subprocess.run(["userdel", "-r", "--", username], check=True, capture_output=True, timeout=5)


# ---------------------------------------------------------
# SMTP Tunnel Proxy Manager (Service 3: smtp-tunnel-proxy)
# ---------------------------------------------------------

class SmtpTunnelManager:
    CONFIG_PATH = os.environ.get("SMARTIWAY_SMTP_CONFIG", "/etc/smtp-tunnel/config.yaml")
    USERS_PATH = os.environ.get("SMARTIWAY_SMTP_USERS", "/etc/smtp-tunnel/users.yaml")
    SERVICE_NAME = os.environ.get("SMARTIWAY_SMTP_UNIT", "smtp-tunnel")

    @classmethod
    def get_status(cls):
        return status_label(unit_running(cls.SERVICE_NAME))


    @classmethod
    def load_users(cls) -> dict:
        if not os.path.exists(cls.USERS_PATH):
            return {}
        try:
            with open(cls.USERS_PATH, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except yaml.YAMLError:
            raise ValueError("Invalid SMTP users file") from None
        users = data.get("users", {}) if isinstance(data, dict) else None
        if not isinstance(users, dict):
            raise ValueError("Invalid SMTP users file")
        return users

    @classmethod
    def save_users(cls, users_dict: dict):
        data = {"users": users_dict}
        atomic_write(cls.USERS_PATH, yaml.safe_dump(data, sort_keys=False).encode("utf-8"), preserve_owner=True)
        subprocess.run(["systemctl", "restart", cls.SERVICE_NAME], check=True, capture_output=True, timeout=5)

    @classmethod
    def apply_user(cls, username: str, secret: str):
        users = cls.load_users()
        settings = users.get(username)
        users[username] = {**(settings if isinstance(settings, dict) else {"logging": True}), "secret": secret}
        cls.save_users(users)

    @classmethod
    def delete_user(cls, username: str):
        users = cls.load_users()
        users.pop(username, None)
        cls.save_users(users)

    @classmethod
    def build_client_zip(cls, username: str, password: str, server_host: str) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name in ("client.py", "common.py", "tunnel.py"):
                z.write(os.path.join(BASE_DIR, "smtp-tunnel", name), name)
            
            client_config = smtp_client_config(username, password, server_host)
            z.writestr("config.yaml", client_config)
            z.writestr("requirements.txt", "cryptography>=41.0.0\npyyaml>=6.0\n")
            
            start_sh = """#!/bin/bash
set -e
cd -- "$(dirname -- "$0")"
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install -q -r requirements.txt
exec .venv/bin/python tunnel.py start
"""
            z.writestr("start.sh", start_sh)
            
            start_bat = r"""@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv || exit /b 1
)
".venv\Scripts\python.exe" -m pip install -q -r requirements.txt || exit /b 1
".venv\Scripts\python.exe" tunnel.py start
"""
            z.writestr("start.bat", start_bat)

            readme = f"""SMTP Covert Tunnel Client
=============================
User: {username}
Server: {server_host}:587
TLS: The client verifies the server certificate using its trust store or a configured CA file.
Local SOCKS5 Proxy: 127.0.0.1:1080

Install Python 3 and extract the package, then open a terminal in the extracted folder.
Linux / macOS: run bash ./start.sh
Windows (Command Prompt or PowerShell): run .\\start.bat

To stop, press Ctrl+C or open a second terminal in this folder and run:
Linux / macOS: python3 tunnel.py stop
Windows: py -3 tunnel.py stop

Once connected, set your app's SOCKS5 proxy to 127.0.0.1:1080.
The config.yaml file contains the credentials for this account. Keep it private.
"""
            z.writestr("README.txt", readme)

        buf.seek(0)
        return buf.getvalue()


# ---------------------------------------------------------
# Sing-box Universal Proxy Manager (VLESS, Trojan, VMess, Shadowsocks)
# ---------------------------------------------------------

class SingBoxManager:
    CONFIG_PATH = os.environ.get("SMARTIWAY_SING_BOX_CONFIG", "/etc/sing-box/config.json")
    SERVICE_NAME = os.environ.get("SMARTIWAY_SING_BOX_UNIT", "sing-box")

    @classmethod
    def get_status(cls):
        return status_label(unit_running(cls.SERVICE_NAME))


    @classmethod
    def sync_all_users(cls):
        meta = load_users_meta()
        vless_users = []
        trojan_users = []
        vmess_users = []
        ss_users = []
        http_users = []

        for uname, record in sorted(meta.items()):
            if record.get("deletion_pending"):
                continue
            pwd = protocol_secret(record)
            user_uuid = protocol_uuid(record)
            selected = assigned_inbounds(record)
            if record.get("node_disabled"):
                selected = set(selected) - set(NODE_INBOUNDS.values())
            if "vless" in selected:
                vless_users.append({"name": uname, "uuid": user_uuid})
            if "vmess" in selected:
                vmess_users.append({"name": uname, "uuid": user_uuid, "alterId": 0})
            if "trojan" in selected:
                trojan_users.append({"name": uname, "password": pwd})
            if "shadowsocks" in selected:
                ss_users.append({"name": uname, "password": pwd})
            if "https-proxy" in selected:
                http_users.append({"username": uname, "password": pwd})

        inbounds_list = [
            {
                "type": "vless",
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "listen_port": 10001,
                "users": vless_users,
                "transport": {
                    "type": "ws",
                    "path": "/vless-ws"
                }
            },
            {
                "type": "trojan",
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "listen_port": 10002,
                "users": trojan_users,
                "transport": {
                    "type": "ws",
                    "path": "/trojan-ws"
                }
            },
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "listen_port": 10003,
                "users": vmess_users,
                "transport": {
                    "type": "ws",
                    "path": "/vmess-ws"
                }
            },
            {
                "type": "shadowsocks",
                "tag": "ss-in",
                "listen": CONFIG.get("proxy_listen", "::"),
                "listen_port": 8388,
                "method": "aes-128-gcm",
                "users": ss_users
            }
        ]

        if tls := tls_files():
            inbounds_list.append({
                "type": "http",
                "tag": "https-proxy-in",
                "listen": CONFIG.get("proxy_listen", "::"),
                "listen_port": 8448,
                "users": http_users,
                "tls": {
                    "enabled": True,
                    "server_name": get_server_ip(),
                    "certificate_path": tls[0],
                    "key_path": tls[1]
                }
            })

        sing_config = {
            "log": {
                "level": "info",
                "timestamp": True
            },
            "dns": {
                "servers": [
                    {
                        "tag": "cf-doh",
                        "type": "https",
                        "server": "1.1.1.1",
                        "path": "/dns-query"
                    },
                    {
                        "tag": "google-doh",
                        "type": "https",
                        "server": "8.8.8.8",
                        "path": "/dns-query"
                    }
                ],
                "strategy": "prefer_ipv4"
            },
            "inbounds": [entry for entry in inbounds_list if entry["users"]],
            "outbounds": [
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ],
            "route": {
                "default_domain_resolver": "cf-doh",
                "rules": [
                    {
                        "action": "sniff"
                    },
                    {
                        "protocol": "dns",
                        "action": "hijack-dns"
                    }
                ]
            }
        }

        directory = os.path.dirname(cls.CONFIG_PATH)
        os.makedirs(directory, exist_ok=True)
        payload = json.dumps(sing_config, indent=2).encode("utf-8")
        with tempfile.NamedTemporaryFile(dir=directory) as candidate:
            candidate.write(payload)
            candidate.flush()
            subprocess.run(["sing-box", "check", "-c", candidate.name], check=True,
                           capture_output=True, timeout=5)
        atomic_write(cls.CONFIG_PATH, payload, preserve_owner=True)
        subprocess.run(["systemctl", "restart", cls.SERVICE_NAME], check=True,
                       capture_output=True, timeout=6)


# ---------------------------------------------------------
# WhatsApp Proxy Manager (Service 5: whatsapp-proxy)
# ---------------------------------------------------------

class WhatsAppProxyManager:
    SERVICE_NAME = os.environ.get("SMARTIWAY_WHATSAPP_UNIT", "whatsapp-proxy")

    @classmethod
    def get_status(cls):
        return status_label(unit_running(cls.SERVICE_NAME))


# ---------------------------------------------------------
# Nginx & Certbot Manager (Internal Dashboard Control)
# ---------------------------------------------------------

class NginxManager:
    CONFIG_PATH = os.environ.get("SMARTIWAY_NGINX_CONFIG", "/etc/nginx/sites-available/default")
    SERVICE_NAME = os.environ.get("SMARTIWAY_NGINX_UNIT", "nginx")

    @classmethod
    def get_info(cls) -> dict:
        nginx_active = unit_running(cls.SERVICE_NAME)
        nginx_ui_active = unit_running("nginx-ui")
        executable = run_diagnostic("nginx", "-v")
        certbot = run_diagnostic("certbot", "--version")
        certificate = tls_files()
        inspect = run_diagnostic("openssl", "x509", "-in", certificate[0], "-noout",
                                 "-subject", "-issuer", "-dates") if certificate else None
        ssl_info = inspect.stdout.strip() if inspect is not None and inspect.returncode == 0 else None

        cfg_text = ""
        if os.path.exists(cls.CONFIG_PATH):
            try:
                with open(cls.CONFIG_PATH, "r", encoding="utf-8") as f:
                    cfg_text = f.read()
            except Exception as e:
                cfg_text = f"# Error reading config: {e}"

        err_logs = ""
        try:
            res = subprocess.run(["tail", "-n", "35", "/var/log/nginx/error.log"], capture_output=True, text=True, timeout=3)
            err_logs = res.stdout.strip() or "No recent Nginx errors."
        except Exception:
            err_logs = "No recent Nginx errors."

        return {
            "nginx_status": "RUNNING" if nginx_active else "STOPPED",
            "nginx_version": (executable.stderr or executable.stdout).strip() if executable else None,
            "nginx_ui_status": status_label(nginx_ui_active),
            "certbot_version": (certbot.stdout or certbot.stderr).strip() if certbot else None,
            "ssl_info": ssl_info,
            "config_path": cls.CONFIG_PATH,
            "config_content": cfg_text,
            "can_edit": cls.can_edit(),
            "error_logs": err_logs,
            "panel_path": get_panel_path()
        }

    @classmethod
    def check_config(cls):
        command = ["nginx", "-t"]
        if os.environ.get("SMARTIWAY_NGINX_CONFIG"):
            command += ["-c", cls.CONFIG_PATH]
        return run_diagnostic(*command, timeout=5)

    @classmethod
    def can_edit(cls):
        return (os.environ.get("SMARTIWAY_NGINX_READONLY") != "1"
                and os.path.isfile(cls.CONFIG_PATH) and os.access(cls.CONFIG_PATH, os.W_OK))

    @classmethod
    def save_config(cls, new_content: str) -> tuple[bool, str]:
        if not cls.can_edit():
            return False, "The Nginx configuration is managed by the installer or is read-only."
        if not isinstance(new_content, str) or not new_content.strip():
            return False, "Enter a valid Nginx configuration."
        try:
            with open(cls.CONFIG_PATH, "rb") as stream:
                backup = stream.read()
            atomic_write(cls.CONFIG_PATH, new_content.encode(), preserve_owner=True)
        except OSError:
            return False, "Nginx configuration is not writable by the panel."
        check = cls.check_config()
        if check is not None and check.returncode == 0:
            result = run_diagnostic("systemctl", "reload", cls.SERVICE_NAME, timeout=5)
            if result is not None and result.returncode == 0:
                return True, "Nginx configuration saved and reloaded."
        atomic_write(cls.CONFIG_PATH, backup, preserve_owner=True)
        return False, "Nginx could not load the configuration. The previous version was restored."


# ---------------------------------------------------------
# Unified User Manager (Orchestrator for all Services)
# ---------------------------------------------------------

class UnifiedUserManager:
    @classmethod
    def sync_user(cls, meta, username):
        record = meta[username]
        deleting = record.get("deletion_pending", False)
        password = None if deleting else protocol_secret(record)
        explicit = "inbounds" in record
        selected = assigned_inbounds(record)
        errors, services = [], []
        if "mieru" in selected:
            services.append(("Mieru", MitaCLI.delete_user if deleting else MitaCLI.apply_user,
                             (username,) if deleting else (username, password)))
        if "ssh" in selected and SSH_ACCOUNT.fullmatch(username):
            if CONFIG["manage_ssh"]:
                services.append(("SSH", SshuttleManager.delete_user if deleting else SshuttleManager.apply_user,
                                 (username, record["id"]) if deleting else (username, password, record["id"])))
            elif explicit and not deleting:
                errors.append("SSH")
        if "smtp" in selected:
            if os.path.isfile(SmtpTunnelManager.CONFIG_PATH):
                services.append(("SMTP Tunnel", SmtpTunnelManager.delete_user if deleting else SmtpTunnelManager.apply_user,
                                 (username,) if deleting else (username, password)))
            elif explicit and not deleting:
                errors.append("SMTP Tunnel")
        if SING_BOX_INBOUNDS.intersection(selected) or record.get("singbox_sync_pending"):
            if shutil.which("sing-box"):
                services.append(("sing-box", SingBoxManager.sync_all_users, ()))
                if explicit and not deleting and "https-proxy" in selected and not tls_files():
                    errors.append("HTTPS CONNECT certificate")
            elif explicit and not deleting:
                errors.append("sing-box")
        for service, operation, args in services:
            try:
                operation(*args)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                errors.append(service)
        if errors:
            record["sync_pending"] = True
            record["sync_errors"] = errors
        elif deleting:
            del meta[username]
        else:
            record.pop("sync_pending", None)
            record.pop("sync_errors", None)
            record.pop("singbox_sync_pending", None)
        save_users_meta(meta)
        return errors


# ---------------------------------------------------------
# Session & Auth Store
# ---------------------------------------------------------

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()

# Rate limiting for login attempts (sliding window)
LOGIN_ATTEMPTS = {}
LOGIN_ATTEMPTS_LOCK = threading.Lock()
LOGIN_CACHE_LIMIT = 4096
MAX_LOGIN_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 300  # 5 minutes

def login_allowed(client_ip: str, username: str) -> bool:
    now = time.monotonic()
    keys = (("ip", client_ip), ("account", username.casefold()[:128]))
    with LOGIN_ATTEMPTS_LOCK:
        for key, attempts in list(LOGIN_ATTEMPTS.items()):
            if not attempts or attempts[-1] <= now - LOGIN_LOCKOUT_SECONDS:
                del LOGIN_ATTEMPTS[key]
        if len(LOGIN_ATTEMPTS) > LOGIN_CACHE_LIMIT - len(keys):
            return False
        windows = [
            [attempt for attempt in LOGIN_ATTEMPTS.get(key, []) if attempt > now - LOGIN_LOCKOUT_SECONDS]
            for key in keys
        ]
        if any(len(attempts) >= MAX_LOGIN_FAILURES for attempts in windows):
            return False
        for key, attempts in zip(keys, windows):
            LOGIN_ATTEMPTS[key] = attempts + [now]
        return True


def record_login_success(client_ip: str, username: str):
    with LOGIN_ATTEMPTS_LOCK:
        LOGIN_ATTEMPTS.pop(("ip", client_ip), None)
        LOGIN_ATTEMPTS.pop(("account", username.casefold()[:128]), None)


def create_session(username: str) -> str:
    token = secrets.token_hex(24)
    expires = time.time() + (CONFIG.get("session_timeout_days", 7) * 86400)
    with SESSIONS_LOCK:
        for old_token, session in list(SESSIONS.items()):
            if session["expires_at"] <= time.time():
                del SESSIONS[old_token]
        SESSIONS[token] = {"user": username, "expires_at": expires, "csrf": secrets.token_urlsafe(32)}
    return token

def get_session(token: str):
    with SESSIONS_LOCK:
        session = SESSIONS.get(token)
        if session and time.time() >= session["expires_at"]:
            del SESSIONS[token]
            return None
        return session


def destroy_session(token: str):
    with SESSIONS_LOCK:
        if token in SESSIONS:
            del SESSIONS[token]

def get_server_ip() -> str:
    override = (CONFIG.get("server_host_override") or "").strip()
    if override:
        return override
    if CONFIG.get("public_origin"):
        return urllib.parse.urlsplit(CONFIG["public_origin"]).hostname or "localhost"
    bind = CONFIG["host"]
    return "localhost" if bind in ("", "0.0.0.0", "::") else bind


def valid_server_host(host):
    if not isinstance(host, str) or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return "%" not in host
    except ValueError:
        return len(host) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in host.rstrip(".").split(".")
        )


def get_panel_path() -> str:
    return (CONFIG.get("panel_path") or "/portal").rstrip("/")


def validate_runtime_config():
    origin = urllib.parse.urlsplit(public_origin())
    if (origin.scheme not in ("https", "http") or not origin.hostname or origin.username is not None
            or origin.path or origin.query or origin.fragment
            or (origin.scheme == "http" and origin.hostname not in ("localhost", "127.0.0.1", "::1"))):
        raise ValueError("public_origin must be an HTTPS origin or local loopback HTTP origin.")
    if not valid_server_host(get_server_ip()):
        raise ValueError("Invalid server_host_override.")
    if not valid_panel_path(get_panel_path()):
        raise ValueError("Invalid panel_path.")
    for network in CONFIG["trusted_proxies"]:
        ipaddress.ip_network(network)


def valid_panel_path(panel):
    return isinstance(panel, str) and bool(re.fullmatch(r"/[A-Za-z0-9_-]{1,80}", panel)) and panel not in {
        "/sub", "/api", "/login", "/panel", "/server",
    }


def smtp_client_config(username, password, server_host):
    return yaml.safe_dump({
        "client": {
            "server_host": server_host, "server_port": 587, "username": username,
            "secret": password, "socks_port": 1080, "socks_host": "127.0.0.1",
        },
        "stealth": {"min_delay_ms": 50, "max_delay_ms": 500},
    }, sort_keys=False)


# ---------------------------------------------------------
# Client Configuration Generators (All Inbounds & Subscriptions)
# ---------------------------------------------------------

def generate_client_configs(username: str, record: dict, mita_cfg: dict, server_host: str) -> dict:
    password = protocol_secret(record)
    selected = assigned_inbounds(record)
    port_bindings = mita_cfg.get("portBindings", []) if "mieru" in selected else []
    user_uuid = protocol_uuid(record)
    yaml_password = json.dumps(password, ensure_ascii=False)
    yaml_username = json.dumps(username, ensure_ascii=False)
    label = record["id"][:8]
    managed_ports = os.environ.get("SMARTIWAY_SSH_PORTS")
    ssh_ports = [int(port) for port in managed_ports.split()] if managed_ports is not None else CONFIG.get(
        "ssh_ports", [22, 2222],
    )
    ssh_nodes = []
    if "ssh" in selected and CONFIG["manage_ssh"] and (key_file := os.environ.get("SMARTIWAY_SSH_HOST_KEY_PUB")):
        try:
            with open(key_file, encoding="ascii") as stream:
                host_key = stream.readline(1024).split()[:2]
        except (OSError, UnicodeError):
            host_key = []
        if len(host_key) == 2 and host_key[0] == "ssh-ed25519":
            ssh_nodes = [{
                "type": "ssh", "tag": "ssh" if len(ssh_ports) == 1 else f"ssh-{port}",
                "server": server_host, "server_port": port, "user": username, "password": password,
                "host_key": [" ".join(host_key)],
            } for port in ssh_ports]

    # 8. Clash.Meta / Mihomo YAML snippet (Multi-Protocol!)
    clash_proxies = []
    proxy_names = []

    # Mieru proxies
    for idx, pb in enumerate(port_bindings):
        proto = pb.get("protocol", "TCP")
        port_range = pb.get("portRange")
        port_single = pb.get("port")
        proxy_name = f"smartiway-{label}-Mieru-{proto}-{port_range or port_single}"
        proxy_names.append(proxy_name)
        
        yaml_lines = [
            f"  - name: \"{proxy_name}\"",
            f"    type: mieru",
            f"    server: \"{server_host}\"",
        ]
        if port_range:
            yaml_lines.append(f"    port-range: \"{port_range}\"")
        elif port_single:
            yaml_lines.append(f"    port: {port_single}")
        yaml_lines.extend([
            f"    transport: {proto}",
            f"    udp: true",
            f"    username: {yaml_username}",
            f"    password: {yaml_password}",
            f"    multiplexing: MULTIPLEXING_HIGH"
        ])
        clash_proxies.append("\n".join(yaml_lines))

    # VLESS proxy in Clash
    p_vless = f"smartiway-{label}-VLESS"
    proxy_names.append(p_vless)
    clash_proxies.append(f"""  - name: "{p_vless}"
    type: vless
    server: "{server_host}"
    port: 443
    uuid: "{user_uuid}"
    udp: true
    tls: true
    servername: "{server_host}"
    network: ws
    ws-opts:
      path: /vless-ws
      headers:
        Host: "{server_host}" """)

    # Trojan proxy in Clash
    p_trojan = f"smartiway-{label}-Trojan"
    proxy_names.append(p_trojan)
    clash_proxies.append(f"""  - name: "{p_trojan}"
    type: trojan
    server: "{server_host}"
    port: 443
    password: {yaml_password}
    udp: true
    sni: "{server_host}"
    network: ws
    ws-opts:
      path: /trojan-ws
      headers:
        Host: "{server_host}" """)

    p_vmess = f"smartiway-{label}-VMess"
    proxy_names.append(p_vmess)
    clash_proxies.append(f"""  - name: "{p_vmess}"
    type: vmess
    server: "{server_host}"
    port: 443
    uuid: "{user_uuid}"
    alterId: 0
    cipher: auto
    tls: true
    servername: "{server_host}"
    udp: true
    network: ws
    ws-opts:
      path: /vmess-ws
      headers:
        Host: "{server_host}" """)

    # Shadowsocks proxy in Clash
    p_ss = f"smartiway-{label}-Shadowsocks"
    proxy_names.append(p_ss)
    clash_proxies.append(f"""  - name: "{p_ss}"
    type: ss
    server: "{server_host}"
    port: 8388
    cipher: aes-128-gcm
    password: {yaml_password}
    udp: true """)

    optional_clash = {p_vless: "vless", p_trojan: "trojan", p_vmess: "vmess", p_ss: "shadowsocks"}
    filtered = [(name, proxy) for name, proxy in zip(proxy_names, clash_proxies)
                if optional_clash.get(name, "mieru") in selected]
    proxy_names = [name for name, _ in filtered]
    clash_proxies = [proxy for _, proxy in filtered]
    for node in ssh_nodes:
        name = f"smartiway-{label}-SSH-{node['server_port']}"
        proxy_names.append(name)
        clash_proxies.append("  - " + json.dumps({
            "name": name, "type": "ssh", "server": node["server"], "port": node["server_port"],
            "username": node["user"], "password": node["password"], "host-key": node["host_key"],
        }, ensure_ascii=False))
    group_proxies = "\n".join(f"      - \"{p}\"" for p in proxy_names)
    clash_yaml = f"""# ========================================================
# SmartiWay subscription profile
# Server: {server_host}
# Protocols: Mieru, VLESS, Trojan, Shadowsocks, SSH
# ========================================================
port: 7890
socks-port: 7891
allow-lan: false
mode: rule
log-level: info
ipv6: false

# Anti-DNS-Leak Engine (Fake-IP + Encrypted DoH)
dns:
  enable: true
  listen: 0.0.0.0:1053
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "localhost.ptlogin2.qq.com"
  default-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  proxy-server-nameserver:
    - https://1.1.1.1/dns-query
    - 1.1.1.1

proxies:
{chr(10).join(clash_proxies)}

proxy-groups:
  - name: PROXY
    type: select
    proxies:
{group_proxies}

  - name: AUTO-FASTEST
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:
{group_proxies}

  - name: AUTO-FALLBACK
    type: fallback
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:
{group_proxies}

rules:
  - MATCH,PROXY
"""

    # 9. Official Mieru Client JSON Profile
    client_json = {
        "profiles": [
            {
                "profileName": "default",
                "user": {
                    "name": username,
                    "password": password
                },
                "servers": [
                    {
                        "ipAddress": server_host,
                        "portBindings": port_bindings
                    }
                ],
                "handshakeMode": "HANDSHAKE_STANDARD"
            }
        ],
        "activeProfile": "default",
        "rpcPort": 2026,
        "socks5Port": 1080,
        "httpProxyPort": 8080,
        "loggingLevel": "INFO"
    }

    ssh_commands = {port: f"sshuttle -r {shlex.quote(username + '@' + url_host(server_host) + ':' + str(port))} "
                          "0.0.0.0/0 -v --dns" for port in ssh_ports}

    smtp_client_yaml = smtp_client_config(username, password, server_host)
    smtp_run_cmd = "python3 client.py -c config.yaml"

    sub_path = "/sub/" + subscription_token(record) if "subscription_ciphertext" in record else ""
    sub_url = public_origin() + sub_path if sub_path else ""

    http_injector_info = {
        "host": server_host, "port_ssh": ssh_ports[0] if ssh_ports else None,
        "port_ssl": ssh_ports[1] if len(ssh_ports) > 1 else None,
        "username": username, "password": password, "sni": server_host,
        "payload": (
            f"CONNECT [host_port] HTTP/1.1[crlf]Host: {server_host}[crlf]"
            "Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]"
        ),
    }
    transport = {"type": "ws", "headers": {"Host": server_host}}
    tls = {"enabled": True, "server_name": server_host}
    singbox_outbounds = [
        {"type": "vless", "tag": "vless", "server": server_host, "server_port": 443,
         "uuid": user_uuid, "tls": tls, "transport": {**transport, "path": "/vless-ws"}},
        {"type": "vmess", "tag": "vmess", "server": server_host, "server_port": 443,
         "uuid": user_uuid, "security": "auto", "tls": tls, "transport": {**transport, "path": "/vmess-ws"}},
        {"type": "trojan", "tag": "trojan", "server": server_host, "server_port": 443,
         "password": password, "tls": tls, "transport": {**transport, "path": "/trojan-ws"}},
        {"type": "shadowsocks", "tag": "shadowsocks", "server": server_host, "server_port": 8388,
         "method": "aes-128-gcm", "password": password},
        {"type": "http", "tag": "https-proxy", "server": server_host, "server_port": 8448,
         "username": username, "password": password, "tls": tls},
    ]
    singbox_outbounds = [entry for entry in singbox_outbounds if entry["tag"] in selected]
    singbox_outbounds.extend(ssh_nodes)

    # 14. Official WhatsApp Proxy (Ports 8443 TLS Chat, 5222 TCP Chat, 8199 Media)
    wa_link_tls = f"https://wa.me/proxy?host={server_host}&chatPort=8443&mediaPort=8199&chatTLS=true"
    wa_link_tcp = f"https://wa.me/proxy?host={server_host}&chatPort=5222&mediaPort=8199&chatTLS=false"

    configs = {
        "username": username,
        "password": password,
        "uuid": user_uuid,
        "server_host": server_host,
        "inbounds": list(selected),
        "singbox_json": json.dumps({"outbounds": singbox_outbounds}, indent=4) if singbox_outbounds else "",
        # WhatsApp Proxy
        "whatsapp_proxy": {
            "host": server_host,
            "chat_port_tls": 8443,
            "chat_port_tcp": 5222,
            "media_port": 8199,
            "chat_tls": True,
            "wa_link": wa_link_tls,
            "wa_link_tcp": wa_link_tcp
        },
        # HTTP Injector / NPV Tunnel
        "http_injector": http_injector_info,
        # Subscription
        "subscription": {
            "url": sub_url,
            "clash_url": sub_url + "?format=clash" if sub_url else "",
        },
        "clash_yaml": clash_yaml,
        "client_json": json.dumps(client_json, indent=4),
        # sshuttle
        "sshuttle": {
            "cmd_22": ssh_commands.get(22, ""),
            "cmd_2222": ssh_commands.get(2222, ""),
            "server_host": server_host,
            "ports": ssh_ports
        },
        # SMTP Tunnel
        "smtp_tunnel": {
            "client_yaml": smtp_client_yaml,
            "run_cmd": smtp_run_cmd,
            "server_port": 587,
            "socks_proxy": "127.0.0.1:1080",
            "download_url": sub_path + "/package" if sub_path else ""
        }
    }
    if not proxy_names:
        configs["clash_yaml"] = ""
    if "mieru" not in selected:
        configs["client_json"] = ""
    if "ssh" not in selected:
        configs.pop("sshuttle")
        configs.pop("http_injector")
    if "smtp" not in selected:
        configs.pop("smtp_tunnel")
    return configs


# ---------------------------------------------------------
def render_subscription_page(configs: dict, download_path: str) -> str:
    url = html.escape(configs["subscription"]["url"], quote=True)
    formats = (("clash_yaml", "clash", "Mihomo"), ("singbox_json", "sing-box", "sing-box"),
               ("client_json", "mieru", "Mieru"))
    links = [f'<li><a href="?format={fmt}" download>Download {name} configuration</a></li>'
             for field, fmt, name in formats if configs[field]]
    ssh = configs.get("sshuttle")
    if ssh:
        host = html.escape(ssh["server_host"])
        ports = html.escape(", ".join(map(str, ssh["ports"])))
        user = html.escape(configs["username"])
        links.append(f"<li>SSH client settings: <code>{host}</code> · TCP <code>{ports}</code> · "
                     f"user <code>{user}</code>. Use the password supplied with this account.</li>")
    smtp_section = ""
    if smtp := configs.get("smtp_tunnel"):
        account = html.escape(configs["username"])
        host = html.escape(configs["server_host"])
        package = html.escape(download_path, quote=True)
        commands = (
            ("Windows (Command Prompt or PowerShell)", r".\start.bat", "py -3 tunnel.py stop"),
            ("Linux / macOS", "bash ./start.sh", "python3 tunnel.py stop"),
        )
        platform_blocks = []
        for platform, start, stop in commands:
            rows = []
            for action, command in (("Start tunnel", start), ("Stop tunnel", stop)):
                rows.append(
                    '<div class="space-y-2" data-command><div class="flex items-center justify-between gap-2">'
                    f'<span>{action}</span><button type="button" data-copy-command '
                    f'aria-label="Copy {action.lower()} command for {platform}">Copy</button></div>'
                    f'<pre dir="ltr" class="overflow-x-auto rounded-lg bg-slate-800 p-3"><code>'
                    f'{html.escape(command)}</code></pre></div>'
                )
            platform_blocks.append(f'<div class="space-y-3"><h3 class="font-semibold">{platform}</h3>'
                                   f'{"".join(rows)}</div>')
        smtp_section = f"""
    <section aria-labelledby="smtp-title" class="space-y-4 rounded-lg bg-slate-900 p-4">
      <h2 id="smtp-title" class="text-xl font-semibold">SMTP Tunnel</h2>
      <p>Account <code>{account}</code> · Server <code>{host}:{smtp["server_port"]}</code></p>
      <a class="text-blue-400" href="{package}" download>Download SMTP Tunnel client package</a>
      <p>Install Python 3, extract the package, then open a terminal in the extracted folder.
         The package includes your account credentials in <code>config.yaml</code>. Keep it private.</p>
      {"".join(platform_blocks)}
      <p>Run the stop command from a second terminal in the same folder, or press Ctrl+C in the
         first terminal. Set your app to use SOCKS5 at <code>{smtp["socks_proxy"]}</code>.</p>
      <p id="smtp-copy-status" role="status"></p>
    </section>
    <script>
    document.querySelectorAll('[data-copy-command]').forEach(button => {{
      button.addEventListener('click', async () => {{
        const code = button.closest('[data-command]').querySelector('code');
        const status = document.getElementById('smtp-copy-status');
        try {{
          await navigator.clipboard.writeText(code.textContent);
          status.textContent = 'Command copied.';
        }} catch {{
          const range = document.createRange();
          range.selectNodeContents(code);
          const selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
          status.textContent = 'Command selected. Press Ctrl+C or Cmd+C to copy.';
        }}
      }});
    }});
    </script>"""
    downloads = "\n".join(links)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SmartiWay subscription</title>
  <link rel="stylesheet" href="/panel.css">
</head>
<body class="bg-slate-950 text-white">
  <main class="mx-auto max-w-lg space-y-5 p-6">
    <h1 class="text-xl font-semibold">SmartiWay subscription</h1>
    <p>Keep this subscription link private.</p>
    <input class="w-full rounded-lg bg-slate-800 p-3 text-sm" aria-label="Subscription URL"
           type="text" readonly value="{url}">
    <ul class="space-y-3 text-blue-400">
      {downloads}
      <li><a href="?format=json" download>Download all assigned connection settings</a></li>
    </ul>
    {smtp_section}
  </main>
</body>
</html>"""


def subscription_share_links(singbox_json: str) -> list[str]:
    links = []
    for outbound in json.loads(singbox_json)["outbounds"]:
        protocol = outbound["type"]
        server = outbound["server"]
        port = outbound["server_port"]
        address = f"{url_host(server)}:{port}"
        if protocol in ("vless", "trojan"):
            credential = outbound["uuid"] if protocol == "vless" else outbound["password"]
            params = {
                "type": "ws", "security": "tls", "sni": outbound["tls"]["server_name"],
                "host": outbound["transport"]["headers"]["Host"], "path": outbound["transport"]["path"],
            }
            if protocol == "vless":
                params["encryption"] = "none"
            links.append(f"{protocol}://{urllib.parse.quote(credential, safe='')}@{address}?"
                         f"{urllib.parse.urlencode(params, quote_via=urllib.parse.quote)}#SmartiWay-{protocol}")
        elif protocol == "vmess":
            profile = {
                "v": "2", "ps": "SmartiWay-vmess", "add": server, "port": str(port), "id": outbound["uuid"],
                "aid": "0", "scy": "auto", "net": "ws", "type": "none",
                "host": outbound["transport"]["headers"]["Host"], "path": outbound["transport"]["path"],
                "tls": "tls", "sni": outbound["tls"]["server_name"],
            }
            links.append("vmess://" + base64.b64encode(json.dumps(profile).encode()).decode("ascii"))
        elif protocol == "shadowsocks":
            credential = f"{outbound['method']}:{outbound['password']}".encode()
            userinfo = base64.urlsafe_b64encode(credential).decode("ascii").rstrip("=")
            links.append(f"ss://{userinfo}@{address}#SmartiWay-shadowsocks")
    return links


def extended_subscription_links(configs: dict) -> list[str]:
    links = []
    userinfo = ":".join(urllib.parse.quote(configs[field], safe="") for field in ("username", "password"))
    host = url_host(configs["server_host"])
    if "mieru" in configs["inbounds"] and configs["client_json"]:
        profile = json.loads(configs["client_json"])["profiles"][0]
        for binding in profile["servers"][0]["portBindings"]:
            protocol = binding.get("protocol", "TCP").upper()
            port = binding.get("portRange") or binding.get("port")
            if protocol not in ("TCP", "UDP") or not port:
                continue
            title = f"SmartiWay-Mieru-{protocol}-{port}"
            params = urllib.parse.urlencode({"profile": title, "port": port, "protocol": protocol})
            links.append(f"mierus://{userinfo}@{host}?{params}#{title}")
    if configs["singbox_json"]:
        for node in json.loads(configs["singbox_json"])["outbounds"]:
            if node["type"] == "ssh":
                port = node["server_port"]
                links.append(f"ssh://{userinfo}@{host}:{port}#SmartiWay-SSH-{port}")
    return links


def tool_version(*args):
    result = run_diagnostic(*args)
    if result is not None and result.returncode == 0:
        lines = (result.stdout or result.stderr).strip().splitlines()
        return lines[0] if lines else None
    return None


def build_3xui_server_status() -> dict:
    total, used, _ = shutil.disk_usage("/")
    fields = {}
    try:
        with open("/proc/meminfo", encoding="ascii") as stream:
            for line in stream:
                key, value = line.split(":", 1)
                if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                    fields[key] = int(value.split()[0]) * 1024
        with open("/proc/uptime", encoding="ascii") as stream:
            uptime = int(float(stream.read().split()[0]))
    except OSError:
        uptime = None
    metrics = MitaCLI.get_metrics()
    traffic = metrics.get("traffic", {})
    return {
        "cpu": None,
        "unavailableMetrics": ["cpu"],
        "panelGuid": CONFIG.get("panel_guid", ""),
        "panelVersion": "SmartiWay",
        "mem": {"current": fields.get("MemTotal", 0) - fields.get("MemAvailable", 0),
                "total": fields.get("MemTotal")},
        "swap": {"current": fields.get("SwapTotal", 0) - fields.get("SwapFree", 0),
                 "total": fields.get("SwapTotal")},
        "disk": {"current": used, "total": total},
        "xray": {"state": SingBoxManager.get_status().lower(),
                 "version": tool_version("sing-box", "version")},
        "uptime": uptime,
        "loads": list(os.getloadavg()) if hasattr(os, "getloadavg") else [],
        "tcpCount": metrics.get("connections", {}).get("CurrEstablished"),
        "udpCount": None,
        "netIO": {"up": None, "down": None},
        "netTraffic": {"sent": traffic.get("UploadBytes"), "recv": traffic.get("DownloadBytes")},
    }


def build_3xui_inbounds_list(server_host: str, meta=None) -> list:
    if meta is None:
        meta = load_users_meta()
    stats = MitaCLI.get_users_stats()
    all_unames = sorted(name for name, record in meta.items() if not record.get("deletion_pending"))
    
    total_up = 0
    total_down = 0
    client_stats_common = []
    
    for i, uname in enumerate(all_unames):
        u_stat = stats.get(uname, {})
        u_meta = meta.get(uname, {})
        u_notes = u_meta.get("notes", "")
        d = parse_byte_size(u_stat.get("30DaysDown", "0"))
        u = parse_byte_size(u_stat.get("30DaysUp", "0"))
        total_down += d
        total_up += u
        client_stats_common.append({
            "id": i + 1,
            "inboundId": 1,
            "enable": True,
            "email": uname,
            "comment": u_notes,
            "notes": u_notes,
            "up": u,
            "down": d,
            "expiryTime": u_meta.get("expiryTime", 0),
            "total": u_meta.get("totalGB", 107374182400),
            "reset": 0
        })

    # Inbound 1: VLESS (Port 443 WS+TLS)
    vless_clients = [
        {
            "id": str(uuid.UUID(meta[uname]["id"])),
            "flow": "",
            "email": uname,
            "comment": meta.get(uname, {}).get("notes", ""),
            "notes": meta.get(uname, {}).get("notes", ""),
            "limitIp": meta.get(uname, {}).get("limitIp", 0),
            "totalGB": meta.get(uname, {}).get("totalGB", 107374182400),
            "expiryTime": meta.get(uname, {}).get("expiryTime", 0),
            "enable": True,
            "tgId": str(meta.get(uname, {}).get("tgId") or meta.get(uname, {}).get("notes", "")),
            "reset": 0
        } for uname in all_unames
    ]
    inbound_vless = {
        "id": 1,
        "up": total_up,
        "down": total_down,
        "total": 0,
        "remark": "smartiway-vless-ws",
        "enable": True,
        "expiryTime": 0,
        "listen": "",
        "port": 443,
        "protocol": "vless",
        "tag": "inbound-vless-443",
        "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"]}),
        "streamSettings": json.dumps({
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": server_host},
            "wsSettings": {"path": "/vless-ws", "headers": {"Host": server_host}}
        }),
        "settings": json.dumps({
            "clients": vless_clients,
            "decryption": "none",
            "fallbacks": []
        }),
        "clientStats": client_stats_common
    }

    # Inbound 2: Trojan (Port 443 WS+TLS)
    trojan_clients = [
        {
            "email": uname,
            "comment": meta.get(uname, {}).get("notes", ""),
            "notes": meta.get(uname, {}).get("notes", ""),
            "limitIp": meta.get(uname, {}).get("limitIp", 0),
            "totalGB": meta.get(uname, {}).get("totalGB", 107374182400),
            "expiryTime": meta.get(uname, {}).get("expiryTime", 0),
            "enable": True,
            "tgId": str(meta.get(uname, {}).get("tgId") or meta.get(uname, {}).get("notes", "")),
            "reset": 0
        } for uname in all_unames
    ]
    inbound_trojan = {
        "id": 2,
        "up": total_up,
        "down": total_down,
        "total": 0,
        "remark": "smartiway-trojan-ws",
        "enable": True,
        "expiryTime": 0,
        "listen": "",
        "port": 443,
        "protocol": "trojan",
        "tag": "inbound-trojan-443",
        "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"]}),
        "streamSettings": json.dumps({
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": server_host},
            "wsSettings": {"path": "/trojan-ws", "headers": {"Host": server_host}}
        }),
        "settings": json.dumps({
            "clients": trojan_clients,
            "fallbacks": []
        }),
        "clientStats": [{**cs, "inboundId": 2} for cs in client_stats_common]
    }

    # Inbound 3: VMess (Port 443 WS+TLS)
    vmess_clients = [
        {
            "id": str(uuid.UUID(meta[uname]["id"])),
            "alterId": 0,
            "email": uname,
            "comment": meta.get(uname, {}).get("notes", ""),
            "notes": meta.get(uname, {}).get("notes", ""),
            "limitIp": meta.get(uname, {}).get("limitIp", 0),
            "totalGB": meta.get(uname, {}).get("totalGB", 107374182400),
            "expiryTime": meta.get(uname, {}).get("expiryTime", 0),
            "enable": True,
            "tgId": str(meta.get(uname, {}).get("tgId") or meta.get(uname, {}).get("notes", "")),
            "reset": 0
        } for uname in all_unames
    ]
    inbound_vmess = {
        "id": 3,
        "up": total_up,
        "down": total_down,
        "total": 0,
        "remark": "smartiway-vmess-ws",
        "enable": True,
        "expiryTime": 0,
        "listen": "",
        "port": 443,
        "protocol": "vmess",
        "tag": "inbound-vmess-443",
        "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"]}),
        "streamSettings": json.dumps({
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": server_host},
            "wsSettings": {"path": "/vmess-ws", "headers": {"Host": server_host}}
        }),
        "settings": json.dumps({
            "clients": vmess_clients
        }),
        "clientStats": [{**cs, "inboundId": 3} for cs in client_stats_common]
    }

    # Inbound 4: Shadowsocks (Port 8388)
    inbound_ss = {
        "id": 4,
        "up": total_up,
        "down": total_down,
        "total": 0,
        "remark": "smartiway-shadowsocks",
        "enable": True,
        "expiryTime": 0,
        "listen": "",
        "port": 8388,
        "protocol": "shadowsocks",
        "tag": "inbound-ss-8388",
        "settings": json.dumps({
            "method": "aes-128-gcm",
            "network": "tcp,udp"
        }),
        "clientStats": [{**cs, "inboundId": 4} for cs in client_stats_common]
    }

    # Inbound 5: Mieru (Port 9000-9010)
    inbound_mieru = {
        "id": 5,
        "up": total_up,
        "down": total_down,
        "total": 0,
        "remark": "smartiway-mieru-proxy",
        "enable": True,
        "expiryTime": 0,
        "listen": "",
        "port": 9000,
        "protocol": "mieru",
        "tag": "inbound-mieru",
        "settings": json.dumps({
            "portRange": "9000-9010",
            "transport": "TCP,UDP",
            "users": all_unames
        }),
        "clientStats": [{**cs, "inboundId": 5} for cs in client_stats_common]
    }

    inbounds = zip(("vless", "trojan", "vmess", "shadowsocks", "mieru"),
                   (inbound_vless, inbound_trojan, inbound_vmess, inbound_ss, inbound_mieru))
    result = []
    for key, inbound in inbounds:
        names = {name for name in all_unames if key in assigned_inbounds(meta[name])}
        rows = [entry for entry in inbound["clientStats"] if entry["email"] in names]
        inbound["clientStats"] = rows
        inbound["up"] = sum(entry["up"] for entry in rows)
        inbound["down"] = sum(entry["down"] for entry in rows)
        settings = json.loads(inbound["settings"])
        if "clients" in settings:
            settings["clients"] = [entry for entry in settings["clients"] if entry["email"] in names]
        if "users" in settings:
            settings["users"] = sorted(names)
        inbound["settings"] = json.dumps(settings)
        result.append(inbound)
    return result

def build_node_inbounds(server_host):
    meta = load_users_meta()
    result = []
    for inbound in build_3xui_inbounds_list(server_host, meta):
        if inbound["id"] not in NODE_INBOUNDS:
            continue
        settings = json.loads(inbound["settings"])
        rows = {row["email"]: row for row in inbound["clientStats"]}
        clients = {client["email"]: client for client in settings.get("clients", [])}
        settings["clients"] = []
        for username, row in rows.items():
            record = meta.get(username)
            if not record or record.get("deletion_pending"):
                continue
            row["enable"] = not record.get("node_disabled", False)
            client = clients.get(username, {"email": username, "comment": record.get("notes", "")})
            sub_id = (VAULT.open(record["node_sub_id_ciphertext"], record["id"] + ":node-sub-id")
                      if record.get("node_sub_id_ciphertext") else record["id"])
            client.update(enable=row["enable"], subId=sub_id,
                          id=protocol_uuid(record))
            for field in ("tgId", "expiryTime", "limitIp", "totalGB"):
                value = record.get(field, 0)
                client[field] = int(value) if re.fullmatch(r"-?[0-9]{1,18}", str(value)) else 0
            row["expiryTime"] = client["expiryTime"]
            row["total"] = client["totalGB"]
            if inbound["protocol"] in ("trojan", "shadowsocks"):
                client["password"] = protocol_secret(record)
            settings["clients"].append(client)
        inbound["settings"] = settings
        inbound["streamSettings"] = json.loads(inbound.get("streamSettings", "{}"))
        inbound["sniffing"] = json.loads(inbound.get("sniffing", "{}"))
        result.append(inbound)
    return result

def build_3xui_openapi_spec(server_host: str) -> dict:
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "3X-UI Compatible REST API",
            "version": "2.0.0",
            "description": f"Universal 3X-UI compatible management API for {server_host}. Compatible with Postman collection, py3xui SDK, and Telegram management bots."
        },
        "servers": [
            {"url": public_origin(), "description": "SmartiWay API"}
        ],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "API Bearer Token configured in Panel Settings"
                }
            }
        },
        "security": [{"bearerAuth": []}],
        "paths": {
            "/login": {
                "post": {
                    "summary": "Login to acquire session cookie or token",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string"}
                                    },
                                    "required": ["username", "password"]
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "Login success"}}
                }
            },
            "/panel/api/inbounds/list": {
                "get": {"summary": "List all inbounds and client statistics (includes client comment/notes)", "responses": {"200": {"description": "Inbounds list"}}}
            },
            "/panel/api/inbounds/get/{id}": {
                "get": {
                    "summary": "Get specific inbound by ID",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "Inbound details"}}
                }
            },
            "/panel/api/inbounds/addClient": {
                "post": {
                    "summary": "Add a client with an optional inbounds array of SmartiWay inbound IDs",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "integer"},
                                        "settings": {"type": "string", "description": "JSON string or object containing clients"}
                                    }
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "Client added successfully"}}
                }
            },
            "/panel/api/inbounds/updateClient/{clientId}": {
                "post": {
                    "summary": "Update client settings, password, or notes/comment",
                    "parameters": [{"name": "clientId", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Client updated successfully"}}
                }
            },
            "/panel/api/inbounds/{id}/delClient/{clientId}": {
                "post": {
                    "summary": "Delete client by inbound ID and clientId/UUID",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                        {"name": "clientId", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "Client deleted successfully"}}
                }
            },
            "/panel/api/inbounds/getClientTraffics/{clientId}": {
                "get": {
                    "summary": "Get client traffic usage by opaque client ID",
                    "parameters": [{"name": "clientId", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Client traffic info"}}
                }
            }
        }
    }


# ---------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        print("HTTP request failed", flush=True)


class APIHandler(BaseHTTPRequestHandler):
    server_version = "UnifiedProxyWebUI/3.0"
    
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_message(self, format, *args):
        # Request targets and arbitrary diagnostics can contain credentials.
        pass

    def log_request(self, code="-", size="-"):
        path = self.path.partition("?")[0]
        if path in ("/", "/login", "/login/browser", "/api/auth/login", "/api/auth/logout"):
            route = path
        elif path.startswith(("/sub/", "/api/sub/")):
            route = "/sub/<token>"
        elif path.startswith("/panel/api/"):
            route = "/panel/api/<route>"
        elif path.startswith("/api/"):
            route = "/api/<route>"
        else:
            route = "<page>"
        method = self.command if self.command in {"GET", "HEAD", "POST", "DELETE"} else "OTHER"
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {method} {route} {code}", flush=True)

    def get_client_ip(self) -> str:
        peer = ipaddress.ip_address(self.client_address[0])
        for network in CONFIG.get("trusted_proxies", []):
            if peer in ipaddress.ip_network(network):
                forwarded = self.headers.get("X-Real-IP", "")
                try:
                    return str(ipaddress.ip_address(forwarded))
                except ValueError:
                    break
        return str(peer)

    def end_headers(self, *, referrer_policy="no-referrer"):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Referrer-Policy", referrer_policy)
        self.send_header("X-Robots-Tag", "noindex")
        super().end_headers()

    def do_HEAD(self):
        self.do_GET()

    def send_json(self, data: dict, status: int = 200, headers: dict = None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error_json(self, message: str, status: int = 400):
        self.send_json({"error": message, "success": False}, status=status)

    def redirect_browser_login(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def get_cookie(self, name: str) -> str:
        cookie_header = self.headers.get("Cookie", "")
        for item in cookie_header.split(";"):
            parts = item.strip().split("=", 1)
            if len(parts) == 2 and parts[0] == name:
                return parts[1]
        return ""

    def send_3xui_json(self, obj=None, msg="", success=True, status=200):
        self.send_json({"success": success, "msg": msg, "obj": obj}, status=status)

    def session_token(self):
        return next((token for name in ("mieru_session", "3x-ui")
                     if (token := self.get_cookie(name)) and get_session(token)), "")

    def authorized_integration(self, path):
        path = path.rstrip("/")
        if (not path.startswith("/panel/api/inbounds/")
                and not (self.command in ("GET", "HEAD") and path == "/panel/api/server/status")
                and not (self.command == "POST" and (path == NODE_UPDATE_PATH or NODE_CLIENT_ROUTES.fullmatch(path)))):
            return False
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return False
        token = header.removeprefix("Bearer ").strip()
        expected = CONFIG.get("api_token", "")
        return bool(expected and token.isascii() and hmac.compare_digest(token, expected))

    def is_authenticated(self, url=None):
        return bool(self.session_token() or (url and self.authorized_integration(url.path)))

    def valid_origin(self):
        origin = self.headers.get("Origin")
        allowed = {public_origin()}
        if not CONFIG.get("public_origin") and get_server_ip() in ("localhost", "127.0.0.1", "::1"):
            allowed.update(f"http://{host}:{CONFIG['port']}" for host in ("localhost", "127.0.0.1", "[::1]"))
        if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            return False
        return origin is None or origin in allowed

    def authorize_change(self, path):
        if self.authorized_integration(path):
            return True
        session = get_session(self.session_token())
        if not session:
            self.send_error_json("Unauthorized", 401)
            return False
        token = self.headers.get("X-CSRF-Token", "")
        if not self.valid_origin() or not token.isascii() or not hmac.compare_digest(session["csrf"], token):
            self.send_error_json("Invalid request verification", 403)
            return False
        return True

    def read_request_body(self, allow_form):
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            raise ValueError("A single Content-Length is required")
        try:
            length = int(self.headers["Content-Length"])
        except ValueError:
            raise ValueError("Invalid Content-Length") from None
        if length < 0 or length > MAX_BODY_BYTES:
            raise OverflowError("Request body is too large")
        if not length:
            return {}
        content_type = self.headers.get_content_type()
        raw = self.rfile.read(length).decode("utf-8")
        if content_type == "application/json":
            data = json.loads(raw)
        elif allow_form and content_type == "application/x-www-form-urlencoded":
            data = {k: v[0] for k, v in urllib.parse.parse_qs(raw, max_num_fields=100).items()}
        else:
            raise TypeError("Unsupported Content-Type")
        if not isinstance(data, dict):
            raise ValueError("Expected an object")
        return data

    def serve_file(self, file_path: str, content_type: str, extra_headers: list = None,
                   *, referrer_policy="no-referrer"):
        if not os.path.exists(file_path):
            self.send_error(404, "File not found")
            return
        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers(referrer_policy=referrer_policy)
            if self.command != "HEAD":
                self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Error reading file: {e}")

    # ---------------------------------------------------------
    # Route Dispatchers
    # ---------------------------------------------------------

    def do_GET(self):
        try:
            url = urllib.parse.urlparse(self.path)
        except ValueError:
            return self.send_error_json("Invalid request target", 400)
        if re.search(r"(?i)(?:^|&)(?:password|pass|pwd|user|username|secret|token|api_token|admin_password)(?:=|&|$)",
                     urllib.parse.unquote_plus(url.query)):
            return self.send_error_json("Credentials are not accepted in query strings", 400)

        path = url.path.rstrip("/")
        if not path:
            path = "/"

        panel_path = get_panel_path()

        if path == "/":
            if self.session_token():
                return self.redirect_browser_login(panel_path)
            return self.serve_file(os.path.join(STATIC_DIR, "login.html"), "text/html; charset=utf-8",
                                   referrer_policy="same-origin")

        # 2. Custom Secret Dashboard Path -> Serves Main Proxy Manager Dashboard UI
        if path == panel_path or (panel_path == "/portal" and path == "/index.html"):
            if not self.is_authenticated(url):
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.end_headers()
                return
            return self.serve_file(os.path.join(STATIC_DIR, "index.html"), "text/html; charset=utf-8")

        elif path in BRAND_ASSETS:
            return self.serve_file(
                os.path.join(STATIC_DIR, "brand", BRAND_ASSETS[path]),
                "image/png",
            )
        elif path.endswith("/app.js") or path == "/app.js":
            return self.serve_file(os.path.join(STATIC_DIR, "app.js"), "application/javascript; charset=utf-8")
        elif path == "/panel.css":
            return self.serve_file(os.path.join(STATIC_DIR, "panel.css"), "text/css; charset=utf-8")
        elif path.endswith("/style.css") or path == "/style.css":
            return self.serve_file(os.path.join(STATIC_DIR, "style.css"), "text/css; charset=utf-8")
        elif path.endswith("/qrcode.min.js") or path == "/qrcode.min.js":
            return self.serve_file(os.path.join(STATIC_DIR, "qrcode.min.js"), "application/javascript; charset=utf-8")

        match = re.fullmatch(r"/sub/([^/]+)(/package)?", path)
        if match:
            return self.handle_subscription(match[1], url, bool(match[2]))
        if path.startswith(("/sub/", "/api/sub/", "/api/smtp-tunnel/package/")):
            return self.send_error_json("Subscription not found", 404)

        # 3X-UI OpenAPI Specification (Public for Postman / Swagger import)
        if path == "/panel/api/openapi.json" or path == "/api/openapi.json":
            return self.send_json(build_3xui_openapi_spec(get_server_ip()))

        # API Auth check
        if path == "/api/auth/me":
            is_auth = self.is_authenticated(url)
            return self.send_json({
                "authenticated": is_auth,
                "username": CONFIG.get("admin_username", "admin") if is_auth else None,
                "panel_path": panel_path,
                "csrf_token": (get_session(self.session_token()) or {}).get("csrf"),
            })

        # Internal Nginx Auth Check
        if path == "/api/auth/nginx-check":
            if self.is_authenticated(url):
                self.send_response(200)
                self.end_headers()
            else:
                self.send_response(401)
                self.end_headers()
            return

        if not self.is_authenticated(url):
            if path.startswith("/panel/api/") or path.startswith("/server/"):
                return self.send_3xui_json(None, "Unauthorized", False, 401)
            return self.send_error_json("Unauthorized", 401)

        # Authenticated APIs
        if path == "/api/nginx/info":
            return self.send_json({
                "success": True,
                **NginxManager.get_info()
            })

        elif path == "/api/status":
            mita_status = MitaCLI.get_status()
            cfg = MitaCLI.get_config()
            metrics = MitaCLI.get_metrics()
            traffic = metrics.get("traffic", {})
            connections = metrics.get("connections", {})
            sing_ports = []
            try:
                with open(SingBoxManager.CONFIG_PATH, encoding="utf-8") as stream:
                    sing_ports = [item["listen_port"] for item in json.load(stream).get("inbounds", [])
                                  if "listen_port" in item]
            except (OSError, ValueError):
                pass
            return self.send_json({
                "success": True,
                "status": mita_status,
                "panel_path": panel_path,
                "public_origin": public_origin(),
                "server_ip": get_server_ip(),
                "services": {
                    "mieru": {"status": mita_status, "version": tool_version("mita", "version")},
                    "sing_box": {"status": SingBoxManager.get_status(),
                                 "version": tool_version("sing-box", "version"), "ports": sing_ports},
                    "whatsapp_proxy": {"status": WhatsAppProxyManager.get_status()},
                    "sshuttle": {"status": SshuttleManager.get_status()},
                    "smtp_tunnel": {"status": SmtpTunnelManager.get_status()},
                    "https": {"status": status_label(unit_running(NginxManager.SERVICE_NAME))},
                },
                "port_bindings": cfg.get("portBindings", []),
                "mtu": cfg.get("mtu"),
                "logging_level": cfg.get("loggingLevel"),
                "total_users": sum(not u.get("deletion_pending") for u in load_users_meta().values()),
                "active_connections": connections.get("CurrEstablished"),
                "download_bytes": traffic.get("DownloadBytes"),
                "upload_bytes": traffic.get("UploadBytes"),
            })

        elif path == "/api/inbounds":
            return self.send_json({"inbounds": inbound_options()})

        elif path == "/api/users":
            stats = MitaCLI.get_users_stats()
            meta = load_users_meta()
            
            users_list = []
            for uname, u_meta in sorted(meta.items()):
                u_stat = stats.get(uname, {})
                
                users_list.append({
                    "name": uname,
                    "id": u_meta["id"],
                    "inbounds": list(assigned_inbounds(u_meta)),
                    "sync_pending": u_meta.get("sync_pending", False),
                    "sync_errors": u_meta.get("sync_errors", []),
                    "notes": u_meta.get("notes", ""),
                    "created_at": u_meta.get("created_at", "-"),
                    "last_active": u_stat.get("lastActive", "-"),
                    "day1_down": u_stat.get("1DayDown", "-"),
                    "day1_up": u_stat.get("1DayUp", "-"),
                    "day7_down": u_stat.get("7DaysDown", "-"),
                    "day7_up": u_stat.get("7DaysUp", "-"),
                    "day30_down": u_stat.get("30DaysDown", "-"),
                    "day30_up": u_stat.get("30DaysUp", "-")
                })
            
            return self.send_json({
                "success": True,
                "users": users_list
            })

        elif (match := re.fullmatch(r"/api/users/([^/]+)/(config|package)", path)):
            meta = load_users_meta()
            uname = resolve_user(meta, match[1])
            if uname is None:
                return self.send_error_json("User not found", 404)
            record = meta[uname]
            if record.get("deletion_pending"):
                return self.send_error_json("User deletion is pending", 409)
            if match[2] == "package":
                return self.send_client_package(uname, record)
            configs = generate_client_configs(uname, record, MitaCLI.get_config(), get_server_ip())
            if "smtp_tunnel" in configs:
                configs["smtp_tunnel"]["download_url"] = f"/api/users/{record['id']}/package"
            return self.send_json({"success": True, "config": configs})

        elif path == "/api/logs":
            logs = MitaCLI.get_logs(80)
            return self.send_json({
                "success": True,
                "logs": logs
            })

        elif path == "/api/dns/test":
            target = "example.com"
            result = run_diagnostic("resolvectl", "query", target, timeout=5)
            resolved = result is not None and result.returncode == 0
            detail = next((line.strip() for line in result.stdout.splitlines()
                           if "Data was acquired" in line or "Information acquired via" in line), "") if resolved else ""
            encryption = re.search(r"encrypted transport:\s*(yes|no)", detail, re.I)
            return self.send_json({
                "success": True, "resolved": resolved,
                "encrypted_transport": encryption[1].lower() == "yes" if encryption else None,
                "test_query": target, "test_info": detail,
            })

        elif path == "/api/settings":
            return self.send_json({
                "success": True,
                "admin_username": CONFIG.get("admin_username", "admin"),
                "server_host_override": CONFIG["server_host_override"],
                "public_origin": public_origin(),
                "panel_path": get_panel_path(),
                "detected_ip": get_server_ip(),
                "port": CONFIG.get("port", 8088),
                "nginx_ui_port": None,
                "http_port": 80,
                "https_port": 443,
                "api_token": CONFIG.get("api_token", "")
            })

        # 3X-UI Status Endpoints
        elif path in ["/server/status", "/panel/api/server/status"]:
            return self.send_3xui_json(build_3xui_server_status())

        # 3X-UI Inbounds List
        elif path == "/panel/api/inbounds/list":
            inbounds = (build_node_inbounds(get_server_ip()) if self.headers.get("X-3x-Master-Push") == "1"
                        else build_3xui_inbounds_list(get_server_ip()))
            return self.send_3xui_json(inbounds)

        # 3X-UI Inbounds Get
        elif path.startswith("/panel/api/inbounds/get/"):
            inbound_id_str = path.split("/")[-1]
            try:
                iid = int(inbound_id_str)
            except Exception:
                iid = 1
            inbounds = build_3xui_inbounds_list(get_server_ip())
            matched = next((ib for ib in inbounds if ib["id"] == iid), inbounds[0] if inbounds else None)
            return self.send_3xui_json(matched)

        # 3X-UI Client Traffics
        elif path.startswith("/panel/api/inbounds/getClientTraffics/"):
            meta = load_users_meta()
            email = self.resolve_integration_user(meta, path.split("/")[-1])
            if email is None or meta[email].get("deletion_pending"):
                return self.send_3xui_json(None, "Client not found", False, 404)
            stats = MitaCLI.get_users_stats()
            u_stat = stats.get(email, {})
            u_meta = meta.get(email, {})
            d = parse_byte_size(u_stat.get("30DaysDown", "0"))
            u = parse_byte_size(u_stat.get("30DaysUp", "0"))
            return self.send_3xui_json({
                "id": 1,
                "inboundId": 1,
                "enable": email in meta,
                "email": email,
                "comment": u_meta.get("notes", ""),
                "notes": u_meta.get("notes", ""),
                "up": u,
                "down": d,
                "expiryTime": u_meta.get("expiryTime", 0),
                "total": u_meta.get("totalGB", 107374182400),
                "reset": 0
            })

        # API Token retrieval
        elif path == "/api/token":
            return self.send_json({
                "success": True,
                "api_token": CONFIG.get("api_token", ""),
                "base_url": public_origin()
            })

        if path.startswith("/panel/api/") or path.startswith("/server/"):
            return self.send_3xui_json(None, "Endpoint not found", False, 404)
        self.send_error_json("Endpoint not found", 404)

    # ---------------------------------------------------------
    # Subscription Request Handler
    # ---------------------------------------------------------
    def send_payload(self, content, content_type, filename=None, headers=None):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def send_client_package(self, username, record):
        if "smtp" not in assigned_inbounds(record):
            return self.send_error_json("SMTP Tunnel is not assigned", 404)
        payload = SmtpTunnelManager.build_client_zip(username, protocol_secret(record), get_server_ip())
        return self.send_payload(payload, "application/zip", "smartiway-smtp-tunnel.zip")

    def handle_subscription(self, token, url, package=False):
        meta = load_users_meta()
        username = resolve_subscription(meta, token)
        if username is None:
            return self.send_error_json("Subscription not found", 404)
        record = meta[username]
        if package:
            return self.send_client_package(username, record)
        configs = generate_client_configs(username, record, MitaCLI.get_config(), get_server_ip())
        formats = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        fmt = formats.get("format", [""])[0]
        if set(formats) - {"format"} or len(formats.get("format", [])) > 1:
            return self.send_error_json("Invalid subscription query", 400)
        client = self.headers.get("X-Client", "").strip().lower()
        agent = self.headers.get("User-Agent", "").lower()
        client_formats = {
            "shadowrocket": "shadowrocket", "incy": "extended", "happ": "base64", "streisand": "base64",
            "mihomo": "clash", "clash": "clash", "stash": "clash", "sing-box": "sing-box",
        }
        client_format = client_formats.get(client) or next(
            (response_format for name, response_format in client_formats.items() if name in agent), None,
        )
        browser_navigation = (self.headers.get("Sec-Fetch-Mode") == "navigate"
                              and self.headers.get("Sec-Fetch-Dest") == "document")
        fmt = fmt or client_format or ("web" if browser_navigation else "base64")
        profile_headers = {
            "Vary": "User-Agent, X-Client, Sec-Fetch-Mode, Sec-Fetch-Dest",
            "Profile-Title": "SmartiWay",
            "Profile-Update-Interval": "24",
            "Profile-Web-Page-Url": configs["subscription"]["url"] + "?format=web",
        }
        if fmt in ("raw", "base64", "extended"):
            links = subscription_share_links(configs["singbox_json"]) if configs["singbox_json"] else []
            if fmt == "extended" or client_format in ("extended", "shadowrocket"):
                links.extend(extended_subscription_links(configs))
            if not links:
                return self.send_error_json("No assigned inbound supports this format", 404)
            payload = "\n".join(links) + "\n"
            if fmt != "raw":
                payload = base64.b64encode(payload.encode())
            return self.send_payload(payload, "text/plain; charset=utf-8", headers=profile_headers)
        if fmt in ("clash", "yaml", "shadowrocket"):
            if not configs["clash_yaml"]:
                return self.send_error_json("No assigned inbound supports this format", 404)
            filename = None if fmt == "shadowrocket" else "smartiway.yaml"
            return self.send_payload(configs["clash_yaml"], "application/yaml", filename, profile_headers)
        if fmt == "sing-box":
            if not configs["singbox_json"]:
                return self.send_error_json("No assigned inbound supports this format", 404)
            return self.send_payload(configs["singbox_json"], "application/json", "smartiway-sing-box.json",
                                     profile_headers)
        if fmt == "mieru":
            if not configs["client_json"]:
                return self.send_error_json("No assigned inbound supports this format", 404)
            return self.send_payload(configs["client_json"], "application/json", "smartiway-mieru.json")
        if fmt == "json":
            return self.send_json({"configs": configs})
        if fmt not in ("", "web"):
            return self.send_error_json("Unknown subscription format", 400)
        return self.send_payload(render_subscription_page(configs, url.path + "/package"),
                                 "text/html; charset=utf-8", headers=profile_headers)

    def do_POST(self):
        try:
            url = urllib.parse.urlparse(self.path)
        except ValueError:
            return self.send_error_json("Invalid request target", 400)
        path = url.path.rstrip("/")
        browser_login = path == "/login/browser"
        login = browser_login or path in ("/login", "/api/auth/login")
        node_update = bool(re.fullmatch(r"/panel/api/clients/update/[^/]+", path))
        ids = None
        if node_update:
            raw_ids = re.fullmatch(r"inboundIds=([1-4](?:(?:,|%2[cC])[1-4]){0,3})", url.query)
            if raw_ids:
                ids = [int(value) for value in urllib.parse.unquote(raw_ids[1]).split(",")]
        if url.query and ids is None:
            return self.send_error_json("Query parameters are not accepted here", 400)
        if login:
            if not self.valid_origin() or (browser_login and not self.headers.get("Origin")):
                return self.send_error_json("Invalid request origin", 403)
            if browser_login and self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.send_error_json("Unsupported Content-Type", 415)
        elif not self.authorize_change(path):
            return
        try:
            empty_node_call = (path in (NODE_UPDATE_PATH, "/panel/api/clients/onlines", "/panel/api/clients/lastOnline")
                               or re.fullmatch(r"/panel/api/clients/del/[^/]+", path))
            if empty_node_call and not self.headers.get("Content-Length") and not self.headers.get("Transfer-Encoding"):
                data = {}
            else:
                data = self.read_request_body(browser_login or path == "/login" or self.authorized_integration(path))
        except OverflowError:
            return self.send_error_json("Request body is too large", 413)
        except TypeError:
            return self.send_error_json("Unsupported Content-Type", 415)
        except (ValueError, OSError):
            return self.send_error_json("Invalid request body", 400)

        if login:
            with CONFIG_LOCK:
                return self.login(path, data)
        if path == "/api/settings":
            with CONFIG_LOCK:
                return self.update_settings(data)
        if path == NODE_UPDATE_PATH:
            return self.queue_node_core_update(data)
        with USER_CHANGES_LOCK:
            if self.authorized_integration(path) or get_session(self.session_token()):
                if NODE_CLIENT_ROUTES.fullmatch(path):
                    return self.mutate_node_client(path, data, ids)
                return self.mutate(path, data)
            return self.send_error_json("Unauthorized", 401)

    def queue_node_core_update(self, data):
        if not self.authorized_integration(NODE_UPDATE_PATH):
            return self.send_3xui_json(None, "A node API token is required", False, 403)
        if data not in ({}, {"dev": "false"}):
            return self.send_3xui_json(None, "Only stable sing-box updates are supported", False, 400)
        if not os.path.isfile(NODE_UPDATE_PERMISSION):
            return self.send_3xui_json(None, "Remote sing-box updates are disabled on this node", False, 403)
        worker = os.path.join(BASE_DIR, "update_sing_box.py")
        result = run_diagnostic(
            "systemd-run", "--quiet", "--no-block", "--collect", "--unit=smartiway-stack-core-update",
            "--property=RuntimeMaxSec=420", sys.executable, worker,
        )
        if result is None or result.returncode:
            return self.send_3xui_json(None, "Could not queue sing-box update; check for an existing job", False, 503)
        return self.send_3xui_json(None, "Stable sing-box update queued")

    def login(self, path, data):
        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            if path == "/login/browser":
                return self.redirect_browser_login("/?login_error=invalid")
            return self.send_error_json("Invalid admin username or password", 401)
        username = username.strip()
        client_ip = self.get_client_ip()
        if not login_allowed(client_ip, username):
            if path == "/login/browser":
                return self.redirect_browser_login("/?login_error=limited")
            return self.send_error_json("Too many login attempts. Try again later.", 429)
        if username == CONFIG.get("admin_username") and verify_password(password, CONFIG):
            record_login_success(client_ip, username)
            if not CONFIG["admin_password_hash"].startswith("$argon2id$"):
                updated = dict(CONFIG)
                set_admin_password(updated, password)
                save_config(updated)
                CONFIG.update(updated)
                CONFIG.pop("admin_salt", None)
            token = create_session(username)
            max_age = CONFIG.get('session_timeout_days', 7) * 86400
            cookie_val = f"3x-ui={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age}"
            cookie_val2 = f"mieru_session={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age}"

            if path == "/login/browser":
                return self.redirect_browser_login(get_panel_path(), cookie_val2)
            if path == "/login":
                return self.send_json({
                    "success": True,
                    "msg": "Login success",
                    "obj": {
                        "csrf_token": get_session(token)["csrf"]
                    }
                }, headers={"Set-Cookie": cookie_val})
            else:
                return self.send_json({
                    "success": True,
                    "message": "Login successful",
                    "panel_path": get_panel_path(),
                    "csrf_token": get_session(token)["csrf"]
                }, headers={"Set-Cookie": cookie_val2})
        else:
            if path == "/login/browser":
                return self.redirect_browser_login("/?login_error=invalid")
            if path == "/login":
                return self.send_json({
                    "success": False,
                    "msg": "Invalid username or password",
                    "obj": None
                }, status=401)
            else:
                return self.send_error_json("Invalid admin username or password", 401)

    def mutate_node_client(self, path, data, update_ids):
        prefix = "/panel/api/clients/"
        action = path.removeprefix(prefix)
        meta = load_users_meta()
        if action in ("onlines", "lastOnline"):
            stats = MitaCLI.get_users_stats()
            return self.send_3xui_json({} if action == "lastOnline" else [
                username for username, record in meta.items()
                if not record.get("deletion_pending") and not record.get("node_disabled")
                and stats.get(username, {}).get("lastActive")
                and set(NODE_INBOUNDS.values()).intersection(assigned_inbounds(record))
            ])

        attaching = action == "add" or action.endswith("/attach")
        detaching = action.startswith("del/") or action.endswith("/detach")
        client = data.get("client", data) if attaching else data
        if not isinstance(client, dict):
            return self.send_3xui_json(None, "Invalid client data", False, 400)
        if action == "add":
            username = client.get("email")
        elif action.endswith(("/attach", "/detach")):
            username = urllib.parse.unquote(action.rsplit("/", 1)[0])
        else:
            username = urllib.parse.unquote(action.split("/", 1)[1])
        if not valid_account_name(username) or client.get("email", username) != username:
            return self.send_3xui_json(None, "Invalid client identity", False, 400)

        existing = meta.get(username)
        if existing and existing.get("deletion_pending"):
            if detaching and set(NODE_INBOUNDS.values()).intersection(assigned_inbounds(existing)):
                return self.delete_record(meta, username, integration=True)
            return self.send_3xui_json(None, "Client deletion is pending", False, 409)
        if existing is None and action != "add":
            return self.send_3xui_json(None, "Client not found", False, 404)
        if existing is None and any(entry.get("name") == username for entry in MitaCLI.get_config().get("users", [])):
            return self.send_3xui_json(None, "Client name belongs to an unmanaged account", False, 409)

        current = set(assigned_inbounds(existing)) if existing else set()
        node_protocols = set(NODE_INBOUNDS.values())
        ids = data.get("inboundIds") if attaching or action.endswith("/detach") else update_ids
        if action.startswith("del/"):
            targets = current & node_protocols
        elif ids is None and not attaching and not detaching:
            targets = current & node_protocols
        elif isinstance(ids, list) and 1 <= len(ids) <= len(NODE_INBOUNDS) and all(
            type(inbound_id) is int and inbound_id in NODE_INBOUNDS for inbound_id in ids
        ):
            targets = {NODE_INBOUNDS[inbound_id] for inbound_id in ids}
        else:
            return self.send_3xui_json(None, "Invalid inbound IDs", False, 400)
        if detaching and current.intersection(targets):
            targets &= current
        if not targets or (not attaching and not targets <= current):
            if detaching and not current.intersection(targets):
                if existing.get("sync_pending"):
                    return self.sync_response(meta, username, "Client detached", integration=True)
                return self.send_3xui_json(None, "Client detached")
            return self.send_3xui_json(None, "Client is not attached to the requested inbounds", False, 404)
        if detaching:
            remaining = current - targets
            if not remaining:
                return self.delete_record(meta, username, integration=True)
            existing["inbounds"] = [key for key in INBOUND_LABELS if key in remaining]
            existing["singbox_sync_pending"] = True
            return self.sync_response(meta, username, "Client detached", integration=True)

        proposed_uuid = client.get("id")
        if proposed_uuid and targets.intersection(("vless", "vmess")):
            try:
                proposed_uuid = str(uuid.UUID(proposed_uuid))
            except (TypeError, ValueError, AttributeError):
                return self.send_3xui_json(None, "Invalid client UUID", False, 400)
        else:
            proposed_uuid = None
        if proposed_uuid and any(name != username and not record.get("deletion_pending")
                                 and protocol_uuid(record) == proposed_uuid for name, record in meta.items()):
            return self.send_3xui_json(None, "Client UUID is in use", False, 409)
        password = client.get("password") if targets.intersection(("trojan", "shadowsocks")) else None
        if password not in (None, "") and not valid_protocol_secret(password):
            return self.send_3xui_json(None, "Invalid client password", False, 400)
        if targets.intersection(("trojan", "shadowsocks")) and not (password or existing):
            return self.send_3xui_json(None, "Client password required for this inbound", False, 400)
        if existing:
            if (attaching and proposed_uuid and current.intersection(("vless", "vmess"))
                    and proposed_uuid != protocol_uuid(existing)):
                return self.send_3xui_json(None, "Client UUID differs from an existing assignment", False, 409)
            if (password and password != protocol_secret(existing)
                    and (current - node_protocols or attaching and current.intersection(("trojan", "shadowsocks")))):
                return self.send_3xui_json(None, "Client password differs from an existing assignment", False, 409)
        if "enable" in client and type(client["enable"]) is not bool:
            return self.send_3xui_json(None, "Invalid client enable state", False, 400)
        sub_id = client.get("subId")
        if sub_id and (not isinstance(sub_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sub_id)):
            return self.send_3xui_json(None, "Invalid subscription identifier", False, 400)

        record = existing if existing is not None else make_user_record(username, "")
        if existing is None:
            store_protocol_secret(record, password or secrets.token_urlsafe(24))
            rotate_subscription(record)
            meta[username] = record
        elif password:
            store_protocol_secret(record, password)
        if proposed_uuid:
            record["uuid_ciphertext"] = VAULT.seal(proposed_uuid, record["id"] + ":uuid")
        if sub_id:
            record["node_sub_id_ciphertext"] = VAULT.seal(sub_id, record["id"] + ":node-sub-id")
        if "enable" in client:
            record["node_disabled"] = not client["enable"]
        record["inbounds"] = [key for key in INBOUND_LABELS if key in current | targets]
        self.update_client_metadata(record, client)
        return self.sync_response(meta, username, "Client synchronized", integration=True)

    def mutate(self, path, data):
        if path == "/api/auth/logout":
            token = self.session_token()
            destroy_session(token)
            cookie_name = "3x-ui" if token == self.get_cookie("3x-ui") else "mieru_session"
            cookie_val = f"{cookie_name}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
            return self.send_json({
                "success": True,
                "message": "Logged out"
            }, headers={"Set-Cookie": cookie_val})

        if path == "/api/nginx/save":
            new_cfg = data.get("config_content", "")
            ok, msg = NginxManager.save_config(new_cfg)
            if ok:
                return self.send_json({"success": True, "message": msg})
            return self.send_error_json(msg, 400)

        elif path == "/api/nginx/action":
            action = data.get("action", "")
            try:
                if action == "reload":
                    chk = NginxManager.check_config()
                    if chk is None or chk.returncode != 0:
                        return self.send_error_json("Nginx configuration check failed.", 400)
                    subprocess.run(["systemctl", "reload", NginxManager.SERVICE_NAME], check=True, timeout=5)
                    return self.send_json({"success": True, "message": "Nginx tested and reloaded successfully!"})
                elif action == "restart":
                    subprocess.run(["systemctl", "restart", NginxManager.SERVICE_NAME], check=True, timeout=5)
                    return self.send_json({"success": True, "message": "Nginx service restarted!"})
                elif action == "certbot_check":
                    res = subprocess.run(["certbot", "certificates"], capture_output=True, text=True, timeout=15)
                    out = (res.stdout or "") + "\n" + (res.stderr or "")
                    if res.returncode != 0:
                        return self.send_error_json("Could not list Certbot certificates.", 503)
                    return self.send_json({"success": True, "message": "Certbot SSL status checked", "output": out.strip()})
                else:
                    return self.send_error_json("Unknown Nginx action", 400)
            except Exception as e:
                return self.send_error_json(str(e), 500)

        elif path == "/api/users":
            username, password = data.get("name"), data.get("password")
            notes = data.get("notes", "")
            if not valid_account_name(username) or not valid_protocol_secret(password) or not isinstance(notes, str):
                return self.send_error_json("Invalid username, password or notes")
            meta = load_users_meta()
            if username in meta or any(user.get("name") == username for user in MitaCLI.get_config().get("users", [])):
                return self.send_error_json("User already exists", 409)
            record = make_user_record(username, notes.strip())
            if "inbounds" in data:
                try:
                    record["inbounds"] = validate_inbound_selection(data["inbounds"], username)
                except ValueError as error:
                    return self.send_error_json(str(error))
            store_protocol_secret(record, password)
            rotate_subscription(record)
            meta[username] = record
            return self.sync_response(meta, username, "User created", created=True)

        elif (match := re.fullmatch(r"/api/users/([^/]+)/(password|subscription|sync)", path)):
            meta = load_users_meta()
            username = resolve_user(meta, match[1])
            if username is None:
                return self.send_error_json("User not found", 404)
            record = meta[username]
            operation = match[2]
            if operation == "sync":
                return self.sync_response(meta, username, "User synchronized")
            if record.get("deletion_pending"):
                return self.send_error_json("User deletion is pending", 409)
            if operation == "subscription":
                action = data.get("action")
                if action == "rotate":
                    rotate_subscription(record)
                elif action == "revoke":
                    record.pop("subscription_ciphertext", None)
                    record.pop("subscription_digest", None)
                else:
                    return self.send_error_json("Invalid subscription action")
                save_users_meta(meta)
                return self.send_json({"success": True})
            password, notes = data.get("password", ""), data.get("notes")
            if not isinstance(password, str) or (password and not valid_protocol_secret(password)) or (
                notes is not None and not isinstance(notes, str)
            ) or (not password and notes is None):
                return self.send_error_json("Invalid password or notes")
            if notes is not None:
                record["notes"] = notes.strip()
            if password:
                store_protocol_secret(record, password)
                return self.sync_response(meta, username, "User credentials updated")
            save_users_meta(meta)
            return self.send_json({"success": True, "message": "User notes updated"})

        elif path in ("/api/server/reload", "/api/server/restart"):
            restarting = path.endswith("/restart")
            operations = {
                "Mieru": (unit_running(MitaCLI.SERVICE_NAME), MitaCLI.restart_server if restarting else MitaCLI.reload_server),
                "sing-box": (unit_running(SingBoxManager.SERVICE_NAME), SingBoxManager.sync_all_users),
            }
            completed, failed = [], []
            for name, (active, operation) in operations.items():
                if active:
                    try:
                        operation()
                        completed.append(name)
                    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                        failed.append(name)
            units = [("SMTP Tunnel", SmtpTunnelManager.SERVICE_NAME), ("WhatsApp relay", WhatsAppProxyManager.SERVICE_NAME)]
            if restarting:
                units.append(("SSH", SshuttleManager.SERVICE_NAME))
            for name, unit in units:
                if unit_running(unit):
                    result = run_diagnostic("systemctl", "restart", unit, timeout=8)
                    (completed if result is not None and result.returncode == 0 else failed).append(name)
            if failed:
                return self.send_error_json("Could not reload " + ", ".join(failed), 503)
            if not completed:
                return self.send_error_json("No managed proxy services are running.", 409)
            return self.send_json({"success": True, "message": "Reloaded " + ", ".join(completed)})

        elif path == "/panel/api/inbounds/addClient":
            clients = self.integration_clients(data)
            if not clients:
                return self.send_3xui_json(None, "Invalid client data", False, 400)
            meta = load_users_meta()
            existing = set(meta) | {entry.get("name") for entry in MitaCLI.get_config().get("users", [])}
            additions = {}
            for client in clients:
                username = client.get("email") or client.get("name") or client.get("username")
                password = client.get("password") or client.get("id") or secrets.token_urlsafe(24)
                if not valid_account_name(username) or not valid_protocol_secret(password):
                    return self.send_3xui_json(None, "Invalid client name or password", False, 400)
                if username in existing or username in additions:
                    return self.send_3xui_json(None, "Client already exists", False, 409)
                record = make_user_record(username, "")
                if "inbounds" in client or "inbounds" in data:
                    try:
                        record["inbounds"] = validate_inbound_selection(client.get("inbounds", data.get("inbounds")), username)
                    except ValueError as error:
                        return self.send_3xui_json(None, str(error), False, 400)
                self.update_client_metadata(record, client)
                store_protocol_secret(record, password)
                rotate_subscription(record)
                additions[username] = record
            meta.update(additions)
            save_users_meta(meta)
            failed = [name for name in additions if UnifiedUserManager.sync_user(meta, name)]
            if failed:
                return self.send_3xui_json(None, "Client configuration saved. Service synchronization pending.", False, 503)
            return self.send_3xui_json(None, "Clients added successfully")

        elif (match := re.fullmatch(r"/panel/api/inbounds/updateClient/([^/]+)", path)):
            meta = load_users_meta()
            username = self.resolve_integration_user(meta, match[1])
            clients = self.integration_clients(data)
            if username is None or meta[username].get("deletion_pending"):
                return self.send_3xui_json(None, "Client not found", False, 404)
            if len(clients) != 1:
                return self.send_3xui_json(None, "Expected one client", False, 400)
            client, record = clients[0], meta[username]
            if client.get("email", username) != username or client.get("name", username) != username:
                return self.send_3xui_json(None, "Client identity does not match", False, 400)
            password = client.get("password")
            if password is not None and not valid_protocol_secret(password):
                return self.send_3xui_json(None, "Invalid client password", False, 400)
            self.update_client_metadata(record, client)
            if password is not None:
                store_protocol_secret(record, password)
            if password is not None or record.get("sync_pending"):
                return self.sync_response(meta, username, "Client updated", integration=True)
            save_users_meta(meta)
            return self.send_3xui_json(None, "Client updated")

        elif (match := re.fullmatch(r"/panel/api/inbounds/[0-9]+/delClient/([^/]+)", path)):
            meta = load_users_meta()
            username = self.resolve_integration_user(meta, match[1])
            if username is None:
                return self.send_3xui_json(None, "Client not found", False, 404)
            return self.delete_record(meta, username, integration=True)

        # 3X-UI Onlines & LastOnline
        elif path in ["/panel/api/inbounds/onlines", "/panel/api/inbounds/lastOnline"]:
            meta = load_users_meta()
            stats = MitaCLI.get_users_stats()
            active_users = [u for u in meta if stats.get(u, {}).get("lastActive")]
            return self.send_3xui_json(active_users)

        # 3X-UI Reset Client Traffic
        elif re.fullmatch(r"/panel/api/inbounds/[0-9]+/resetClientTraffic/[0-9a-f-]+", path) or path in ["/panel/api/inbounds/resetAllTraffics", "/panel/api/inbounds/resetAllClientTraffics"]:
            return self.send_3xui_json(None, "Traffic reset successfully", True)

        # API Token Regenerate
        elif path == "/api/token/regenerate":
            new_token = "3xui_" + secrets.token_hex(28)
            with CONFIG_LOCK:
                save_config(dict(CONFIG, api_token=new_token))
                CONFIG["api_token"] = new_token
            return self.send_json({
                "success": True,
                "api_token": new_token,
                "message": "API Token regenerated successfully"
            })

        if path.startswith("/panel/api/"):
            return self.send_3xui_json(None, "Endpoint not found", False, 404)
        self.send_error_json("Endpoint not found", 404)

    @staticmethod
    def integration_clients(data):
        try:
            settings = data.get("settings", data)
            if isinstance(settings, str):
                settings = json.loads(settings)
            if not isinstance(settings, dict):
                return []
            clients = settings.get("clients", [settings] if "email" in settings else [])
            if isinstance(clients, list) and all(isinstance(client, dict) for client in clients):
                return clients
        except ValueError:
            pass
        return []

    @staticmethod
    def resolve_integration_user(meta, client_id):
        try:
            return resolve_user(meta, uuid.UUID(client_id).hex)
        except ValueError:
            return None

    @staticmethod
    def update_client_metadata(record, client):
        for key in ("comment", "notes", "remark", "tgId"):
            if key in client:
                record["notes"] = str(client[key] or "").strip()
                break
        for key in ("tgId", "expiryTime", "totalGB", "limitIp"):
            if key in client and isinstance(client[key], (str, int)):
                record[key] = client[key]

    def sync_response(self, meta, username, message, integration=False, created=False):
        record = meta[username]
        record["sync_pending"] = True
        save_users_meta(meta)
        errors = UnifiedUserManager.sync_user(meta, username)
        if errors:
            message = "Configuration saved. Service synchronization pending: " + ", ".join(errors)
        status = 503 if errors else 201 if created else 200
        if integration:
            return self.send_3xui_json(None, message, not errors, status)
        return self.send_json({
            "success": not errors, "message": message, "error": message if errors else None,
        }, status)

    def delete_record(self, meta, username, integration=False):
        record = meta[username]
        record["deletion_pending"] = True
        record.pop("subscription_digest", None)
        record.pop("subscription_ciphertext", None)
        return self.sync_response(meta, username, "User deleted", integration)

    def update_settings(self, data):
        if not get_session(self.session_token()):
            return self.send_error_json("Unauthorized", 401)
        new_username = data.get("admin_username", CONFIG["admin_username"])
        new_password = data.get("admin_password", "")
        host = data.get("server_host_override", CONFIG["server_host_override"])
        panel = data.get("panel_path", get_panel_path())
        if not isinstance(new_username, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,80}", new_username):
            return self.send_error_json("Invalid administrator username")
        if not isinstance(new_password, str) or (new_password and not valid_protocol_secret(new_password)):
            return self.send_error_json("Invalid new password")
        if not isinstance(host, str) or (host and not valid_server_host(host)):
            return self.send_error_json("Invalid server hostname")
        if not valid_panel_path(panel):
            return self.send_error_json("Invalid panel path")
        changing_credentials = bool(new_password or new_username != CONFIG["admin_username"])
        if changing_credentials:
            client_ip = self.get_client_ip()
            if not login_allowed(client_ip, CONFIG["admin_username"]):
                return self.send_error_json("Too many verification attempts", 429)
            if not verify_password(data.get("current_password"), CONFIG):
                return self.send_error_json("Current administrator password is incorrect", 403)
            record_login_success(client_ip, CONFIG["admin_username"])
        updated = dict(CONFIG, admin_username=new_username, server_host_override=host, panel_path=panel)
        if new_password:
            set_admin_password(updated, new_password)
        if changing_credentials:
            with SESSIONS_LOCK:
                save_config(updated)
                CONFIG.update(updated)
                if new_password:
                    CONFIG.pop("admin_salt", None)
                SESSIONS.clear()
        else:
            save_config(updated)
            CONFIG.update(updated)
        return self.send_json({
            "success": True, "panel_path": panel, "sign_in_again": changing_credentials,
            "message": "Settings saved successfully",
        })

    def do_DELETE(self):
        try:
            url = urllib.parse.urlparse(self.path)
        except ValueError:
            return self.send_error_json("Invalid request target", 400)
        if url.query:
            return self.send_error_json("Query parameters are not accepted here", 400)
        if not self.authorize_change(url.path):
            return
        match = re.fullmatch(r"/api/users/([^/]+)", url.path)
        if not match:
            return self.send_error_json("Endpoint not found", 404)
        with USER_CHANGES_LOCK:
            if not get_session(self.session_token()):
                return self.send_error_json("Unauthorized", 401)
            meta = load_users_meta()
            username = resolve_user(meta, match[1])
            if username is None:
                return self.send_error_json("User not found", 404)
            return self.delete_record(meta, username)


def server_host_url(host: str) -> str:
    return host

# ---------------------------------------------------------
# Server Lifecycle
# ---------------------------------------------------------

def run_server():
    host = CONFIG.get("host", "0.0.0.0")
    port = int(CONFIG.get("port", 8088))
    
    server = ThreadedHTTPServer((host, port), APIHandler)
    print(f"[*] Unified Proxy Manager Web UI running on http://{host}:{port}")
    print(f"[*] Server Domain / Host: {get_server_ip()}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
    finally:
        server.server_close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SmartiWay panel and offline credential management")
    parser.add_argument("command", nargs="?", default="serve",
                        choices=["serve", "init-admin", "reset-admin", "migrate-credentials"])
    parser.add_argument("--password-file", type=argparse.FileType("r"),
                        help="Read the new administrator password from a private file")
    options = parser.parse_args()
    if options.command in ("init-admin", "reset-admin"):
        initialized = bool(CONFIG.get("admin_password_hash"))
        if initialized != (options.command == "reset-admin"):
            parser.error("Use init-admin for a new instance and reset-admin for an existing instance.")
        if options.password_file:
            if os.fstat(options.password_file.fileno()).st_mode & 0o077:
                parser.error("Password file must be private (mode 0600).")
            with options.password_file as stream:
                password = stream.read(260).rstrip("\r\n")
            confirmed = password
        else:
            password = getpass.getpass("New administrator password: ")
            confirmed = getpass.getpass("Confirm password: ")
        if not valid_protocol_secret(password) or password != confirmed:
            parser.error("Use 10–256 characters without control characters and confirm the password.")
        if not initialized:
            if load_users_meta():
                parser.error("Migrate existing user data before initializing this instance.")
            VAULT.initialize()
        set_admin_password(CONFIG, password)
        CONFIG["api_token"] = "3xui_" + secrets.token_hex(28)
        save_config(CONFIG)
        print("Administrator credentials saved. Restart the panel to apply them.")
    elif options.command == "migrate-credentials":
        if not load_users_meta():
            VAULT.initialize()
        try:
            print(f"Migrated {migrate_credentials()} user record(s).")
        except (ValueError, KeyError) as error:
            parser.error(str(error))
    else:
        try:
            if not CONFIG.get("admin_password_hash") or (
                not CONFIG["admin_password_hash"].startswith("$argon2id$") and verify_password("admin", CONFIG)
            ):
                raise ValueError("Configure administrator credentials with init-admin or reset-admin.")
            validate_runtime_config()
            validate_user_store(load_users_meta())
            if not CONFIG.get("panel_guid"):
                CONFIG["panel_guid"] = str(uuid.uuid4())
                save_config(CONFIG)
        except (ValueError, KeyError) as error:
            parser.error(str(error))
        run_server()
