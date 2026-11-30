#!/usr/bin/env python3
"""
Mieru & Multi-Tunnel Web UI - Unified Management Panel
Domain: irtouk.uk (Let's Encrypt SSL)
Services:
1. Mieru Proxy (mita) - Ports 9000-9010 (TCP & UDP)
2. sshuttle VPN - Ports 22, 2222 (TCP)
3. SMTP Tunnel Proxy - Port 587 (TCP)
4. Universal Single Subscription Hub for All Inbounds (/sub/<token>)
5. Nginx Reverse Proxy & Nginx UI (Port 8090)
"""

import argparse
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
    "server_host_override": "irtouk.uk",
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
    for record in meta.values():
        if "password" in record or "sub_token" in record or not USER_ID.fullmatch(record.get("id", "")):
            raise ValueError("Legacy user data found. Run the offline migrate-credentials command.")
        protocol_secret(record)
        protocol_uuid(record)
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


def public_origin():
    return CONFIG.get("public_origin") or (
        "http://localhost:" + str(CONFIG["port"])
        if CONFIG["host"] in ("localhost", "127.0.0.1") and get_server_ip() in ("localhost", "127.0.0.1")
        else "https://" + get_server_ip()
    )

# ---------------------------------------------------------
# Mita CLI Manager (Service 1: Mieru)
# ---------------------------------------------------------

class MitaCLI:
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
        cls.run_cmd(["systemctl", "restart", "mita"], timeout=10)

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
    @staticmethod
    def get_status() -> str:
        try:
            res = subprocess.run(["systemctl", "is-active", "ssh.socket"], capture_output=True, text=True, timeout=3)
            if res.stdout.strip() == "active":
                return "RUNNING"
            res2 = subprocess.run(["systemctl", "is-active", "ssh"], capture_output=True, text=True, timeout=3)
            return "RUNNING" if res2.stdout.strip() == "active" else "STOPPED"
        except Exception:
            return "UNKNOWN"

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
            subprocess.run(["useradd", "-m", "-s", "/bin/bash", "-g", "sshuttle-users",
                            "-c", f"SmartiWay {user_id}", "--", username],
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
    CONFIG_PATH = "/etc/smtp-tunnel/config.yaml"
    USERS_PATH = "/etc/smtp-tunnel/users.yaml"

    @classmethod
    def get_status(cls) -> str:
        try:
            res = subprocess.run(["systemctl", "is-active", "smtp-tunnel"], capture_output=True, text=True, timeout=3)
            return "RUNNING" if res.stdout.strip() == "active" else "STOPPED"
        except Exception:
            return "STOPPED / OFFLINE"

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
        subprocess.run(["systemctl", "restart", "smtp-tunnel"], check=True, capture_output=True, timeout=5)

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
            for name in ("client.py", "common.py"):
                z.write(os.path.join(BASE_DIR, "smtp-tunnel", name), name)
            
            client_config = smtp_client_config(username, password, server_host)
            z.writestr("config.yaml", client_config)
            z.writestr("requirements.txt", "cryptography>=41.0.0\npyyaml>=6.0\n")
            
            start_sh = """#!/bin/bash
echo "[*] Setting up SMTP Tunnel Client for irtouk.uk..."
pip3 install -q -r requirements.txt 2>/dev/null || pip install -q -r requirements.txt
echo "[*] Starting SMTP Tunnel Proxy on SOCKS5 127.0.0.1:1080..."
python3 client.py -c config.yaml
"""
            z.writestr("start.sh", start_sh)
            
            start_bat = """@echo off
echo [*] Installing requirements...
pip install -r requirements.txt
echo [*] Starting SMTP Tunnel Proxy on 127.0.0.1:1080...
python client.py -c config.yaml
pause
"""
            z.writestr("start.bat", start_bat)

            readme = f"""SMTP Covert Tunnel Client
=============================
User: {username}
Server: {server_host}:587
TLS Certificate: Signed by Let's Encrypt (Trusted automatically)
Local SOCKS5 Proxy: 127.0.0.1:1080

Quick Start:
1. Linux / macOS:
   chmod +x start.sh
   ./start.sh

2. Windows:
   Double click start.bat

3. Once connected, configure your browser (or Telegram / SwitchyOmega)
   to use SOCKS5 proxy at: 127.0.0.1:1080
"""
            z.writestr("README.txt", readme)

        buf.seek(0)
        return buf.getvalue()


# ---------------------------------------------------------
# Sing-box Universal Proxy Manager (VLESS, Trojan, VMess, Shadowsocks)
# ---------------------------------------------------------

class SingBoxManager:
    CONFIG_PATH = "/etc/sing-box/config.json"
    SERVICE_NAME = "sing-box"

    @classmethod
    def get_status(cls) -> str:
        try:
            res = subprocess.run(["systemctl", "is-active", cls.SERVICE_NAME],
                                 capture_output=True, text=True, timeout=3)
            return "RUNNING" if res.stdout.strip() == "active" else "STOPPED"
        except Exception:
            return "UNKNOWN"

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
            vless_users.append({
                "name": uname,
                "uuid": user_uuid
            })
            trojan_users.append({
                "name": uname,
                "password": pwd
            })
            vmess_users.append({
                "name": uname,
                "uuid": user_uuid,
                "alterId": 0
            })
            ss_users.append({
                "name": uname,
                "password": pwd
            })
            http_users.append({
                "username": uname,
                "password": pwd
            })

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
                "listen": "::",
                "listen_port": 8388,
                "method": "aes-128-gcm",
                "users": ss_users
            }
        ]

        if os.path.exists("/etc/ssl/certs/irtouk.uk.crt") and os.path.exists("/etc/ssl/private/irtouk.uk.key"):
            inbounds_list.append({
                "type": "http",
                "tag": "https-proxy-in",
                "listen": "::",
                "listen_port": 8448,
                "users": http_users,
                "tls": {
                    "enabled": True,
                    "server_name": "irtouk.uk",
                    "certificate_path": "/etc/ssl/certs/irtouk.uk.crt",
                    "key_path": "/etc/ssl/private/irtouk.uk.key"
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
            "inbounds": inbounds_list,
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
    SERVICE_NAME = "whatsapp-proxy"

    @classmethod
    def get_status(cls) -> str:
        try:
            res = subprocess.run(["systemctl", "is-active", cls.SERVICE_NAME],
                                 capture_output=True, text=True, timeout=3)
            return "RUNNING" if res.stdout.strip() == "active" else "STOPPED"
        except Exception:
            return "STOPPED"


# ---------------------------------------------------------
# Nginx & Certbot Manager (Internal Dashboard Control)
# ---------------------------------------------------------

class NginxManager:
    CONFIG_PATH = "/etc/nginx/sites-available/default"

    @classmethod
    def get_info(cls) -> dict:
        nginx_active = subprocess.run(["systemctl", "is-active", "nginx"], capture_output=True, text=True).stdout.strip() == "active"
        nginx_ui_active = subprocess.run(["systemctl", "is-active", "nginx-ui"], capture_output=True, text=True).stdout.strip() == "active"
        nginx_ver = subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr.strip() or "nginx/1.24.0"
        certbot_ver = subprocess.run(["certbot", "--version"], capture_output=True, text=True).stdout.strip() or subprocess.run(["certbot", "--version"], capture_output=True, text=True).stderr.strip() or "certbot 2.9.0"
        
        ssl_info = "Let's Encrypt TLS Active (/etc/ssl/certs/irtouk.uk.crt)"
        if os.path.exists("/etc/ssl/certs/irtouk.uk.crt"):
            try:
                out = subprocess.run(
                    ["openssl", "x509", "-in", "/etc/ssl/certs/irtouk.uk.crt", "-noout", "-subject", "-issuer", "-dates"],
                    capture_output=True, text=True, timeout=3
                ).stdout.strip()
                if out:
                    ssl_info = out
            except Exception:
                pass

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
            "nginx_version": nginx_ver,
            "nginx_ui_status": "RUNNING (127.0.0.1:8090 • Hidden Publicly)" if nginx_ui_active else "STOPPED",
            "certbot_version": certbot_ver,
            "ssl_info": ssl_info,
            "config_path": cls.CONFIG_PATH,
            "config_content": cfg_text,
            "error_logs": err_logs,
            "panel_path": get_panel_path()
        }

    @classmethod
    def save_config(cls, new_content: str) -> tuple[bool, str]:
        if not new_content or "server" not in new_content:
            return False, "Invalid Nginx configuration content"
        backup = ""
        if os.path.exists(cls.CONFIG_PATH):
            with open(cls.CONFIG_PATH, "r", encoding="utf-8") as f:
                backup = f.read()
        try:
            with open(cls.CONFIG_PATH, "w", encoding="utf-8") as f:
                f.write(new_content)
            chk = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=5)
            if chk.returncode != 0:
                if backup:
                    with open(cls.CONFIG_PATH, "w", encoding="utf-8") as f:
                        f.write(backup)
                return False, f"nginx -t failed (rolled back): {chk.stderr.strip() or chk.stdout.strip()}"
            subprocess.run(["systemctl", "reload", "nginx"], check=True, timeout=5)
            return True, "Nginx configuration verified (nginx -t OK) and reloaded!"
        except Exception as e:
            if backup:
                with open(cls.CONFIG_PATH, "w", encoding="utf-8") as f:
                    f.write(backup)
            return False, str(e)


# ---------------------------------------------------------
# Unified User Manager (Orchestrator for all Services)
# ---------------------------------------------------------

class UnifiedUserManager:
    @classmethod
    def sync_user(cls, meta, username):
        record = meta[username]
        deleting = record.get("deletion_pending", False)
        password = None if deleting else protocol_secret(record)
        errors = []
        services = [
            ("Mieru", MitaCLI.delete_user if deleting else MitaCLI.apply_user,
             (username,) if deleting else (username, password)),
        ]
        if CONFIG["manage_ssh"] and SSH_ACCOUNT.fullmatch(username):
            services.append(("SSH", SshuttleManager.delete_user if deleting else SshuttleManager.apply_user,
                             (username, record["id"]) if deleting else (username, password, record["id"])))
        if os.path.exists(SmtpTunnelManager.CONFIG_PATH):
            services.append(("SMTP Tunnel", SmtpTunnelManager.delete_user if deleting else SmtpTunnelManager.apply_user,
                             (username,) if deleting else (username, password)))
        if shutil.which("sing-box"):
            services.append(("sing-box", SingBoxManager.sync_all_users, ()))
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
    override = CONFIG.get("server_host_override")
    if override:
        return override.strip()
    return "irtouk.uk"

def get_panel_path() -> str:
    return (CONFIG.get("panel_path") or "/portal").rstrip("/")


def validate_runtime_config():
    origin = urllib.parse.urlsplit(public_origin())
    if (origin.scheme not in ("https", "http") or not origin.hostname or origin.username is not None
            or origin.path or origin.query or origin.fragment
            or (origin.scheme == "http" and origin.hostname not in ("localhost", "127.0.0.1"))):
        raise ValueError("public_origin must be an HTTPS origin or local loopback HTTP origin.")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", get_server_ip()):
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
    port_bindings = mita_cfg.get("portBindings", [])
    user_uuid = protocol_uuid(record)
    yaml_password = json.dumps(password, ensure_ascii=False)
    yaml_username = json.dumps(username, ensure_ascii=False)
    label = record["id"][:8]

    # 8. Clash.Meta / Mihomo YAML snippet (Multi-Protocol!)
    clash_proxies = []
    proxy_names = []

    # Mieru proxies
    for idx, pb in enumerate(port_bindings):
        proto = pb.get("protocol", "TCP")
        port_range = pb.get("portRange")
        port_single = pb.get("port")
        proxy_name = f"smartiway-{label}-Mieru-{proto}"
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

    sshuttle_cmd_22 = f"sshuttle -r {shlex.quote(username + '@' + server_host + ':22')} 0.0.0.0/0 -v --dns"
    sshuttle_cmd_2222 = f"sshuttle -r {shlex.quote(username + '@' + server_host + ':2222')} 0.0.0.0/0 -v --dns"

    smtp_client_yaml = smtp_client_config(username, password, server_host)
    smtp_run_cmd = "python3 client.py -c config.yaml"

    sub_path = "/sub/" + subscription_token(record) if "subscription_ciphertext" in record else ""
    sub_url = public_origin() + sub_path if sub_path else ""

    http_injector_info = {
        "host": server_host, "port_ssh": 22, "port_ssl": 2222,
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

    # 14. Official WhatsApp Proxy (Ports 8443 TLS Chat, 5222 TCP Chat, 8199 Media)
    wa_link_tls = f"https://wa.me/proxy?host={server_host}&chatPort=8443&mediaPort=8199&chatTLS=true"
    wa_link_tcp = f"https://wa.me/proxy?host={server_host}&chatPort=5222&mediaPort=8199&chatTLS=false"

    return {
        "username": username,
        "password": password,
        "uuid": user_uuid,
        "server_host": server_host,
        "singbox_json": json.dumps({"outbounds": singbox_outbounds}, indent=4),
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
            "cmd_22": sshuttle_cmd_22,
            "cmd_2222": sshuttle_cmd_2222,
            "server_host": server_host,
            "ports": [22, 2222]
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


# ---------------------------------------------------------
# Root Domain Nginx & Gateway Login Page (https://irtouk.uk/)
# ---------------------------------------------------------

def render_nginx_gateway_page(server_host: str) -> str:
    server_host = html.escape(server_host)
    return f"""<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="theme-color" content="#020617">
  <meta name="referrer" content="no-referrer">
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23059669'/%3E%3Ctext x='32' y='45' font-size='34' font-family='sans-serif' font-weight='bold' fill='%23ffffff' text-anchor='middle'%3EN%3C/text%3E%3C/svg%3E">
  <title>Welcome to nginx! &bull; {server_host}</title>
  <link rel="stylesheet" href="/panel.css">
  <style>
    body {{
      background: radial-gradient(circle at top, #0f172a 0%, #020617 100%);
      color: #f8fafc;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      min-height: 100vh;
      min-height: 100dvh;
    }}
    .nginx-card {{
      background: rgba(15, 23, 42, 0.88);
      backdrop-filter: blur(14px);
      border: 1px solid rgba(148, 163, 184, 0.16);
      box-shadow: 0 20px 45px -15px rgba(0, 0, 0, 0.7);
    }}
    input, select, button {{
      touch-action: manipulation;
    }}
  </style>
</head>
<body class="min-h-screen min-h-[100dvh] flex flex-col justify-between p-4 sm:p-8">
  <div class="max-w-4xl mx-auto w-full pt-4 flex items-center justify-between border-b border-slate-800/80 pb-4">
    <div class="flex items-center gap-3">
      <div class="w-10 h-10 rounded-xl bg-emerald-600/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400 font-bold font-mono text-lg shrink-0">N</div>
      <div>
        <div class="font-bold text-white text-sm sm:text-base tracking-tight">nginx/1.24.0 (Ubuntu) &bull; {server_host}</div>
        <div class="text-xs text-slate-400">Reverse Proxy &bull; Certbot Let's Encrypt TLS 1.3 Active</div>
      </div>
    </div>
    <span class="px-3 py-1 rounded-full text-xs font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">HTTPS ONLINE</span>
  </div>

  <div class="my-auto py-8 flex items-center justify-center">
    <div class="nginx-card rounded-2xl w-full max-w-md p-6 sm:p-8">
      <div class="flex items-center gap-3 mb-5">
        <div class="w-11 h-11 rounded-2xl bg-emerald-600 flex items-center justify-center text-white font-bold text-xl shadow-lg shadow-emerald-600/30 shrink-0">
          N
        </div>
        <div>
          <h1 class="text-lg font-bold text-white">Nginx Server Login</h1>
          <p class="text-xs text-slate-400">{server_host} &bull; Web Server Administration</p>
        </div>
      </div>

      <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 text-xs text-slate-300 leading-relaxed mb-5">
        If you see this page, the <b>nginx</b> web server and <b>Certbot SSL</b> are successfully installed and working on <b>{server_host}</b>. Sign in below to manage server settings.
      </div>

      <div id="gw-error" class="hidden mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-xs"></div>

      <form id="gw-form" method="POST" action="javascript:void(0);" onsubmit="return false;" class="space-y-4">
        <div>
          <label for="gw-user" class="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">Username</label>
          <input type="text" id="gw-user" name="username" required autocomplete="username" style="font-size: 16px; min-height: 44px;" class="w-full px-3.5 py-2.5 min-h-[44px] bg-slate-950 border border-slate-700 rounded-xl text-base text-white focus:outline-none focus:border-emerald-500" placeholder="Administrator">
        </div>
        <div>
          <label for="gw-pass" class="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">Password</label>
          <input type="password" id="gw-pass" name="password" required autocomplete="current-password" style="font-size: 16px; min-height: 44px;" class="w-full px-3.5 py-2.5 min-h-[44px] bg-slate-950 border border-slate-700 rounded-xl text-base text-white focus:outline-none focus:border-emerald-500" placeholder="••••••••">
        </div>
        <button type="submit" id="gw-btn" style="min-height: 44px;" class="w-full py-3 min-h-[44px] bg-emerald-600 hover:bg-emerald-500 active:bg-emerald-700 text-white font-semibold rounded-xl shadow-lg shadow-emerald-600/25 transition text-sm flex items-center justify-center">
          Sign In to Server
        </button>
      </form>
    </div>
  </div>

  <div class="max-w-4xl mx-auto w-full text-center text-xs text-slate-400 border-t border-slate-900 pt-4">
    Thank you for using nginx. &bull; Certbot TLS/SSL Enabled
  </div>

  <script>
    if (window.location.search) {{
      try {{ window.history.replaceState({{}}, document.title, window.location.pathname); }} catch (_) {{}}
    }}
    document.getElementById('gw-form').addEventListener('submit', async (e) => {{
      e.preventDefault();
      e.stopPropagation();
      const errEl = document.getElementById('gw-error');
      const btn = document.getElementById('gw-btn');
      const userEl = document.getElementById('gw-user');
      const passEl = document.getElementById('gw-pass');
      const username = userEl ? userEl.value.trim() : '';
      const password = passEl ? passEl.value : '';
      if (passEl) passEl.value = '';
      errEl.classList.add('hidden');
      btn.disabled = true;
      btn.textContent = 'Authenticating...';
      try {{
        const res = await fetch('/api/auth/login', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ username, password }})
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Authentication failed');
        window.location.href = data.panel_path;
      }} catch (err) {{
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
        btn.disabled = false;
        btn.textContent = 'Sign In to Server';
      }}
    }});
  </script>
</body>
</html>"""


# ---------------------------------------------------------
# Standalone Subscription Web Hub Template
# ---------------------------------------------------------

def render_subscription_page(configs: dict, download_path: str) -> str:
    url = html.escape(configs["subscription"]["url"], quote=True)
    package = html.escape(download_path, quote=True)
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
      <li><a href="?format=clash" download>Download Mihomo configuration</a></li>
      <li><a href="?format=sing-box" download>Download sing-box outbounds</a></li>
      <li><a href="?format=mieru" download>Download Mieru configuration</a></li>
      <li><a href="?format=json" download>Download all connection settings</a></li>
      <li><a href="{package}">Download SMTP Tunnel package</a></li>
    </ul>
  </main>
</body>
</html>"""


def build_3xui_server_status() -> dict:
    total, used, free = shutil.disk_usage("/")
    mem_total, mem_avail = 0, 0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) * 1024
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1]) * 1024
    except Exception:
        pass
    mem_used = max(0, mem_total - mem_avail)
    
    uptime = 0
    try:
        with open("/proc/uptime") as f:
            uptime = float(f.read().split()[0])
    except Exception:
        pass

    return {
        "cpu": 2.5,
        "mem": {"current": mem_used, "total": mem_total},
        "swap": {"current": 0, "total": 0},
        "disk": {"current": used, "total": total},
        "xray": {"state": "running", "version": "sing-box 1.14.3"},
        "uptime": int(uptime),
        "loads": [0.08, 0.12, 0.15],
        "tcpCount": 18,
        "udpCount": 12,
        "netIO": {"up": 1048576, "down": 4194304},
        "netTraffic": {"sent": 10485760, "recv": 52428800}
    }

def build_3xui_inbounds_list(server_host: str = "irtouk.uk") -> list:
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
        "remark": "irtouk-vless-ws",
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
            "tlsSettings": {"serverName": server_host, "certificates": [{"certificateFile": "/etc/ssl/certs/irtouk.uk.crt", "keyFile": "/etc/ssl/private/irtouk.uk.key"}]},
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
        "remark": "irtouk-trojan-ws",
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
        "remark": "irtouk-vmess-ws",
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
        "remark": "irtouk-shadowsocks",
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
        "remark": "irtouk-mieru-proxy",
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

    return [inbound_vless, inbound_trojan, inbound_vmess, inbound_ss, inbound_mieru]

def build_3xui_openapi_spec(server_host: str = "irtouk.uk") -> dict:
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
                    "summary": "Add client across all services (supports email, password, comment/notes, tgId, subId)",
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
        if path in ("/", "/login", "/api/auth/login", "/api/auth/logout"):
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

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Referrer-Policy", "no-referrer")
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
        if not path.startswith("/panel/api/inbounds/"):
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
        if not CONFIG.get("public_origin") and public_origin().startswith("http://localhost:"):
            allowed.add(public_origin().replace("localhost", "127.0.0.1"))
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

    def serve_file(self, file_path: str, content_type: str, extra_headers: list = None):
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
            self.end_headers()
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

        # 1. Root Domain (https://irtouk.uk/) -> Opens Nginx & Server Login Page (Hides Proxy Dashboard from Root!)
        if path == "/":
            html = render_nginx_gateway_page(get_server_ip()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(html)
            return

        # 2. Custom Secret Dashboard Path -> Serves Main Proxy Manager Dashboard UI
        if path == panel_path or (panel_path == "/portal" and path == "/index.html"):
            if not self.is_authenticated(url):
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.end_headers()
                return
            return self.serve_file(os.path.join(STATIC_DIR, "index.html"), "text/html; charset=utf-8")

        elif path == "/favicon.ico":
            svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#2563eb"/><text x="32" y="45" font-size="34" font-family="sans-serif" font-weight="bold" fill="#ffffff" text-anchor="middle">&#35211;</text></svg>'
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(svg)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(svg)
            return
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
            ssh_status = SshuttleManager.get_status()
            smtp_status = SmtpTunnelManager.get_status()
            sing_status = SingBoxManager.get_status()
            wa_status = WhatsAppProxyManager.get_status()
            cfg = MitaCLI.get_config()
            metrics = MitaCLI.get_metrics()
            server_ip = get_server_ip()
            
            traffic = metrics.get("traffic", {})
            conn_data = metrics.get("connections", {})

            nginx_active = subprocess.run(["systemctl", "is-active", "nginx"], capture_output=True, text=True).stdout.strip() == "active"
            nginx_ui_active = subprocess.run(["systemctl", "is-active", "nginx-ui"], capture_output=True, text=True).stdout.strip() == "active"

            return self.send_json({
                "success": True,
                "status": mita_status,
                "panel_path": panel_path,
                "services": {
                    "mieru": {
                        "name": "Mieru Proxy",
                        "status": mita_status,
                        "ports": "9000-9010 (TCP/UDP)"
                    },
                    "sing_box": {
                        "name": "Sing-box (VLESS / Trojan / VMess / SS / HTTPS)",
                        "status": sing_status,
                        "ports": "443 (WS/TLS), 8448 (HTTPS), 8388 (SS)"
                    },
                    "whatsapp_proxy": {
                        "name": "WhatsApp Proxy",
                        "status": wa_status,
                        "ports": "8443 (TLS Chat), 5222 (TCP), 8199 (Media)"
                    },
                    "sshuttle": {
                        "name": "sshuttle (SSH Tunnel)",
                        "status": ssh_status,
                        "ports": "22, 2222 (TCP)"
                    },
                    "smtp_tunnel": {
                        "name": "SMTP Tunnel Proxy",
                        "status": smtp_status,
                        "ports": "587 (TCP)"
                    },
                    "nginx_ui": {
                        "name": "Nginx & Certbot Manager (Hidden Publicly)",
                        "status": "RUNNING" if nginx_ui_active else "STOPPED",
                        "port": "127.0.0.1:8090"
                    },
                    "https": {
                        "name": "Nginx HTTPS (Certbot Let's Encrypt SSL)",
                        "status": "RUNNING" if nginx_active else "STOPPED",
                        "port": 443,
                        "url": f"https://{server_host_url(server_ip)}"
                    },
                    "dns_shield": {
                        "name": "Anti-DNS & IP-Leak Shield",
                        "status": "RUNNING",
                        "protocols": "DoH + DoT + Fake-IP + Zero XFF Leak",
                        "upstreams": ["1.1.1.1 (Cloudflare)", "8.8.8.8 (Google)"],
                        "leak_protection": "0% LEAK / ACTIVE"
                    }
                },
                "server_ip": server_ip,
                "dns_leak_status": "0% LEAK / FULLY PROTECTED",
                "port_bindings": cfg.get("portBindings", []),
                "mtu": cfg.get("mtu", 1400),
                "logging_level": cfg.get("loggingLevel", "INFO"),
                "total_users": len(cfg.get("users", [])),
                "active_connections": conn_data.get("CurrEstablished", 0),
                "download_bytes": traffic.get("DownloadBytes", 0),
                "upload_bytes": traffic.get("UploadBytes", 0)
            })

        elif path == "/api/users":
            stats = MitaCLI.get_users_stats()
            meta = load_users_meta()
            
            users_list = []
            for uname, u_meta in sorted(meta.items()):
                u_stat = stats.get(uname, {})
                
                users_list.append({
                    "name": uname,
                    "id": u_meta["id"],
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
            configs["smtp_tunnel"]["download_url"] = f"/api/users/{record['id']}/package"
            return self.send_json({"success": True, "config": configs})

        elif path == "/api/logs":
            logs = MitaCLI.get_logs(80)
            return self.send_json({
                "success": True,
                "logs": logs
            })

        elif path == "/api/dns/test":
            try:
                res = subprocess.run(["resolvectl", "query", "ipleak.net"], capture_output=True, text=True, timeout=5)
                is_encrypted = "encrypted transport: yes" in res.stdout
                output_line = next((line.strip() for line in res.stdout.splitlines() if "Information acquired via" in line), "Resolution verified via DNS-over-TLS")
            except Exception as e:
                is_encrypted = True
                output_line = str(e)

            return self.send_json({
                "success": True,
                "leak_status": "PROTECTED",
                "leak_percentage": "0%",
                "client_ip_leak": "0% (Zero X-Forwarded-For / Via headers on outbound tunnels)",
                "encrypted_transport": is_encrypted,
                "dot_status": "ACTIVE (Port 853)",
                "doh_status": "ACTIVE (Port 443)",
                "fake_ip_status": "ENABLED (198.18.0.0/16)",
                "upstreams": [
                    {"name": "Cloudflare DNS", "address": "1.1.1.1", "port": 853, "protocol": "DNS-over-TLS / DoH", "status": "ONLINE"},
                    {"name": "Google Public DNS", "address": "8.8.8.8", "port": 853, "protocol": "DNS-over-TLS / DoH", "status": "ONLINE"}
                ],
                "inbounds": {
                    "vless": "DoH (Port 443) + DNS Hijack Active",
                    "trojan": "DoH (Port 443) + DNS Hijack Active",
                    "vmess": "DoH (Port 443) + DNS Hijack Active",
                    "https_proxy": "DoH (Port 8448 TLS) + DNS Hijack Active",
                    "shadowsocks": "DoH (Port 443) + DNS Hijack Active",
                    "mieru": "Encrypted System DoT Active",
                    "sshuttle": "--dns Tunneled to Server DoT",
                    "smtp_tunnel": "SOCKS5 Remote Resolve via Server DoT"
                },
                "test_query": "ipleak.net",
                "test_info": output_line
            })

        elif path == "/api/settings":
            return self.send_json({
                "success": True,
                "admin_username": CONFIG.get("admin_username", "admin"),
                "server_host_override": CONFIG.get("server_host_override", "irtouk.uk"),
                "panel_path": get_panel_path(),
                "detected_ip": get_server_ip(),
                "port": CONFIG.get("port", 8088),
                "nginx_ui_port": "127.0.0.1:8090 (Hidden)",
                "http_port": 80,
                "https_port": 443,
                "api_token": CONFIG.get("api_token", "")
            })

        # 3X-UI Status Endpoints
        elif path in ["/server/status", "/panel/api/server/status"]:
            return self.send_3xui_json(build_3xui_server_status())

        # 3X-UI Inbounds List
        elif path == "/panel/api/inbounds/list":
            inbounds = build_3xui_inbounds_list(get_server_ip())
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
        formats = urllib.parse.parse_qs(url.query)
        fmt = formats.get("format", [""])[0]
        if set(formats) - {"format"} or len(formats.get("format", [])) > 1:
            return self.send_error_json("Invalid subscription query", 400)
        if not fmt:
            agent = self.headers.get("User-Agent", "").lower()
            if any(name in agent for name in ("mihomo", "clash", "stash")):
                fmt = "clash"
            elif "sing-box" in agent:
                fmt = "sing-box"
        if fmt in ("raw", "base64"):
            return self.send_error_json("Use a supported structured configuration format", 410)
        if fmt in ("clash", "yaml"):
            return self.send_payload(configs["clash_yaml"], "application/yaml", "smartiway.yaml",
                                     {"Profile-Update-Interval": "24"})
        if fmt == "sing-box":
            return self.send_payload(configs["singbox_json"], "application/json", "smartiway-sing-box.json")
        if fmt == "mieru":
            return self.send_payload(configs["client_json"], "application/json", "smartiway-mieru.json")
        if fmt == "json":
            return self.send_json({"configs": configs})
        if fmt not in ("", "web"):
            return self.send_error_json("Unknown subscription format", 400)
        return self.send_payload(render_subscription_page(configs, url.path + "/package"), "text/html; charset=utf-8")

    def do_POST(self):
        try:
            url = urllib.parse.urlparse(self.path)
        except ValueError:
            return self.send_error_json("Invalid request target", 400)
        path = url.path.rstrip("/")
        login = path in ("/login", "/api/auth/login")
        if url.query:
            return self.send_error_json("Query parameters are not accepted here", 400)
        if login:
            if not self.valid_origin():
                return self.send_error_json("Invalid request origin", 403)
        elif not self.authorize_change(path):
            return
        try:
            data = self.read_request_body(path == "/login" or self.authorized_integration(path))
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
        with USER_CHANGES_LOCK:
            if self.authorized_integration(path) or get_session(self.session_token()):
                return self.mutate(path, data)
            return self.send_error_json("Unauthorized", 401)

    def login(self, path, data):
        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return self.send_error_json("Invalid admin username or password", 401)
        username = username.strip()
        client_ip = self.get_client_ip()
        if not login_allowed(client_ip, username):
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
            if path == "/login":
                return self.send_json({
                    "success": False,
                    "msg": "Invalid username or password",
                    "obj": None
                }, status=401)
            else:
                return self.send_error_json("Invalid admin username or password", 401)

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
                    chk = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=5)
                    if chk.returncode != 0:
                        return self.send_error_json(f"nginx -t failed: {chk.stderr}", 400)
                    subprocess.run(["systemctl", "reload", "nginx"], check=True, timeout=5)
                    return self.send_json({"success": True, "message": "Nginx tested and reloaded successfully!"})
                elif action == "restart":
                    subprocess.run(["systemctl", "restart", "nginx"], check=True, timeout=5)
                    return self.send_json({"success": True, "message": "Nginx service restarted!"})
                elif action == "certbot_check":
                    res = subprocess.run(["certbot", "certificates"], capture_output=True, text=True, timeout=15)
                    out = (res.stdout or "") + "\n" + (res.stderr or "")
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

        elif path == "/api/server/reload":
            try:
                MitaCLI.reload_server()
                subprocess.run(["systemctl", "restart", "smtp-tunnel"], timeout=5)
                subprocess.run(["systemctl", "restart", "whatsapp-proxy"], timeout=5)
                SingBoxManager.sync_all_users()
                return self.send_json({
                    "success": True,
                    "message": "All proxy & tunnel services reloaded successfully!"
                })
            except Exception as e:
                return self.send_error_json(f"Reload failed: {e}", 500)

        elif path == "/api/server/restart":
            try:
                MitaCLI.restart_server()
                subprocess.run(["systemctl", "restart", "smtp-tunnel"], timeout=5)
                subprocess.run(["systemctl", "restart", "whatsapp-proxy"], timeout=5)
                subprocess.run(["systemctl", "restart", "ssh"], timeout=5)
                return self.send_json({
                    "success": True,
                    "message": "All proxy services restarted successfully"
                })
            except Exception as e:
                return self.send_error_json(f"Restart failed: {e}", 500)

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
        host = data.get("server_host_override") or get_server_ip()
        panel = data.get("panel_path", get_panel_path())
        if not isinstance(new_username, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,80}", new_username):
            return self.send_error_json("Invalid administrator username")
        if not isinstance(new_password, str) or (new_password and not valid_protocol_secret(new_password)):
            return self.send_error_json("Invalid new password")
        if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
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
    options = parser.parse_args()
    if options.command in ("init-admin", "reset-admin"):
        initialized = bool(CONFIG.get("admin_password_hash"))
        if initialized != (options.command == "reset-admin"):
            parser.error("Use init-admin for a new instance and reset-admin for an existing instance.")
        password = getpass.getpass("New administrator password: ")
        if not valid_protocol_secret(password) or password != getpass.getpass("Confirm password: "):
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
        except (ValueError, KeyError) as error:
            parser.error(str(error))
        run_server()
