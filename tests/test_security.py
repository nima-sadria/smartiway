import asyncio
import base64
import hashlib
import http.client
import importlib
import io
import json
import secrets
import ssl
import sys
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import yaml

import app
import update_sing_box
from security_storage import CredentialVault


class SecurityTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.store = directory / "users.json"
        self.config = directory / "config.json"
        self.vault = CredentialVault(directory / "vault" / "key")
        self.vault.initialize()
        self.admin_password = secrets.token_urlsafe(20)
        self.integration = secrets.token_urlsafe(32)
        self.user_password = secrets.token_urlsafe(20) + ':"'
        self.log = stack.enter_context(redirect_stdout(io.StringIO()))
        stack.enter_context(patch.multiple(
            app, USERS_META_FILE=self.store, CONFIG_FILE=self.config, VAULT=self.vault,
            SESSIONS={}, LOGIN_ATTEMPTS={},
            CONFIG=dict(app.DEFAULT_CONFIG, api_token=self.integration, manage_ssh=False),
        ))
        stack.enter_context(patch.object(app.SmtpTunnelManager, "CONFIG_PATH", directory / "smtp.yaml"))
        stack.enter_context(patch("app.shutil.which", return_value=None))
        stack.enter_context(patch.object(app.MitaCLI, "get_config", return_value={
            "users": [], "portBindings": [{"port": 9000, "protocol": "TCP"}],
        }))
        stack.enter_context(patch.object(app.MitaCLI, "get_users_stats", return_value={}))
        self.service = stack.enter_context(patch.object(app.MitaCLI, "apply_user"))
        stack.enter_context(patch.object(app.MitaCLI, "delete_user"))
        app.set_admin_password(app.CONFIG, self.admin_password)
        app.save_config(app.CONFIG)

        self.server = app.ThreadedHTTPServer(("127.0.0.1", 0), app.APIHandler)
        stack.callback(self.server.server_close)
        self.port = self.server.server_address[1]
        self.origin = f"http://localhost:{self.port}"
        app.CONFIG.update(public_origin=self.origin, server_host_override="localhost")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        stack.callback(self.thread.join)
        stack.callback(self.server.shutdown)

    def request(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            if isinstance(body, dict):
                headers["Content-Type"] = "application/json"
                body = json.dumps(body)
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        finally:
            connection.close()

    def sign_in(self):
        status, headers, content = self.request(
            "POST", "/api/auth/login", {"username": "admin", "password": self.admin_password},
            Origin=self.origin,
        )
        self.assertEqual(status, 200, content)
        return {
            "Cookie": headers["Set-Cookie"].split(";", 1)[0],
            "X-CSRF-Token": json.loads(content)["csrf_token"],
            "Origin": self.origin,
        }

    def test_browser_login_submits_credentials_and_redirects(self):
        status, headers, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get_all("Referrer-Policy"), ["same-origin"])
        self.assertIn(b'autocomplete="username"', page)
        self.assertIn(b'autocomplete="current-password"', page)
        self.assertEqual(page.count(b'type="password"'), 1)
        path = "/login/browser"
        form = {"Content-Type": "application/x-www-form-urlencoded", "Origin": self.origin}
        credentials = {"username": "admin", "password": self.admin_password}
        body = urllib.parse.urlencode(credentials)
        self.assertEqual(self.request("POST", path, body, **dict(form, Origin="null"))[0], 403)
        self.assertEqual(self.request("POST", path, credentials, Origin=self.origin)[0], 415)
        invalid = urllib.parse.urlencode(dict(credentials, password="incorrect"))
        status, headers, _ = self.request("POST", path, invalid, **form)
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/?login_error=invalid")
        self.assertIsNone(headers.get("Set-Cookie"))

        status, headers, content = self.request("POST", path, body, **form)
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/portal")
        self.assertEqual(content, b"")
        cookie = headers["Set-Cookie"]
        self.assertIn("; HttpOnly; Secure; SameSite=Strict;", cookie)
        status, _, content = self.request("GET", "/api/auth/me", Cookie=cookie.split(";", 1)[0])
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(content)["authenticated"])
        status, headers, _ = self.request("GET", "/", Cookie=cookie.split(";", 1)[0])
        self.assertEqual((status, headers["Location"]), (303, "/portal"))
        status, _, page = self.request("GET", "/portal", Cookie=cookie.split(";", 1)[0])
        self.assertEqual(status, 200)
        self.assertNotIn(b'id="form-login"', page)

    def add_user(self, headers):
        status, _, content = self.request(
            "POST", "/api/users", {"name": "sample_user", "password": self.user_password}, **headers,
        )
        self.assertEqual(status, 201, content)
        status, _, content = self.request("GET", "/api/users", **headers)
        self.assertEqual(status, 200)
        user = json.loads(content)["users"][0]
        self.assertNotIn("password", user)
        self.assertNotIn("sub_token", user)
        self.assertNotIn(self.user_password, self.store.read_text(encoding="utf-8"))
        return user["id"]

    def test_legacy_migration_is_private_and_repeatable(self):
        legacy_token = secrets.token_hex(12)
        app.save_users_meta({"sample_user": {"password": self.user_password, "sub_token": legacy_token}})
        self.assertEqual(app.migrate_credentials(), 1)
        contents = self.store.read_text(encoding="utf-8")
        record = json.loads(contents)["sample_user"]
        self.assertEqual(app.protocol_secret(record), self.user_password)
        self.assertNotIn(self.user_password, contents)
        self.assertNotIn(legacy_token, contents)
        backup = Path(str(self.store) + ".migration.enc")
        self.assertNotIn(self.user_password, backup.read_text(encoding="utf-8"))
        self.assertEqual(app.migrate_credentials(), 0)
        self.assertEqual(self.store.read_text(encoding="utf-8"), contents)
        self.vault.path.unlink()
        with self.assertRaisesRegex(ValueError, "Credential key is missing"):
            app.migrate_credentials()

    def test_admin_password_change_requires_reauthentication_and_invalidates_sessions(self):
        salt = secrets.token_hex(16)
        app.CONFIG.update(
            admin_password_hash=hashlib.pbkdf2_hmac(
                "sha256", self.admin_password.encode(), salt.encode(), 100000,
            ).hex(),
            admin_salt=salt,
        )
        headers = self.sign_in()
        self.assertTrue(app.load_config()["admin_password_hash"].startswith("$argon2id$"))
        new_password = secrets.token_urlsafe(20)
        payload = {"admin_password": new_password}
        self.assertEqual(self.request("POST", "/api/settings", payload)[0], 401)
        self.assertEqual(self.request("POST", "/api/settings", payload, Cookie=headers["Cookie"])[0], 403)
        self.assertEqual(self.request(
            "POST", "/api/settings", payload, Authorization="Bearer " + self.integration,
        )[0], 401)
        self.assertEqual(self.request("POST", "/api/settings", payload, **headers)[0], 403)
        payload["current_password"] = self.admin_password
        self.assertEqual(self.request(
            "POST", "/api/settings", payload, **dict(headers, Origin="https://other.invalid"),
        )[0], 403)
        self.assertEqual(self.request("POST", "/api/settings", payload, **headers)[0], 200)
        self.assertEqual(self.request("GET", "/api/users", **headers)[0], 401)
        self.admin_password = new_password
        self.sign_in()

    def test_subscription_rotation_and_log_redaction(self):
        headers = self.sign_in()
        user_id = self.add_user(headers)
        endpoint = f"/api/users/{user_id}"
        _, _, content = self.request("GET", endpoint + "/config", **headers)
        config = json.loads(content)["config"]
        sub_url = urllib.parse.urlsplit(config["subscription"]["url"])
        token = sub_url.path.split("/")[-1]
        self.assertNotIn("sample_user", sub_url.geturl())
        self.assertFalse(sub_url.query)
        self.assertEqual(self.request("GET", endpoint + "/config")[0], 401)
        status, response_headers, content = self.request("GET", sub_url.path, **{"User-Agent": "Mihomo"})
        self.assertEqual(status, 200)
        self.assertEqual(response_headers["Cache-Control"], "no-store")
        self.assertEqual(yaml.safe_load(content)["proxies"][0]["password"], self.user_password)
        status, browser_headers, _ = self.request("GET", sub_url.path + "?format=web", Accept="text/html")
        self.assertEqual(status, 200)
        self.assertIn("text/html", browser_headers["Content-Type"])
        status, mobile_headers, encoded = self.request(
            "GET", sub_url.path, Accept="text/html", **{"User-Agent": "Happ"},
        )
        self.assertEqual(status, 200)
        self.assertIn("text/plain", mobile_headers["Content-Type"])
        self.assertEqual(mobile_headers["Cache-Control"], "no-store")
        self.assertEqual(mobile_headers["Profile-Title"], "SmartiWay")
        self.assertEqual(mobile_headers["Vary"], "User-Agent, X-Client, Sec-Fetch-Mode, Sec-Fetch-Dest")
        self.assertEqual(mobile_headers["Profile-Web-Page-Url"], sub_url.geturl() + "?format=web")
        status, _, raw = self.request("GET", sub_url.path + "?format=raw")
        self.assertEqual(status, 200)
        self.assertEqual(base64.b64decode(encoded, validate=True), raw)
        self.assertEqual(self.request("GET", sub_url.path)[2], encoded)
        for agent in ("CFNetwork Darwin", "Happ", "Streisand"):
            with self.subTest(agent=agent):
                result = self.request("GET", sub_url.path, Accept="text/html", **{"User-Agent": agent})
                self.assertEqual((result[0], result[2]), (200, encoded))
        status, _, json_feed = self.request("GET", sub_url.path, **{"User-Agent": "sing-box"})
        self.assertEqual(status, 200)
        self.assertIn("outbounds", json.loads(json_feed))
        self.assertEqual(
            self.request("GET", sub_url.path, **{"User-Agent": "sing-box", "X-Client": "INCY"})[2],
            self.request("GET", sub_url.path + "?format=extended")[2],
        )
        status, _, yaml_feed = self.request("GET", sub_url.path + "?format=clash", **{"X-Client": "INCY"})
        self.assertEqual(status, 200)
        self.assertIn("proxies", yaml.safe_load(yaml_feed))
        self.assertEqual(self.request("GET", sub_url.path + "?format=base64&format=")[0], 400)
        links = dict(line.split("://", 1) for line in raw.decode().splitlines())
        self.assertEqual(set(links), {"vless", "vmess", "trojan", "ss"})
        vless = urllib.parse.urlsplit("vless://" + links["vless"])
        self.assertEqual(urllib.parse.parse_qs(vless.query)["path"], ["/vless-ws"])
        self.assertEqual(urllib.parse.parse_qs(vless.query)["security"], ["tls"])
        trojan = urllib.parse.urlsplit("trojan://" + links["trojan"])
        self.assertEqual(urllib.parse.unquote(trojan.username), self.user_password)
        vmess = json.loads(base64.b64decode(links["vmess"]))
        self.assertEqual((vmess["net"], vmess["path"], vmess["tls"]), ("ws", "/vmess-ws", "tls"))
        ss_userinfo = links["ss"].split("@", 1)[0]
        self.assertEqual(base64.urlsafe_b64decode(ss_userinfo + "=" * (-len(ss_userinfo) % 4)).decode(),
                         "aes-128-gcm:" + self.user_password)
        self.assertEqual(self.request("GET", "/sub/sample_user?token=old")[0], 400)
        self.assertEqual(self.request("POST", endpoint + "/subscription", {"action": "rotate"}, **headers)[0], 200)
        self.assertEqual(self.request("GET", sub_url.path)[0], 404)
        self.assertEqual(self.request("POST", endpoint + "/subscription", {"action": "revoke"}, **headers)[0], 200)
        status, _, content = self.request("GET", endpoint + "/config", **headers)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(content)["config"]["subscription"]["url"])
        log = self.log.getvalue()
        self.assertNotIn("sample_user", log)
        self.assertNotIn(token, log)
        self.assertNotIn(self.user_password, log)

    def test_scoped_integration_and_pending_sync(self):
        headers = self.sign_in()
        user_id = self.add_user(headers)
        bearer = {"Authorization": "Bearer " + self.integration}
        self.assertEqual(self.request("GET", "/panel/api/inbounds/list", **bearer)[0], 200)
        self.assertEqual(self.request("GET", "/api/token", **bearer)[0], 401)
        unknown = "0" * 32
        self.assertEqual(self.request(
            "POST", f"/api/users/{unknown}/password", {"password": self.user_password}, **headers,
        )[0], 404)
        self.assertEqual(len(app.load_users_meta()), 1)
        self.service.side_effect = RuntimeError("Simulated service failure")
        result = self.request(
            "POST", f"/panel/api/inbounds/updateClient/{user_id}",
            {"email": "sample_user", "password": secrets.token_urlsafe(20)}, **bearer,
        )
        self.assertEqual(result[0], 503)
        self.assertTrue(app.load_users_meta()["sample_user"]["sync_pending"])
        self.service.side_effect = None
        self.assertEqual(self.request("POST", f"/api/users/{user_id}/sync", {}, **headers)[0], 200)
        self.assertFalse(app.load_users_meta()["sample_user"].get("sync_pending", False))

    def test_login_ignores_untrusted_ip_headers_and_rejects_public_recovery(self):
        self.assertEqual(self.request("POST", "/api/auth/recover", {})[0], 401)
        payload = {"username": "admin", "password": secrets.token_urlsafe(20)}
        for index in range(app.MAX_LOGIN_FAILURES):
            headers = {"X-Real-IP": f"192.0.2.{index + 1}"}
            self.assertEqual(self.request("POST", "/api/auth/login", payload, **headers)[0], 401)
        self.assertEqual(self.request("POST", "/api/auth/login", payload)[0], 429)

    def test_node_token_queues_only_opted_in_stable_core_updates(self):
        bearer = {"Authorization": "Bearer " + self.integration}
        permission = self.store.with_name("allow-node-core-update")
        route = "/panel/api/server/updatePanel"
        with patch.object(app, "NODE_UPDATE_PERMISSION", str(permission)), patch.object(
            app, "run_diagnostic", return_value=SimpleNamespace(returncode=0)
        ) as launch:
            self.assertEqual(self.request("POST", route, None)[0], 401)
            self.assertEqual(self.request("POST", route, None, **bearer)[0], 403)
            self.assertEqual(self.request("POST", route, {"dev": "true"}, **bearer)[0], 400)
            launch.assert_not_called()
            permission.touch()
            self.assertEqual(self.request("POST", route, None, **bearer)[0], 200)
            launch.assert_called_once()
            args = launch.call_args.args
            self.assertEqual(args[0], "systemd-run")
            self.assertIn("--unit=smartiway-stack-core-update", args)
            self.assertTrue(args[-1].endswith("update_sing_box.py"))

    def test_core_update_restores_binary_when_new_service_fails(self):
        private = self.store.parent
        bin_dir = private / "bin"
        bin_dir.mkdir()
        binary = bin_dir / "sing-box"
        binary.write_bytes(b"old")
        payload = b"candidate"
        name = "sing-box_1.14.6_linux_amd64.deb"
        url = "https://github.com/SagerNet/sing-box/releases/download/v1.14.6/" + name
        release = {"tag_name": "v1.14.6", "assets": [{
            "name": name, "browser_download_url": url,
            "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
        }]}

        def fetch(uri, path, max_size):
            path.write_bytes(json.dumps(release).encode() if uri == update_sing_box.RELEASE else payload)

        def run(args, **kwargs):
            if args[0] == "dpkg-deb":
                candidate = Path(args[-1]) / "usr/bin/sing-box"
                candidate.parent.mkdir(parents=True)
                candidate.write_bytes(payload)

        with (
            patch.object(update_sing_box, "ROOT", private),
            patch.object(update_sing_box, "fetch", side_effect=fetch),
            patch.object(update_sing_box, "version", side_effect=[(1, 14, 5), (1, 14, 6)]),
            patch.object(update_sing_box.subprocess, "check_output", return_value="amd64\n"),
            patch.object(update_sing_box.subprocess, "run", side_effect=run),
            patch.object(update_sing_box, "restart", side_effect=[RuntimeError("failed restart"), None]) as restart,
        ):
            with self.assertRaisesRegex(RuntimeError, "failed restart"):
                update_sing_box.update(private)
            self.assertEqual(restart.call_count, 2)
            self.assertEqual(binary.read_bytes(), b"old")

    def test_3xui_node_probe_import_and_client_writes(self):
        bearer = {"Authorization": "Bearer " + self.integration}
        heartbeat = "/panel/api/server/status"
        self.assertEqual(self.request("GET", heartbeat)[0], 401)
        self.assertEqual(self.request("GET", heartbeat, Authorization="Bearer wrong")[0], 401)
        status, _, payload = self.request("GET", heartbeat, **bearer)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["success"])
        self.assertEqual(self.request("POST", "/panel/api/server/restartXrayService", {}, **bearer)[0], 401)
        self.assertEqual(self.request("POST", "/api/token/regenerate", {}, **bearer)[0], 401)
        username = "fixture+tag@example.test"
        name_path = urllib.parse.quote(username, safe="")
        client_id = str(app.uuid.uuid4())
        sub_id = secrets.token_urlsafe(16)
        credential = secrets.token_urlsafe(24)
        payload = {"client": {"email": username, "id": client_id, "password": credential,
                              "subId": sub_id, "tgId": 1234, "enable": True},
                   "inboundIds": [1, 2]}
        add = "/panel/api/clients/add"
        with patch("app.shutil.which", return_value="/usr/bin/sing-box"), patch.object(
            app.SingBoxManager, "sync_all_users"
        ) as sync:
            self.assertEqual(self.request("POST", add, payload, **bearer)[0], 200)
            self.assertEqual(self.request("POST", add, payload, **bearer)[0], 200)
            status, _, body = self.request("GET", "/panel/api/inbounds/list",
                                           **bearer, **{"X-3x-Master-Push": "1"})
            self.assertEqual(status, 200)
            inbounds = {item["id"]: item for item in json.loads(body)["obj"]}
            self.assertEqual(list(inbounds), [1, 2, 3, 4])
            self.assertEqual(inbounds[1]["settings"]["clients"][0]["id"], client_id)
            self.assertEqual(inbounds[1]["settings"]["clients"][0]["tgId"], 1234)
            self.assertEqual(inbounds[2]["settings"]["clients"][0]["password"], credential)
            self.assertEqual(inbounds[2]["settings"]["clients"][0]["subId"], sub_id)
            self.assertEqual(inbounds[4]["settings"]["clients"], [])
            update = f"/panel/api/clients/update/{name_path}"
            edit = {"email": username, "enable": False}
            self.assertEqual(self.request("POST", update + "?inboundIds=1%2C2", edit, **bearer)[0], 200)
            self.assertEqual(self.request("POST", update + "?inboundIds=1&token=bad", edit, **bearer)[0], 400)
            self.assertTrue(app.load_users_meta()[username]["node_disabled"])
            self.assertNotIn(sub_id, self.store.read_text(encoding="utf-8"))
            self.assertNotIn(credential, self.store.read_text(encoding="utf-8"))
            self.assertEqual(self.request("POST", f"/panel/api/clients/{name_path}/detach",
                                          {"inboundIds": [1]}, **bearer)[0], 200)
            self.assertEqual(app.load_users_meta()[username]["inbounds"], ["trojan"])
            self.assertEqual(self.request("POST", f"/panel/api/clients/del/{name_path}", None, **bearer)[0], 200)
            self.assertNotIn(username, app.load_users_meta())
            self.assertTrue(sync.called)
        self.assertNotIn(username, self.log.getvalue())

    def test_ssh_and_smtp_use_their_supported_subscription_formats(self):
        headers = self.sign_in()
        self.add_user(headers)
        users = app.load_users_meta()
        record = users["sample_user"]
        record["inbounds"] = ["ssh", "smtp"]
        app.save_users_meta(users)
        app.CONFIG.update(manage_ssh=True, ssh_ports=[2222])
        path = "/sub/" + app.subscription_token(record)
        key_file = self.store.with_name("ssh-key.pub")
        public_key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
                                                       + secrets.token_bytes(32)).decode("ascii")
        key_file.write_text(public_key + " test\n", encoding="ascii")
        with patch.dict(app.os.environ, {"SMARTIWAY_SSH_HOST_KEY_PUB": str(key_file)}):
            status, _, body = self.request("GET", path + "?format=sing-box")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["outbounds"], [{
                "type": "ssh", "tag": "ssh", "server": "localhost", "server_port": 2222, "user": "sample_user",
                "password": self.user_password, "host_key": [public_key],
            }])
            self.assertEqual(self.request("GET", path + "?format=base64")[0], 404)
            browser = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
            status, page_headers, page = self.request("GET", path, **browser)
            self.assertEqual(status, 200)
            self.assertEqual(page_headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(self.request("GET", path + "?format=web")[2], page)
            self.assertEqual(self.request("GET", path, **browser, **{"X-Client": "happ"})[0], 404)
            self.assertIn(b"SSH client settings:", page)
            self.assertIn(b"Download SMTP Tunnel client package", page)
            self.assertIn(rb".\start.bat", page)
            self.assertIn(b"bash ./start.sh", page)
            self.assertIn(b"py -3 tunnel.py stop", page)
            self.assertIn(b"python3 tunnel.py stop", page)
            self.assertNotIn(self.user_password.encode(), page)
            status, _, package = self.request("GET", path + "/package")
            self.assertEqual(status, 200)
            with zipfile.ZipFile(io.BytesIO(package)) as archive:
                self.assertIn("client.py", archive.namelist())
                self.assertIn("tunnel.py", archive.namelist())
                self.assertEqual(yaml.safe_load(archive.read("config.yaml"))["client"]["secret"],
                                 self.user_password)
        with patch.dict(app.os.environ, {"SMARTIWAY_SSH_HOST_KEY_PUB": ""}):
            self.assertEqual(self.request("GET", path + "?format=sing-box")[0], 404)

    def test_singbox_disables_authenticated_listeners_without_users(self):
        app.save_users_meta({"sample_user": {"deletion_pending": True}})
        config_path = self.store.with_name("sing-box.json")
        with (
            patch.object(app.SingBoxManager, "CONFIG_PATH", config_path),
            patch("app.subprocess.run"),
        ):
            app.SingBoxManager.sync_all_users()
        self.assertEqual(json.loads(config_path.read_text(encoding="utf-8"))["inbounds"], [])

    def test_selected_inbounds_control_provisioning_and_subscription_exports(self):
        headers = self.sign_in()
        body = {"name": "sample_user", "password": self.user_password}
        for invalid in ([], ["mieru", "mieru"], ["whatsapp"], ["mieru", {}]):
            status, _, _ = self.request("POST", "/api/users", dict(body, inbounds=invalid), **headers)
            self.assertEqual(status, 400)
        self.assertEqual(app.load_users_meta(), {})
        with patch("app.shutil.which", return_value="/usr/bin/sing-box"), patch.object(
            app.SingBoxManager, "sync_all_users",
        ) as sync_singbox:
            status, _, data = self.request(
                "POST", "/api/users", dict(body, inbounds=["shadowsocks", "vmess"]), **headers,
            )
            self.assertEqual(status, 201, data)
            sync_singbox.assert_called_once_with()
            self.service.assert_not_called()

        record = app.load_users_meta()["sample_user"]
        self.assertEqual(record["inbounds"], ["vmess", "shadowsocks"])
        _, _, data = self.request("GET", f"/api/users/{record['id']}/config", **headers)
        cfg = json.loads(data)["config"]
        self.assertEqual({item["tag"] for item in json.loads(cfg["singbox_json"])["outbounds"]},
                         {"vmess", "shadowsocks"})
        self.assertEqual([item["type"] for item in yaml.safe_load(cfg["clash_yaml"])["proxies"]], ["vmess", "ss"])
        self.assertFalse(cfg["client_json"])
        self.assertNotIn("sshuttle", cfg)
        self.assertNotIn("smtp_tunnel", cfg)
        path = urllib.parse.urlsplit(cfg["subscription"]["url"]).path
        status, _, feed = self.request("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual({line.split(b":", 1)[0] for line in base64.b64decode(feed).splitlines()},
                         {b"vmess", b"ss"})
        self.assertEqual(self.request("GET", path + "/package")[0], 404)
        self.assertEqual(self.request("GET", path + "?format=mieru")[0], 404)
        inbounds = app.build_3xui_inbounds_list("localhost")
        self.assertEqual([inbound["protocol"] for inbound in inbounds if inbound["clientStats"]],
                         ["vmess", "shadowsocks"])

        config_path = self.store.with_name("sing-box.json")
        with patch.object(app.SingBoxManager, "CONFIG_PATH", config_path), patch("app.subprocess.run"):
            app.SingBoxManager.sync_all_users()
        configured = json.loads(config_path.read_text(encoding="utf-8"))["inbounds"]
        self.assertEqual([inbound["type"] for inbound in configured], ["vmess", "shadowsocks"])

    def test_refresh_includes_mieru_transports_and_each_managed_ssh_port(self):
        headers = self.sign_in()
        self.add_user(headers)
        users = app.load_users_meta()
        record = users["sample_user"]
        record["inbounds"] = ["vless", "vmess", "trojan", "shadowsocks", "mieru", "ssh", "smtp"]
        app.save_users_meta(users)
        app.CONFIG.update(manage_ssh=True, ssh_ports=[2222])
        path = "/sub/" + app.subscription_token(record)
        key_file = self.store.with_name("ssh-key.pub")
        key_file.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
        with patch.dict(app.os.environ, {
            "SMARTIWAY_SSH_HOST_KEY_PUB": str(key_file), "SMARTIWAY_SSH_PORTS": "2222 22",
        }), patch.object(app.MitaCLI, "get_config", return_value={"portBindings": [
            {"port": 9000, "protocol": "TCP"}, {"port": 9000, "protocol": "UDP"},
        ]}):
            status, _, response = self.request("GET", path, **{"User-Agent": "Shadowrocket/2.2.93"})
            self.assertEqual(status, 200)
            nodes = yaml.safe_load(response)["proxies"]
            self.assertEqual(len(nodes), 8)
            self.assertEqual({node["type"] for node in nodes}, {"vless", "vmess", "trojan", "ss", "mieru", "ssh"})
            self.assertEqual({node["transport"] for node in nodes if node["type"] == "mieru"}, {"TCP", "UDP"})
            self.assertEqual({node["port"] for node in nodes if node["type"] == "ssh"}, {22, 2222})
            status, _, response = self.request("GET", path, **{"X-Client": "INCY"})
            self.assertEqual(status, 200)
            uris = [urllib.parse.urlsplit(line) for line in base64.b64decode(response).decode().splitlines()]
            self.assertEqual(len(uris), 8)
            self.assertEqual({uri.scheme for uri in uris}, {"vless", "vmess", "trojan", "ss", "mierus", "ssh"})
            self.assertEqual({urllib.parse.parse_qs(uri.query)["protocol"][0] for uri in uris
                              if uri.scheme == "mierus"}, {"TCP", "UDP"})
            self.assertEqual({uri.port for uri in uris if uri.scheme == "ssh"}, {22, 2222})

    def test_server_identity_uses_configured_origin_and_rejects_untrusted_host(self):
        app.CONFIG.update(public_origin="https://panel.example.test:8443", server_host_override="")
        self.assertEqual(app.get_server_ip(), "panel.example.test")
        self.assertEqual(app.public_origin(), "https://panel.example.test:8443")
        code, _, _ = self.request("POST", "/api/auth/login", {
            "username": "admin", "password": self.admin_password,
        }, Host="spoofed.example.test", Origin="https://spoofed.example.test")
        self.assertEqual(code, 403)
        app.CONFIG["server_host_override"] = "2001:db8::1"
        self.assertEqual(app.get_server_ip(), "2001:db8::1")
        app.CONFIG["public_origin"] = ""
        self.assertEqual(app.public_origin(), "https://[2001:db8::1]")


class SmtpTlsTests(unittest.TestCase):
    def test_tls_verification_uses_system_trust_and_rejects_missing_explicit_ca(self):
        directory = Path(__file__).resolve().parent.parent / "smtp-tunnel"
        with patch.object(sys, "path", [str(directory), *sys.path]):
            client = importlib.import_module("client")

        async def verify_context():
            tunnel = client.TunnelClient(SimpleNamespace(server_host="smtp.example.test"))
            tunnel.writer = Mock()
            tunnel.reader = Mock()
            loop = Mock(start_tls=AsyncMock())
            with patch.object(client.asyncio, "get_event_loop", return_value=loop):
                await tunnel._upgrade_tls()
            _, _, context = loop.start_tls.call_args.args
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            self.assertEqual(loop.start_tls.call_args.kwargs["server_hostname"], "smtp.example.test")
            with tempfile.TemporaryDirectory() as temporary:
                tunnel.ca_cert = str(Path(temporary) / "missing.pem")
                with self.assertRaises(FileNotFoundError):
                    await tunnel._upgrade_tls()

        asyncio.run(verify_context())


if __name__ == "__main__":
    unittest.main()
