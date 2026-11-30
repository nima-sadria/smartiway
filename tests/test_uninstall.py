import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import uninstall


class UninstallTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        base = Path(self.directory.name)
        self.paths = uninstall.StackPaths(base / "stack", base / "systemd", base / "hook", base / "cache",
                                           base / "ssh-homes", base / "letsencrypt", base / "smartiway")
        for directory in (self.paths.app / "data", self.paths.state, self.paths.units,
                          self.paths.root / "venv", self.paths.root / "bin", self.paths.nginx_cache / "body",
                          self.paths.ssh_homes, self.paths.acme_root / "renewal"):
            directory.mkdir(parents=True)
        (self.paths.state / "install-profile").write_text("localhost 18088 1 0\n")
        (self.paths.state / "credentials.key").write_text("test key")
        self.paths.launcher.symlink_to(self.paths.root / "bin/smartiway")
        (self.paths.app / "config.json").write_text(json.dumps({"manage_ssh": True}))
        self.user_id = "a" * 32
        (self.paths.app / "data/users_meta.json").write_text(
            json.dumps({"test_user": {"id": self.user_id}, "shared_user": {"id": "b" * 32}})
        )
        self.panel = self.paths.units / "smartiway-stack-panel.service"
        self.panel.write_text(f"[Service]\nExecStart=/usr/bin/python3 {self.paths.app}/app.py\n")
        self.target = self.paths.units / "smartiway-stack.target"
        self.target.write_text("[Unit]\nRequires=smartiway-stack-panel.service smartiway-stack-nginx.service\n")
        self.shared = self.paths.units / "nginx.service"
        self.shared.write_text("[Service]\nExecStart=/usr/sbin/nginx\n")
        self.paths.renewal_hook.write_text("systemctl try-reload-or-restart smartiway-stack-nginx.service\n")
        self.accounts = {
            "test_user": SimpleNamespace(pw_uid=1001, pw_gecos="SmartiWay " + self.user_id,
                                         pw_dir=str(base / "older-ssh-home")),
            "shared_user": SimpleNamespace(pw_uid=1002, pw_gecos="Human User"),
        }
        identities = patch("uninstall.pwd.getpwnam", side_effect=lambda name: self.accounts[name])
        identities.start()
        self.addCleanup(identities.stop)

    def test_default_fully_removes_owned_data_accounts_and_renewal(self):
        home = self.paths.ssh_homes / self.user_id
        home.mkdir()
        home_owner = os.getuid() or 1001
        if not os.getuid():
            os.chown(home, home_owner, -1)
        self.accounts["test_user"].pw_uid = home_owner
        self.accounts["test_user"].pw_dir = str(home)
        lineage = "smartiway-stack-proxy.example.test"
        (self.paths.state / "tls").mkdir()
        (self.paths.state / "acme-lineage").write_text(lineage)
        (self.paths.acme_root / "renewal" / (lineage + ".conf")).touch()
        (self.paths.state / "tls/cert.pem").symlink_to(
            self.paths.acme_root / "live" / lineage / "fullchain.pem"
        )
        requests = []

        def execute(*args):
            requests.append(args)
            if args == ("userdel", "--remove", "--", "test_user"):
                home.rmdir()
            return ""

        with patch("uninstall.run", side_effect=execute), redirect_stdout(io.StringIO()):
            uninstall.uninstall(self.paths, dry_run=True)
            self.assertFalse(requests)
            self.assertTrue(self.panel.exists())
            self.assertTrue(self.paths.launcher.is_symlink())
            uninstall.uninstall(self.paths)
            uninstall.uninstall(self.paths)

        self.assertIn(("userdel", "--remove", "--", "test_user"), requests)
        self.assertIn(("certbot", "delete", "--non-interactive", "--cert-name", lineage), requests)
        self.assertEqual(next(call for call in requests if call[:2] == ("systemctl", "stop")),
                         ("systemctl", "stop", self.panel.name))
        self.assertFalse(self.paths.root.exists())
        self.assertFalse(self.paths.launcher.is_symlink())
        self.assertFalse(self.panel.exists())
        self.assertFalse(self.target.exists())
        self.assertFalse(self.paths.renewal_hook.exists())
        self.assertFalse(self.paths.ssh_homes.exists())
        self.assertFalse(self.paths.nginx_cache.exists())
        self.assertTrue(self.shared.exists())

    def test_foreign_services_legacy_home_and_external_certificate_are_kept(self):
        cert = Path(self.directory.name) / "shared-cert.pem"
        cert.write_text("certificate maintained elsewhere")
        home = Path(self.accounts["test_user"].pw_dir)
        home.mkdir()
        (self.paths.state / "tls").mkdir()
        (self.paths.state / "tls/cert.pem").symlink_to(cert)
        with patch("uninstall.run", return_value="") as execute, redirect_stdout(io.StringIO()):
            uninstall.uninstall(self.paths)
            execute.assert_any_call("userdel", "--", "test_user")
            self.assertFalse(any(call.args[0] == "certbot" or "shared_user" in call.args
                                 for call in execute.call_args_list))
        self.assertFalse(self.paths.root.exists())
        self.assertTrue(self.shared.exists())
        self.assertTrue(cert.exists())
        self.assertTrue(home.exists())

    def test_can_resume_accounts_suspended_by_an_older_release(self):
        snapshot = self.paths.state / "suspended-ssh.json"
        snapshot.write_text(json.dumps({"test_user": {"id": self.user_id, "uid": 1001,
                                                       "password_locked": False, "expires": "20300"}}))
        with patch("uninstall.run", return_value="") as execute:
            uninstall.restore_ssh(self.paths)
            execute.assert_called_once_with("usermod", "--expiredate", "20300", "--unlock", "--", "test_user")
        self.assertFalse(snapshot.exists())

    def test_fails_before_changes_for_foreign_unit(self):
        self.panel.write_text("[Service]\nExecStart=/somewhere/else/program\n")
        with patch("uninstall.run") as execute, self.assertRaisesRegex(ValueError, "ownership"):
            uninstall.uninstall(self.paths)
        execute.assert_not_called()
        self.assertTrue(self.panel.exists())
        self.assertTrue(self.paths.root.exists())


if __name__ == "__main__":
    unittest.main()
