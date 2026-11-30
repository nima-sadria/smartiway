import io
import json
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
        self.paths = uninstall.StackPaths(base / "stack", base / "systemd", base / "hook", base / "cache")
        for directory in (self.paths.app / "data", self.paths.state, self.paths.units,
                          self.paths.root / "venv", self.paths.root / "bin", self.paths.nginx_cache / "body"):
            directory.mkdir(parents=True)
        (self.paths.state / "install-profile").write_text("localhost 18088 1 0\n")
        (self.paths.state / "credentials.key").write_text("test key")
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
            "test_user": SimpleNamespace(pw_uid=1001, pw_gecos="SmartiWay " + self.user_id),
            "shared_user": SimpleNamespace(pw_uid=1002, pw_gecos="Human User"),
        }
        identities = patch("uninstall.pwd.getpwnam", side_effect=lambda name: self.accounts[name])
        identities.start()
        self.addCleanup(identities.stop)

    def test_default_retains_data_and_restores_ssh(self):
        requests = []

        def execute(*args):
            requests.append(args)
            if args[0] == "getent":
                return "test_user:$hash:0:0:99:7::20300:\n"
            return ""

        with patch("uninstall.run", side_effect=execute), redirect_stdout(io.StringIO()):
            uninstall.uninstall(self.paths, dry_run=True)
            self.assertEqual(requests, [])
            self.assertTrue(self.panel.exists())
            uninstall.uninstall(self.paths)
            uninstall.uninstall(self.paths)
            self.assertIn(("usermod", "--lock", "--expiredate", "1970-01-02", "--", "test_user"), requests)
            self.assertEqual(next(call for call in requests if call[:2] == ("systemctl", "stop")),
                             ("systemctl", "stop", self.panel.name))
            self.assertEqual(len([call for call in requests if call[0] == "getent"]), 1)
            self.assertFalse(self.panel.exists())
            self.assertFalse(self.target.exists())
            self.assertFalse(self.paths.renewal_hook.exists())
            self.assertTrue(self.shared.exists())
            self.assertFalse((self.paths.root / "venv").exists())
            self.assertTrue((self.paths.state / "credentials.key").exists())
            self.assertTrue((self.paths.app / "data/users_meta.json").exists())
            self.assertTrue((self.paths.state / "suspended-ssh.json").exists())
            uninstall.restore_ssh(self.paths)
        self.assertIn(("usermod", "--expiredate", "20300", "--unlock", "--", "test_user"), requests)
        self.assertFalse((self.paths.state / "suspended-ssh.json").exists())

    def test_purge_keeps_foreign_services_and_certificate_targets(self):
        certificate = Path(self.directory.name) / "shared-cert.pem"
        certificate.write_text("certificate maintained elsewhere")
        (self.paths.state / "certificate").symlink_to(certificate)
        with patch("uninstall.run", return_value="") as execute, redirect_stdout(io.StringIO()):
            uninstall.uninstall(self.paths, purge=True)
            uninstall.uninstall(self.paths, purge=True)
            execute.assert_any_call("userdel", "--", "test_user")
            self.assertNotIn(("userdel", "--", "shared_user"), [call.args for call in execute.call_args_list])
        self.assertFalse(self.paths.root.exists())
        self.assertTrue(self.shared.exists())
        self.assertTrue(certificate.exists())

    def test_fails_before_changes_for_foreign_unit(self):
        self.panel.write_text("[Service]\nExecStart=/somewhere/else/program\n")
        with patch("uninstall.run") as execute, self.assertRaisesRegex(ValueError, "ownership"):
            uninstall.uninstall(self.paths, purge=True)
        execute.assert_not_called()
        self.assertTrue(self.panel.exists())
        self.assertTrue(self.paths.root.exists())


if __name__ == "__main__":
    unittest.main()
