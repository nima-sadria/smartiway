#!/usr/bin/env python3
"""Remove the stack installed by install.sh without touching shared services."""
import argparse
import fcntl
import json
import os
import pwd
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


STACK = "smartiway-stack"
SERVICES = ("panel", "nginx", "mita", "sing-box", "smtp", "ssh", "whatsapp")


@dataclass(frozen=True)
class StackPaths:
    root: Path = Path("/opt/smartiway-stack")
    units: Path = Path("/etc/systemd/system")
    renewal_hook: Path = Path("/etc/letsencrypt/renewal-hooks/deploy/smartiway-stack")
    nginx_cache: Path = Path("/var/lib/smartiway-nginx")
    ssh_homes: Path = Path("/var/lib/smartiway-ssh-homes")
    acme_root: Path = Path("/etc/letsencrypt")
    launcher: Path = Path("/usr/local/bin/smartiway")

    @property
    def app(self):
        return self.root / "app"

    @property
    def state(self):
        return self.root / "state"


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def read_json(path):
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def check_directory(path):
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise ValueError(f"Expected a real directory at {path}.")


def unit_files(paths):
    candidates = [paths.units / f"{STACK}.target",
                  *(paths.units / f"{STACK}-{name}.service" for name in SERVICES)]
    owned = []
    for path in candidates:
        if path.is_symlink():
            raise ValueError(f"Inspect the symlink {path} before uninstalling.")
        if not path.exists():
            continue
        content = path.read_text(encoding="utf-8")
        if path.suffix == ".target":
            matches = f"Requires={STACK}-panel.service " in content
        else:
            matches = any(
                line.startswith("ExecStart=") and f"{paths.root}/" in line
                for line in content.splitlines()
            )
        if not matches:
            raise ValueError(f"{path} is outside the installer's ownership.")
        owned.append(path)
    return owned


def verify_installation(paths):
    for directory in (paths.root, paths.app, paths.state, paths.app / "data"):
        check_directory(directory)
    units = unit_files(paths)
    if paths.root.exists():
        marker = paths.state / "installer-owned"
        profile = paths.state / "install-profile"
        if not any(path.is_file() and not path.is_symlink() for path in (marker, profile)):
            raise ValueError(f"Could not identify {paths.root} as a SmartiWay installation.")
    return units


def matching_account(name, user_id):
    if not re.fullmatch(r"[a-z_][a-z0-9_.-]{1,31}", name) or not re.fullmatch(r"[0-9a-f]{32}", user_id):
        return None
    try:
        record = pwd.getpwnam(name)
    except KeyError:
        return None
    if record.pw_uid >= 1000 and record.pw_gecos == f"SmartiWay {user_id}":
        return record
    return None


def ssh_accounts(paths):
    config = read_json(paths.app / "config.json")
    if not config.get("manage_ssh"):
        return {}
    users = read_json(paths.app / "data/users_meta.json")
    return {
        name: (record["id"], account)
        for name, record in users.items()
        if (account := matching_account(name, record.get("id", ""))) is not None
    }


def restore_ssh(paths=StackPaths()):
    """Resume accounts suspended by earlier releases."""
    snapshot = paths.state / "suspended-ssh.json"
    for name, saved in read_json(snapshot).items():
        account = matching_account(name, saved["id"])
        if account is None or account.pw_uid != saved["uid"]:
            continue
        options = ["--expiredate", saved["expires"] or "-1"]
        if not saved["password_locked"]:
            options.append("--unlock")
        run("usermod", *options, "--", name)
    snapshot.unlink(missing_ok=True)


def remove_tree(path):
    check_directory(path)
    if path.is_dir():
        shutil.rmtree(path)


def owned_acme_lineage(paths):
    marker = paths.state / "acme-lineage"
    if not marker.is_file() or marker.is_symlink():
        return None
    name = marker.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"smartiway-stack-[a-zA-Z0-9.-]+", name):
        raise ValueError("Invalid SmartiWay certificate ownership record.")
    certificate = paths.state / "tls/cert.pem"
    expected = paths.acme_root / "live" / name / "fullchain.pem"
    profile = paths.state / "install-profile"
    same_installation = (profile.is_file()
                         and profile.read_text(encoding="utf-8").split()[:1] == [name.removeprefix("smartiway-stack-")])
    linked_certificate = certificate.is_symlink() and Path(os.readlink(certificate)) == expected
    if not (same_installation or linked_certificate):
        return None
    if (paths.acme_root / "renewal" / f"{name}.conf").is_file():
        return name
    return None


def uninstall(paths, *, dry_run=False):
    units = verify_installation(paths)
    accounts = ssh_accounts(paths)
    lineage = owned_acme_lineage(paths)
    check_directory(paths.ssh_homes)
    if not paths.root.exists() and not units:
        print("SmartiWay is already uninstalled.")
        return
    if dry_run:
        print(f"Would stop and remove {len(units)} SmartiWay units.")
        print(f"Would remove {len(accounts)} SmartiWay SSH accounts and any installer-owned homes.")
        print(f"Would delete application data under {paths.root}.")
        if lineage:
            print(f"Would delete the SmartiWay certificate {lineage}.")
        return

    if units:
        # Stop the panel before the other services so it cannot schedule a restart.
        run("systemctl", "daemon-reload")
        ordered = sorted(units, key=lambda path: not path.name.endswith("-panel.service"))
        for path in ordered:
            run("systemctl", "stop", path.name)
        run("systemctl", "disable", *(path.name for path in units))

    for name, (user_id, account) in accounts.items():
        home = paths.ssh_homes / user_id
        owned_home = account.pw_dir == str(home)
        if owned_home:
            check_directory(home)
            if home.exists() and home.stat().st_uid != account.pw_uid:
                raise ValueError(f"Unexpected owner of {home}.")
        if owned_home and home.exists():
            run("userdel", "--remove", "--", name)
        else:
            run("userdel", "--", name)
        if not owned_home and Path(account.pw_dir).exists():
            print(f"Kept the SSH home outside the installer directory: {account.pw_dir}")
    if paths.ssh_homes.is_dir() and not any(paths.ssh_homes.iterdir()):
        paths.ssh_homes.rmdir()

    hook = paths.renewal_hook
    if hook.is_file() and not hook.is_symlink():
        lines = hook.read_text(encoding="utf-8").splitlines()
        if any(line in lines for line in (f"systemctl reload-or-restart {STACK}-nginx.service",
                                          f"systemctl try-reload-or-restart {STACK}-nginx.service")):
            hook.unlink()
    for path in units:
        path.unlink()
    if units:
        run("systemctl", "daemon-reload")

    if lineage:
        run("certbot", "delete", "--non-interactive", "--cert-name", lineage)
    if paths.nginx_cache.is_dir() and not paths.nginx_cache.is_symlink():
        for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
            remove_tree(paths.nginx_cache / name)
        if not any(paths.nginx_cache.iterdir()):
            paths.nginx_cache.rmdir()
    if paths.launcher.is_symlink() and Path(os.readlink(paths.launcher)) == paths.root / "bin/smartiway":
        paths.launcher.unlink()
    remove_tree(paths.root)
    print("SmartiWay and its installation data were removed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Show what would be removed")
    parser.add_argument("--purge", action="store_true", help="Compatibility alias for full uninstall")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run the uninstaller with sudo.")
    try:
        if args.dry_run:
            uninstall(StackPaths(), dry_run=True)
        else:
            with open(f"/run/{STACK}.lock", "a", encoding="utf-8") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                uninstall(StackPaths())
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"SmartiWay: {error}\n")


if __name__ == "__main__":
    main()
