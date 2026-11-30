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
import tempfile
from dataclasses import dataclass
from pathlib import Path


STACK = "smartiway-stack"
SERVICES = ("panel", "nginx", "mita", "sing-box", "smtp", "ssh", "whatsapp")
APP_FILES = ("app.py", "security_storage.py", "requirements.txt", "whatsapp_proxy_server.py", "uninstall.py")
APP_DIRS = ("static", "smtp-tunnel", "__pycache__")


@dataclass(frozen=True)
class StackPaths:
    root: Path = Path("/opt/smartiway-stack")
    units: Path = Path("/etc/systemd/system")
    renewal_hook: Path = Path("/etc/letsencrypt/renewal-hooks/deploy/smartiway-stack")
    nginx_cache: Path = Path("/var/lib/smartiway-nginx")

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


def write_json(path, document):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(document, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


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


def suspend_ssh(paths, accounts):
    if not accounts:
        return
    snapshot = paths.state / "suspended-ssh.json"
    suspended = read_json(snapshot)
    for name, (user_id, account) in accounts.items():
        original = suspended.get(name)
        if original and (original["id"] != user_id or original["uid"] != account.pw_uid):
            raise ValueError(f"The recorded SSH ownership changed for {name}.")
        if original is None:
            shadow = run("getent", "shadow", name).strip().split(":")
            suspended[name] = {
                "id": user_id, "uid": account.pw_uid,
                "password_locked": shadow[1].startswith(("!", "*")),
                "expires": shadow[7],
            }
            write_json(snapshot, suspended)
        run("usermod", "--lock", "--expiredate", "1970-01-02", "--", name)


def restore_ssh(paths=StackPaths()):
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


def uninstall(paths, *, purge=False, dry_run=False):
    units = verify_installation(paths)
    accounts = ssh_accounts(paths)
    if not paths.root.exists() and not units:
        print("SmartiWay is already uninstalled.")
        return
    if dry_run:
        print(f"Would stop and remove {len(units)} SmartiWay units.")
        action = "remove" if purge else "suspend"
        print(f"Would {action} {len(accounts)} SmartiWay SSH accounts.")
        print(f"Would {'delete' if purge else 'preserve'} application data under {paths.root}.")
        return

    if units:
        # Stop the panel before the other services so it cannot schedule a restart.
        run("systemctl", "daemon-reload")
        ordered = sorted(units, key=lambda path: not path.name.endswith("-panel.service"))
        for path in ordered:
            run("systemctl", "stop", path.name)
        run("systemctl", "disable", *(path.name for path in units))

    if purge:
        for name in accounts:
            run("userdel", "--", name)
    else:
        suspend_ssh(paths, accounts)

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

    if paths.root.is_dir():
        if purge:
            remove_tree(paths.root)
        else:
            for name in APP_FILES:
                (paths.app / name).unlink(missing_ok=True)
            for name in APP_DIRS:
                remove_tree(paths.app / name)
            for name in ("bin", "venv"):
                remove_tree(paths.root / name)
    if paths.nginx_cache.is_dir() and not paths.nginx_cache.is_symlink():
        for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
            remove_tree(paths.nginx_cache / name)
        if not any(paths.nginx_cache.iterdir()):
            paths.nginx_cache.rmdir()
    print("SmartiWay uninstalled." if purge else f"SmartiWay uninstalled. Data kept in {paths.root}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Show what would be removed")
    parser.add_argument("--purge", action="store_true", help="Also delete SmartiWay data and its managed SSH accounts")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run the uninstaller with sudo.")
    try:
        if args.dry_run:
            uninstall(StackPaths(), purge=args.purge, dry_run=True)
        else:
            with open(f"/run/{STACK}.lock", "a", encoding="utf-8") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                uninstall(StackPaths(), purge=args.purge)
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"SmartiWay: {error}\n")


if __name__ == "__main__":
    main()
