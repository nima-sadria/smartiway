#!/usr/bin/env python3
"""Install the latest stable SagerNet sing-box release for the local stack."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time


ROOT = Path("/opt/smartiway-stack")
PERMISSION = ROOT / "state/allow-node-core-update"
UNIT = "smartiway-stack-sing-box.service"
RELEASE = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"


def fetch(url, destination, max_size):
    subprocess.run([
        "curl", "--proto", "=https", "--proto-redir", "=https", "--fail", "--silent",
        "--show-error", "--location", "--max-time", "120", "--max-filesize", str(max_size),
        "--output", str(destination), url,
    ], check=True, timeout=125)


def version(binary):
    output = subprocess.check_output([binary, "version"], text=True, timeout=5)
    if not (match := re.match(r"sing-box version (\d+\.\d+\.\d+)(?:\s|$)", output)):
        raise ValueError("Expected a stable sing-box version")
    return tuple(map(int, match[1].split(".")))


def restart():
    subprocess.run(["systemctl", "restart", UNIT], check=True, timeout=30)
    time.sleep(2)
    subprocess.run(["systemctl", "is-active", "--quiet", UNIT], check=True, timeout=5)


def update(work):
    binary = ROOT / "bin/sing-box"
    config = ROOT / "state/sing-box/config.json"
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True, timeout=5).strip()
    if arch not in {"amd64", "arm64"}:
        raise ValueError("Unsupported sing-box architecture")
    metadata = work / "release.json"
    fetch(RELEASE, metadata, 4_000_000)
    release = json.loads(metadata.read_bytes())
    tag = release.get("tag_name", "")
    if release.get("draft") or release.get("prerelease") or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Expected an official stable sing-box release")
    target = tuple(map(int, tag[1:].split(".")))
    if target <= version(binary):
        print("Installed sing-box is already at or above the latest stable version.")
        return
    name = f"sing-box_{tag[1:]}_linux_{arch}.deb"
    url = f"https://github.com/SagerNet/sing-box/releases/download/{tag}/{name}"
    asset = next((item for item in release["assets"] if item.get("name") == name), {})
    digest = asset.get("digest") or ""
    if asset.get("browser_download_url") != url or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Expected the official Debian asset and a SHA-256 digest")
    package = work / name
    fetch(url, package, 100_000_000)
    with package.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest[7:]:
            raise ValueError("sing-box asset integrity check failed")
    subprocess.run(["dpkg-deb", "-x", package, work / "package"], check=True, timeout=45)
    candidate = work / "package/usr/bin/sing-box"
    if version(candidate) != target:
        raise ValueError("Downloaded sing-box version does not match the release")
    subprocess.run([candidate, "check", "-c", config], check=True, timeout=15)
    previous = work / "previous"
    staged = work / "candidate"
    shutil.copy2(binary, previous)
    shutil.copyfile(candidate, staged)
    staged.chmod(0o755)
    os.replace(staged, binary)
    try:
        restart()
    except Exception:
        os.replace(previous, binary)
        restart()
        raise
    print(f"sing-box updated to {tag}.")


if __name__ == "__main__":
    with open("/run/smartiway-stack.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not PERMISSION.is_file():
            raise SystemExit("Remote sing-box updates are disabled.")
        with tempfile.TemporaryDirectory(dir=ROOT / "bin", prefix=".sing-box-update-") as directory:
            update(Path(directory))
