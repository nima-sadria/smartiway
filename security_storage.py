import base64
import json
import os
import secrets
import stat
import tempfile
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PASSWORD_HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)


def verify_argon_hash(encoded, password):
    try:
        return PASSWORD_HASHER.verify(encoded, password)
    except (InvalidHashError, VerificationError):
        return False


def atomic_write(path, content, *, preserve_owner=False):
    path = Path(path)
    previous = path.stat() if preserve_owner and path.exists() else None
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            if previous is not None and hasattr(os, "fchown"):
                os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_json(path, value):
    atomic_write(path, json.dumps(value, indent=4).encode("utf-8"))


class CredentialVault:
    def __init__(self, path):
        self.path = Path(path)

    def initialize(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            self.cipher()
            return
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(AESGCM.generate_key(bit_length=256))
            stream.flush()
            os.fsync(stream.fileno())

    def cipher(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError("Credential key is missing. Run the offline setup or restore the key.")
        if os.name == "posix" and stat.S_IMODE(self.path.stat().st_mode) & 0o077:
            raise ValueError("Credential key must have private permissions (0600).")
        return AESGCM(self.path.read_bytes())

    def seal(self, value, purpose):
        nonce = secrets.token_bytes(12)
        ciphertext = self.cipher().encrypt(nonce, value.encode("utf-8"), purpose.encode("utf-8"))
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def open(self, value, purpose):
        payload = base64.urlsafe_b64decode(value)
        try:
            return self.cipher().decrypt(payload[:12], payload[12:], purpose.encode("utf-8")).decode("utf-8")
        except InvalidTag:
            raise ValueError("Stored credential failed authentication. Check the encryption key.") from None
