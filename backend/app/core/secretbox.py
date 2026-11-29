"""Encryption at rest for secrets stored in the database.

AES-256-GCM with a 32-byte master key read from a file (a Docker secret in
compose, see deploy/README.md). Each value gets a random 96-bit nonce and is
bound to a *context* string via AEAD associated data, so a ciphertext stored
for one purpose (e.g. the CA key) can't be swapped in for another.

Stored format: ``v1:<key id>:<base64 nonce>:<base64 ciphertext+tag>``.
The key id (first 16 hex chars of SHA-256 of the key) lets us detect a wrong
key and supports rotation later.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import ConfigError

KEY_BYTES = 32
_VERSION = "v1"


class SecretBoxError(RuntimeError):
    """Decryption failed: wrong key, wrong context or tampered ciphertext."""


@dataclass(frozen=True)
class SecretBox:
    key: bytes

    def __post_init__(self) -> None:
        if len(self.key) != KEY_BYTES:
            raise ConfigError(f"Master key must be exactly {KEY_BYTES} bytes")

    def __repr__(self) -> str:  # never show the key
        return f"SecretBox(key_id={self.key_id})"

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.key).hexdigest()[:16]

    def encrypt(self, plaintext: bytes, *, context: str) -> str:
        nonce = os.urandom(12)
        ciphertext = AESGCM(self.key).encrypt(nonce, plaintext, context.encode())
        return ":".join(
            (
                _VERSION,
                self.key_id,
                base64.b64encode(nonce).decode(),
                base64.b64encode(ciphertext).decode(),
            )
        )

    def decrypt(self, token: str, *, context: str) -> bytes:
        try:
            version, key_id, nonce_b64, ct_b64 = token.split(":")
        except ValueError:
            raise SecretBoxError("malformed ciphertext") from None
        if version != _VERSION:
            raise SecretBoxError(f"unsupported ciphertext version {version!r}")
        if key_id != self.key_id:
            raise SecretBoxError("ciphertext was encrypted with a different master key")
        try:
            nonce = base64.b64decode(nonce_b64, validate=True)
            ciphertext = base64.b64decode(ct_b64, validate=True)
            return AESGCM(self.key).decrypt(nonce, ciphertext, context.encode())
        except (InvalidTag, binascii.Error, ValueError):
            raise SecretBoxError("decryption failed (tampered data or wrong context)") from None


def generate_key_text() -> str:
    """A new master key, base64-encoded, for writing to the key file."""
    return base64.b64encode(os.urandom(KEY_BYTES)).decode() + "\n"


def load_secretbox(path: str | Path) -> SecretBox:
    """Read the base64 master key file; fail with a clear message if unusable."""
    key_path = Path(path)
    try:
        text = key_path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise ConfigError(
            f"Master key file {key_path} not found. Create one with scripts/gen-master-key.sh"
        ) from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(
            f"Master key file {key_path} is unreadable: {type(exc).__name__}"
        ) from None
    try:
        key = base64.b64decode(text, validate=True)
    except binascii.Error:
        raise ConfigError(f"Master key file {key_path} is not valid base64") from None
    return SecretBox(key)
