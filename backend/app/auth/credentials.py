"""Password hashing (argon2id) and TOTP (RFC 6238). No I/O here."""

from __future__ import annotations

import secrets
from datetime import datetime
from functools import lru_cache

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD = 12
MAX_PASSWORD = 256
TOTP_STEP_S = 30
TOTP_ISSUER = "Bastion"

_hasher = PasswordHasher()  # argon2id with the library's current OWASP-style defaults


class PasswordPolicyError(ValueError):
    pass


def check_password_policy(password: str) -> None:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise PasswordPolicyError(
            f"the password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters long"
        )
    if password.strip() != password or len(set(password)) < 5:
        raise PasswordPolicyError("the password is too simple")


def hash_password(password: str) -> str:
    check_password_policy(password)
    return _hasher.hash(password)


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return _hasher.hash(secrets.token_urlsafe(16))


def verify_password(stored: str | None, password: str) -> bool:
    """Constant work whether or not the account exists (unknown users hit a dummy hash)."""
    if len(password) > MAX_PASSWORD:
        password = password[:MAX_PASSWORD]
    try:
        return _hasher.verify(stored or _dummy_hash(), password) and stored is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored: str) -> bool:
    try:
        return _hasher.check_needs_rehash(stored)
    except InvalidHashError:
        return True


def new_totp_secret() -> str:
    return pyotp.random_base32(32)  # 160 bits


def provisioning_uri(secret: str, account: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=TOTP_ISSUER)


def totp_step(when: datetime) -> int:
    return int(when.timestamp()) // TOTP_STEP_S


def verify_totp(secret: str, code: str, when: datetime, last_step: int | None) -> int | None:
    """The matching time step (±1 for clock drift), or None. A step at or before
    `last_step` is refused, so a code works only once."""
    code = code.strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    now_step = totp_step(when)
    for step in (now_step, now_step - 1, now_step + 1):
        if last_step is not None and step <= last_step:
            continue
        if secrets.compare_digest(totp.at(step * TOTP_STEP_S), code):
            return step
    return None
