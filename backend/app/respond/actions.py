"""Response action catalog (WP-18): everything Bastion may ever do on a server.

An action not in `ACTIONS` cannot be proposed, approved or run. Each entry has:
- a strict parameter schema; values come from log-derived entities, so the
  schema (not the caller) decides what a username, address, key fingerprint,
  cron file or unit name may look like. Anything else is rejected;
- the exact privileged command(s) `bastion-action` runs for it on the server
  (WP-19 turns these into sudoers rules; docs/permissions.md explains each);
- a risk level, and either an undo action or `irreversible=True`.

Irreversible and high-risk actions need explicit confirmation at approval.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

# Debian/Ubuntu useradd NAME_REGEX (with the optional trailing $ for machine accounts).
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\$?$")
FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9@_.\-:]{1,200}\.(service|timer)$")
CRON_FILE_RE = re.compile(
    r"^(/etc/cron\.d/[A-Za-z0-9_-]{1,100}|/var/spool/cron/crontabs/[a-z_][a-z0-9_-]{0,31}\$?)$"
)
HELPERS = "/usr/local/lib/bastion"


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


TargetKind = Literal["ip", "user", "ssh_key", "cron_file", "unit", "server"]


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


class IpParams(_Params):
    ip: str

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        addr = ipaddress.ip_address(v)  # raises ValueError on anything else
        return str(addr)


class UserParams(_Params):
    user: str = Field(max_length=33)

    @field_validator("user")
    @classmethod
    def _user(cls, v: str) -> str:
        if not USERNAME_RE.fullmatch(v):
            raise ValueError("not a valid Linux user name")
        return v


class SshKeyParams(UserParams):
    fingerprint: str = Field(max_length=60)

    @field_validator("fingerprint")
    @classmethod
    def _fp(cls, v: str) -> str:
        if not FINGERPRINT_RE.fullmatch(v):
            raise ValueError("not an OpenSSH SHA256 fingerprint")
        return v


class CronParams(_Params):
    file: str = Field(max_length=200)

    @field_validator("file")
    @classmethod
    def _file(cls, v: str) -> str:
        if not CRON_FILE_RE.fullmatch(v):
            raise ValueError("only files in /etc/cron.d/ or a user crontab")
        return v


class UnitParams(_Params):
    unit: str = Field(max_length=210)

    @field_validator("unit")
    @classmethod
    def _unit(cls, v: str) -> str:
        if not UNIT_RE.fullmatch(v) or v.startswith(("-", ".")):
            raise ValueError("not a .service or .timer unit name")
        return v


class NoParams(_Params):
    pass


@dataclass(frozen=True)
class ActionSpec:
    id: str
    title: str
    params: type[_Params]
    target: TargetKind
    risk: Risk
    privilege: tuple[str, ...]  # exact commands bastion-action runs as root
    undo: str | None = None  # action id that reverts it
    irreversible: bool = False
    undo_of: str | None = None  # set on undo actions

    @property
    def needs_confirmation(self) -> bool:
        return self.irreversible or self.risk is Risk.HIGH

    def validate(self, params: dict[str, Any]) -> _Params:
        return self.params.model_validate(params)


_NFT = "/usr/sbin/nft"
ACTIONS: dict[str, ActionSpec] = {
    a.id: a
    for a in (
        ActionSpec("block_ip", "Block an address", IpParams, "ip", Risk.LOW,
                   (f"{_NFT} add element inet bastion blocked_v4|blocked_v6 {{ <ip> }}",),
                   undo="unblock_ip"),
        ActionSpec("unblock_ip", "Unblock an address", IpParams, "ip", Risk.LOW,
                   (f"{_NFT} delete element inet bastion blocked_v4|blocked_v6 {{ <ip> }}",),
                   undo_of="block_ip"),
        ActionSpec("lock_user", "Lock an account", UserParams, "user", Risk.MEDIUM,
                   ("/usr/sbin/usermod --lock --expiredate 1 <user>",), undo="unlock_user"),
        ActionSpec("unlock_user", "Unlock an account", UserParams, "user", Risk.MEDIUM,
                   ("/usr/sbin/usermod --unlock --expiredate '' <user>",), undo_of="lock_user"),
        ActionSpec("kill_sessions", "End all sessions of an account", UserParams, "user",
                   Risk.MEDIUM, ("/usr/bin/loginctl terminate-user <user>",), irreversible=True),
        ActionSpec("remove_ssh_key", "Remove an SSH key", SshKeyParams, "ssh_key", Risk.MEDIUM,
                   (f"{HELPERS}/bastion-keys remove <user> <fingerprint>",),
                   undo="restore_ssh_key"),
        ActionSpec("restore_ssh_key", "Restore an SSH key", SshKeyParams, "ssh_key", Risk.MEDIUM,
                   (f"{HELPERS}/bastion-keys restore <user> <fingerprint>",),
                   undo_of="remove_ssh_key"),
        ActionSpec("disable_cron", "Quarantine a cron file", CronParams, "cron_file",
                   Risk.MEDIUM, (f"{HELPERS}/bastion-quarantine cron <file>",),
                   undo="restore_cron"),
        ActionSpec("restore_cron", "Restore a cron file", CronParams, "cron_file", Risk.MEDIUM,
                   (f"{HELPERS}/bastion-quarantine restore-cron <file>",),
                   undo_of="disable_cron"),
        ActionSpec("disable_unit", "Stop and mask a service", UnitParams, "unit", Risk.MEDIUM,
                   ("/usr/bin/systemctl disable --now <unit>", "/usr/bin/systemctl mask <unit>"),
                   undo="restore_unit"),
        ActionSpec("restore_unit", "Unmask and restore a service", UnitParams, "unit",
                   Risk.MEDIUM, ("/usr/bin/systemctl unmask <unit>",
                                 "/usr/bin/systemctl enable --now <unit> (if it was enabled)"),
                   undo_of="disable_unit"),
        ActionSpec("isolate_server", "Isolate the server from the network", NoParams, "server",
                   Risk.HIGH, (f"{HELPERS}/bastion-isolate on",), undo="release_server"),
        ActionSpec("release_server", "End network isolation", NoParams, "server", Risk.HIGH,
                   (f"{HELPERS}/bastion-isolate off",), undo_of="isolate_server"),
    )
}  # fmt: skip


def validate_params(action_id: str, params: dict[str, Any]) -> tuple[_Params | None, str | None]:
    """(validated params, None) or (None, reason). Never raises on bad input."""
    spec = ACTIONS.get(action_id)
    if spec is None:
        return None, "unknown action"
    try:
        return spec.validate(params), None
    except (ValidationError, ValueError, TypeError) as exc:
        first = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
        return None, f"invalid parameters: {first}"[:200]
