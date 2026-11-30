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
# Same lists as server-kit/bastion-action: never stopped, whatever the logs say.
PROTECTED_UNITS = frozenset({
    "ssh.service", "sshd.service", "rsyslog.service", "dbus.service", "nftables.service",
    "cron.service", "networking.service",
})  # fmt: skip
PROTECTED_UNIT_PREFIXES = ("systemd-", "bastion-", "dbus-", "user@", "getty@", "serial-getty@")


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
        if v in PROTECTED_UNITS or v.startswith(PROTECTED_UNIT_PREFIXES):
            raise ValueError("this unit is needed to run or reach the server")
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
_SUDO = f"/usr/bin/sudo -n {HELPERS}/bastion-action --root"
_CTL = "/usr/bin/systemctl"
# privilege[0] is the one sudo rule used; the rest is what bastion-action then runs as root.
ACTIONS: dict[str, ActionSpec] = {
    a.id: a
    for a in (
        ActionSpec("block_ip", "Block an address", IpParams, "ip", Risk.LOW,
                   (f"{_SUDO} block_ip <ip>",
                    f"{_NFT} add element inet bastion blocked_v4|blocked_v6 {{ <ip> }}"),
                   undo="unblock_ip"),
        ActionSpec("unblock_ip", "Unblock an address", IpParams, "ip", Risk.LOW,
                   (f"{_SUDO} unblock_ip <ip>",
                    f"{_NFT} delete element inet bastion blocked_v4|blocked_v6 {{ <ip> }}"),
                   undo_of="block_ip"),
        ActionSpec("lock_user", "Lock an account", UserParams, "user", Risk.MEDIUM,
                   (f"{_SUDO} lock_user <user>",
                    "/usr/sbin/usermod --lock --expiredate 1 <user>"), undo="unlock_user"),
        ActionSpec("unlock_user", "Unlock an account", UserParams, "user", Risk.MEDIUM,
                   (f"{_SUDO} unlock_user <user>",
                    "/usr/sbin/usermod --unlock <user> (only if it was unlocked before)",
                    "/usr/sbin/usermod --expiredate <earlier value> <user>"),
                   undo_of="lock_user"),
        ActionSpec("kill_sessions", "End all sessions of an account", UserParams, "user",
                   Risk.MEDIUM, (f"{_SUDO} kill_sessions <user>",
                                 "/usr/bin/loginctl terminate-user <user>"), irreversible=True),
        ActionSpec("remove_ssh_key", "Remove an SSH key", SshKeyParams, "ssh_key", Risk.MEDIUM,
                   (f"{_SUDO} remove_ssh_key <user> <fingerprint>",
                    "(rewrites ~<user>/.ssh/authorized_keys without the key's lines)"),
                   undo="restore_ssh_key"),
        ActionSpec("restore_ssh_key", "Restore an SSH key", SshKeyParams, "ssh_key", Risk.MEDIUM,
                   (f"{_SUDO} restore_ssh_key <user> <fingerprint>",
                    "(appends the saved lines to ~<user>/.ssh/authorized_keys)"),
                   undo_of="remove_ssh_key"),
        ActionSpec("disable_cron", "Quarantine a cron file", CronParams, "cron_file",
                   Risk.MEDIUM, (f"{_SUDO} disable_cron <file>",
                                 "(moves <file> to /var/lib/bastion/quarantine)"),
                   undo="restore_cron"),
        ActionSpec("restore_cron", "Restore a cron file", CronParams, "cron_file", Risk.MEDIUM,
                   (f"{_SUDO} restore_cron <file>",
                    "(moves <file> back with its owner and mode)"),
                   undo_of="disable_cron"),
        ActionSpec("disable_unit", "Stop and mask a service", UnitParams, "unit", Risk.MEDIUM,
                   (f"{_SUDO} disable_unit <unit>", f"{_CTL} disable --now <unit>",
                    f"{_CTL} mask <unit> (unit files in /etc are quarantined first)"),
                   undo="restore_unit"),
        ActionSpec("restore_unit", "Unmask and restore a service", UnitParams, "unit",
                   Risk.MEDIUM, (f"{_SUDO} restore_unit <unit>", f"{_CTL} unmask <unit>",
                                 f"{_CTL} enable|start <unit> (only if it was before)"),
                   undo_of="disable_unit"),
        ActionSpec("isolate_server", "Isolate the server from the network", NoParams, "server",
                   Risk.HIGH, (f"{_SUDO} isolate_server",
                               f"{_NFT} -f - (adds iso_in/iso_out chains to inet bastion)"),
                   undo="release_server"),
        ActionSpec("release_server", "End network isolation", NoParams, "server", Risk.HIGH,
                   (f"{_SUDO} release_server",
                    f"{_NFT} delete chain inet bastion iso_in|iso_out"),
                   undo_of="isolate_server"),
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
