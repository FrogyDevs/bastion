"""SSH plumbing for response actions (WP-19): keys, host keys, command lines, transport.

- Each tenant has one executor key (Ed25519), created by Bastion. The private
  key is stored encrypted with the master key (context bound to the tenant) and
  only decrypted for the length of one SSH call. The public key is what the
  admin installs with server-kit/install-response.sh.
- Each server's SSH host key is pinned (reported at enrollment or set by the
  admin). Without it there is no connection: no trust on first use.
- The command sent is built here from validated parameters only. On the server
  it arrives as SSH_ORIGINAL_COMMAND for the forced command `bastion-action`.
- `OpenSshTransport` runs the system OpenSSH client with an argument list (no
  shell), no config files, no agent, no forwarding, strict host key checking,
  timeouts and capped output.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.core.secretbox import SecretBox
from app.models import Server
from app.respond.actions import ACTIONS

EXECUTOR_KEY_SETTING = "executor_ssh_key"
REMOTE_USER = "bastion"
MAX_OUTPUT = 64 * 1024
HOST_KEY_TYPES = {
    "ssh-ed25519": "ssh-ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
    "ssh-rsa": "rsa-sha2-512,rsa-sha2-256",
}
_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


class SshConfigError(ValueError):
    """An SSH address, port or key is not acceptable."""


# --- host keys and addresses -----------------------------------------------------------------


def parse_host_key(value: str) -> str:
    """Normalise "<type> <base64> [comment]" to "<type> <base64>", or raise SshConfigError."""
    parts = value.strip().split()
    if len(parts) < 2 or parts[0] not in HOST_KEY_TYPES or len(parts[1]) > 2000:
        raise SshConfigError("not an SSH host public key (ssh-ed25519, ecdsa-sha2-*, ssh-rsa)")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise SshConfigError("host key is not valid base64") from None
    n = int.from_bytes(blob[:4], "big") if len(blob) >= 4 else -1
    if n <= 0 or blob[4 : 4 + n] != parts[0].encode():
        raise SshConfigError("host key type does not match its data")
    return f"{parts[0]} {parts[1]}"


def key_fingerprint(public_key: str) -> str:
    """OpenSSH SHA256 fingerprint of "<type> <base64>"."""
    blob = base64.b64decode(public_key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def parse_ssh_host(value: str) -> str:
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(value) or value.startswith("-"):
        raise SshConfigError("not a host name or IP address")
    return value.lower()


def parse_ssh_port(value: int) -> int:
    if not 1 <= value <= 65535:
        raise SshConfigError("port must be between 1 and 65535")
    return value


def configure_server_ssh(
    session: Session,
    server: Server,
    *,
    actor: Actor,
    host: str | None = None,
    port: int | None = None,
    host_key: str | None = None,
) -> dict[str, Any]:
    """Set where the executor connects and which host key it pins. Audited."""
    old = server_ssh_public(server)
    if host is not None:
        server.ssh_host = parse_ssh_host(host)
    if port is not None:
        server.ssh_port = parse_ssh_port(port)
    if host_key is not None:
        server.ssh_host_key = parse_host_key(host_key)
    new = server_ssh_public(server)
    if new != old:
        session.flush()
        record(
            session,
            server.tenant_id,
            actor=actor,
            event_type=EventType.SERVER_SSH_CHANGED,
            target=f"server:{server.id}",
            payload={"old": old, "new": new},
        )
    return new


def server_ssh_public(server: Server) -> dict[str, Any]:
    return {
        "host": server.ssh_host,
        "port": server.ssh_port,
        "host_key": key_fingerprint(server.ssh_host_key) if server.ssh_host_key else None,
    }


# --- executor key ----------------------------------------------------------------------------


def _key_context(tenant_id: uuid.UUID) -> str:
    return f"bastion:respond:executor-ssh-key:v1:{tenant_id}"


@dataclass(frozen=True)
class ExecutorKey:
    public_key: str  # "ssh-ed25519 AAAA... bastion-executor"
    fingerprint: str
    created_at: str


def executor_key(session: Session, tenant_id: uuid.UUID) -> ExecutorKey | None:
    stored = SettingRepository(session, tenant_id).get_value(EXECUTOR_KEY_SETTING, None)
    if not isinstance(stored, dict) or "public" not in stored:
        return None
    return ExecutorKey(str(stored["public"]), str(stored["fingerprint"]), str(stored["created_at"]))


def ensure_executor_key(
    session: Session, box: SecretBox, tenant_id: uuid.UUID, *, actor: Actor, rotate: bool = False
) -> ExecutorKey:
    """The tenant's executor key, creating (or with rotate=True replacing) it."""
    current = executor_key(session, tenant_id)
    if current is not None and not rotate:
        return current
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )
    new = ExecutorKey(f"{public} bastion-executor", key_fingerprint(public),
                      datetime.now(UTC).isoformat())  # fmt: skip
    SettingRepository(session, tenant_id).set_value(
        EXECUTOR_KEY_SETTING,
        {
            "public": new.public_key,
            "fingerprint": new.fingerprint,
            "created_at": new.created_at,
            "private_encrypted": box.encrypt(private_pem, context=_key_context(tenant_id)),
        },
    )
    record(
        session,
        tenant_id,
        actor=actor,
        event_type=EventType.EXECUTOR_KEY_CREATED,
        target=f"tenant:{tenant_id}",
        payload={"fingerprint": new.fingerprint,
                 "replaced": current.fingerprint if current else None},
    )  # fmt: skip
    return new


def load_private_key(session: Session, box: SecretBox, tenant_id: uuid.UUID) -> bytes | None:
    stored = SettingRepository(session, tenant_id).get_value(EXECUTOR_KEY_SETTING, None)
    if not isinstance(stored, dict) or "private_encrypted" not in stored:
        return None
    return box.decrypt(str(stored["private_encrypted"]), context=_key_context(tenant_id))


# --- command line ----------------------------------------------------------------------------

_PARAM_ORDER: dict[str, tuple[str, ...]] = {
    "ip": ("ip",),
    "user": ("user",),
    "ssh_key": ("user", "fingerprint"),
    "cron_file": ("file",),
    "unit": ("unit",),
    "server": (),
}


def build_command(action: str, params: dict[str, Any], *, dry_run: bool) -> str:
    """The exact line bastion-action receives. Values are re-validated here."""
    spec = ACTIONS[action]
    values = spec.validate(params).model_dump()
    args = [str(values[name]) for name in _PARAM_ORDER[spec.target]]
    for arg in args:
        if (
            not arg
            or " " in arg
            or arg.startswith("-")
            or not arg.isascii()
            or not arg.isprintable()
        ):
            raise SshConfigError("parameter is not safe to send")
    return " ".join([action, *(["--dry-run"] if dry_run else []), *args])


# --- transport -------------------------------------------------------------------------------


@dataclass(frozen=True)
class SshTarget:
    host: str
    port: int
    host_key: str  # pinned "<type> <base64>"
    user: str = REMOTE_USER


@dataclass(frozen=True)
class TransportResult:
    exit_code: int  # 255 = ssh itself failed (connect, auth, host key)
    stdout: str
    stderr: str
    timed_out: bool = False


class Transport(Protocol):
    def run(self, target: SshTarget, private_key: bytes, command: str) -> TransportResult: ...


def _private_tmpdir() -> str:
    # mkdtemp makes a private 0700 directory; tmpfs keeps the key off disk.
    shm = "/dev/shm"  # noqa: S108
    base = shm if os.path.isdir(shm) and os.access(shm, os.W_OK) else None
    return tempfile.mkdtemp(prefix="bastion-ssh-", dir=base)


class OpenSshTransport:
    """Runs /usr/bin/ssh. Nothing but the fixed command line goes to the server."""

    def __init__(self, ssh_binary: str = "/usr/bin/ssh", *, connect_timeout: int = 10,
                 command_timeout: float = 120.0) -> None:  # fmt: skip
        self.ssh_binary = ssh_binary
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout

    def argv(self, target: SshTarget, key_file: str, known_hosts: str, command: str) -> list[str]:
        key_type = target.host_key.split()[0]
        options = {
            "BatchMode": "yes",
            "IdentitiesOnly": "yes",
            "IdentityAgent": "none",
            "PubkeyAuthentication": "yes",
            "PasswordAuthentication": "no",
            "KbdInteractiveAuthentication": "no",
            "StrictHostKeyChecking": "yes",
            "UserKnownHostsFile": known_hosts,
            "GlobalKnownHostsFile": "/dev/null",
            "HostKeyAlgorithms": HOST_KEY_TYPES[key_type],
            "UpdateHostKeys": "no",
            "CheckHostIP": "no",
            "ConnectTimeout": str(self.connect_timeout),
            "ServerAliveInterval": "10",
            "ServerAliveCountMax": "3",
            "ForwardAgent": "no",
            "ForwardX11": "no",
            "ClearAllForwardings": "yes",
            "PermitLocalCommand": "no",
            "ControlMaster": "no",
            "ControlPath": "none",
            "RequestTTY": "no",
            "LogLevel": "ERROR",
        }
        argv = [self.ssh_binary, "-F", "/dev/null", "-T", "-n", "-i", key_file,
                "-p", str(target.port), "-l", target.user]  # fmt: skip
        for name, value in options.items():
            argv += ["-o", f"{name}={value}"]
        return [*argv, "--", target.host, command]

    def run(self, target: SshTarget, private_key: bytes, command: str) -> TransportResult:
        host = parse_ssh_host(target.host)
        host_key = parse_host_key(target.host_key)
        tmp = _private_tmpdir()
        try:
            os.chmod(tmp, 0o700)
            key_file = os.path.join(tmp, "id")
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(private_key)
            known_hosts = os.path.join(tmp, "known_hosts")
            name = host if target.port == 22 else f"[{host}]:{target.port}"
            with open(known_hosts, "w", encoding="ascii") as fh:
                fh.write(f"{name} {host_key}\n")
            argv = self.argv(SshTarget(host, target.port, host_key, target.user), key_file,
                             known_hosts, command)  # fmt: skip
            return self._exec(argv, {"PATH": "/usr/bin:/bin", "HOME": tmp, "LC_ALL": "C"})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _exec(self, argv: list[str], env: dict[str, str]) -> TransportResult:
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed argv, validated values, no shell
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env,
            )  # fmt: skip
        except OSError as exc:
            return TransportResult(255, "", f"could not start ssh: {type(exc).__name__}")
        out, err = bytearray(), bytearray()
        deadline = time.monotonic() + self.command_timeout
        timed_out = False
        assert proc.stdout is not None and proc.stderr is not None  # noqa: S101
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, out)
        sel.register(proc.stderr, selectors.EVENT_READ, err)
        try:
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                for key, _ in sel.select(timeout=min(remaining, 1.0)):
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    buf: bytearray = key.data
                    if len(buf) < MAX_OUTPUT:
                        buf.extend(chunk[: MAX_OUTPUT - len(buf)])
        finally:
            sel.close()
            if timed_out:
                proc.kill()
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                code = proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        return TransportResult(
            255 if timed_out else code,
            out.decode("utf-8", "replace"),
            err.decode("utf-8", "replace"),
            timed_out=timed_out,
        )
