"""Syslog TLS receiver (RFC 5425) with mutual TLS.

Flow per connection:
  accept -> connection cap -> TLS handshake (client cert required, our CA only)
  -> identity check (current serial of an active server, CN = server id)
  -> per-server connection cap -> read frames -> rate limits -> per-server queue

A single writer drains the per-server queues round-robin into the sink, so a
flood from one server can't starve the others. When a queue is full the
connection simply stops reading: TCP backpressure makes rsyslog queue on the
server side, so nothing that was accepted is dropped. Every rejection and
limit hit is counted by kind (see `ErrorKind`) and logged without message
content.
"""

from __future__ import annotations

import asyncio
import contextlib
import enum
import logging
import os
import ssl
import tempfile
import time
import uuid
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.ingest import relp
from app.ingest.ca import CertificateAuthority
from app.ingest.framing import ByteStream, Frame, FrameError, cap_message, read_frame
from app.ingest.identity import (
    IdentityRejectedError,
    IdentityResolver,
    ServerIdentity,
    check_identity,
)
from app.ingest.relp import read_relp_frame, sniff_relp
from app.ingest.sink import MessageSink, ReceivedMessage
from app.ingest.syslog import parse_syslog

log = logging.getLogger(__name__)


class ErrorKind(enum.StrEnum):
    """Error taxonomy. Every value is a counter in `ReceiverMetrics`."""

    TLS_NO_CLIENT_CERT = "tls_no_client_cert"
    TLS_UNTRUSTED_CERT = "tls_untrusted_cert"  # not signed by our CA, expired, wrong usage
    TLS_ERROR = "tls_error"  # protocol version, ciphers, garbage instead of TLS
    BAD_CLIENT_CERT = "bad_client_cert"  # chains to our CA but isn't a valid server cert
    UNKNOWN_OR_REVOKED = "unknown_or_revoked"  # revoked server or replaced certificate
    MALFORMED_FRAME = "malformed_frame"
    OVERSIZE = "oversize"  # frame over the hard limit: connection closed
    TRUNCATED = "truncated"  # message over max size: kept, cut, flagged
    RATE_LIMITED = "rate_limited"  # reads paused to respect a rate limit
    CONNECTION_LIMIT = "connection_limit"
    TIMEOUT = "timeout"
    REVOKED_DURING_CONNECTION = "revoked_during_connection"


@dataclass(frozen=True)
class ReceiverConfig:
    host: str = "0.0.0.0"  # noqa: S104 - the receiver must be reachable by servers
    port: int = 6514
    max_message_bytes: int = 16 * 1024
    hard_max_frame_bytes: int = 256 * 1024
    max_connections: int = 1000
    max_connections_per_server: int = 4
    server_rate_msgs_per_s: float = 500.0
    server_burst_msgs: float = 2000.0
    connection_rate_bytes_per_s: float = 2 * 1024 * 1024
    connection_burst_bytes: float = 4 * 1024 * 1024
    queue_per_server: int = 1000
    relp_window: int = 1024  # RELP messages read but not yet acknowledged, per connection
    batch_size: int = 200
    handshake_timeout_s: float = 10.0
    frame_timeout_s: float = 30.0
    idle_timeout_s: float = 900.0  # > the 5 minute heartbeat
    identity_recheck_s: float = 60.0
    stats_interval_s: float = 60.0


class TokenBucket:
    def __init__(self, rate: float, burst: float, clock: Callable[[], float] = time.monotonic):
        self.rate = rate
        self.capacity = burst
        self.tokens = burst
        self._clock = clock
        self._last = clock()

    def _refill(self) -> None:
        now = self._clock()
        self.tokens = min(self.capacity, self.tokens + (now - self._last) * self.rate)
        self._last = now

    def wait_time(self, amount: float) -> float:
        """Take `amount` tokens; return how long the caller must wait first (0 if none)."""
        self._refill()
        amount = min(amount, self.capacity)
        self.tokens -= amount
        if self.tokens >= 0:
            return 0.0
        return -self.tokens / self.rate


class ReceiverMetrics:
    def __init__(self) -> None:
        self.errors: Counter[str] = Counter()
        self.accepted: Counter[uuid.UUID] = Counter()
        self.connections_total = 0
        self.connections_open = 0
        self.relp_connections = 0

    def count(self, kind: ErrorKind, n: int = 1) -> None:
        self.errors[kind.value] += n

    def snapshot(self) -> dict[str, object]:
        return {
            "connections_open": self.connections_open,
            "connections_total": self.connections_total,
            "relp_connections": self.relp_connections,
            "accepted_total": sum(self.accepted.values()),
            "accepted_per_server": {str(k): v for k, v in self.accepted.items()},
            "errors": dict(self.errors),
        }


class Dispatcher:
    """Per-server bounded queues, drained round-robin into the sink."""

    def __init__(self, sink: MessageSink, *, queue_size: int, batch_size: int) -> None:
        self._sink = sink
        self._queue_size = queue_size
        self._batch_size = batch_size
        self._queues: dict[uuid.UUID, asyncio.Queue[ReceivedMessage]] = {}
        self._ready: deque[uuid.UUID] = deque()
        self._wakeup = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._closing = False

    def _queue(self, server_id: uuid.UUID) -> asyncio.Queue[ReceivedMessage]:
        q = self._queues.get(server_id)
        if q is None:
            q = asyncio.Queue(maxsize=self._queue_size)
            self._queues[server_id] = q
        return q

    async def put(self, msg: ReceivedMessage) -> None:
        q = self._queue(msg.server_id)
        await q.put(msg)  # blocks when full -> backpressure for this server only
        if msg.server_id not in self._ready:
            self._ready.append(msg.server_id)
        self._wakeup.set()

    def pending(self) -> int:
        return sum(q.qsize() for q in self._queues.values())

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="receiver-dispatcher")

    async def close(self) -> None:
        """Flush everything already accepted, then stop."""
        self._closing = True
        self._wakeup.set()
        if self._task is not None:
            await self._task

    async def _write(self, batch: list[ReceivedMessage]) -> None:
        delay = 0.5
        while True:
            try:
                await self._sink.write(batch)
                for msg in batch:
                    if msg.stored is not None and not msg.stored.done():
                        msg.stored.set_result(None)
                return
            except Exception:
                # Keep the batch: accepted messages are not dropped on a storage error.
                log.exception("sink write failed; retrying", extra={"batch": len(batch)})
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30.0)

    async def _run(self) -> None:
        while True:
            if not self._ready:
                if self._closing:
                    return
                self._wakeup.clear()
                await self._wakeup.wait()
                continue
            server_id = self._ready.popleft()
            q = self._queues[server_id]
            batch: list[ReceivedMessage] = []
            while len(batch) < self._batch_size and not q.empty():
                batch.append(q.get_nowait())
            if not q.empty():
                self._ready.append(server_id)  # back of the line: others go first
            if batch:
                await self._write(batch)


def _classify_tls_error(exc: BaseException) -> ErrorKind:
    reason = getattr(exc, "reason", "") or ""
    if "PEER_DID_NOT_RETURN_A_CERTIFICATE" in reason:
        return ErrorKind.TLS_NO_CLIENT_CERT
    if "CERTIFICATE_VERIFY_FAILED" in reason or "UNKNOWN_CA" in reason:
        return ErrorKind.TLS_UNTRUSTED_CERT
    return ErrorKind.TLS_ERROR


def build_server_context(ca_pem: str, cert_pem: str, key_pem: bytes) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    ctx.load_verify_locations(cadata=ca_pem)
    load_chain(ctx, cert_pem, key_pem)
    return ctx


def load_chain(ctx: ssl.SSLContext, cert_pem: str, key_pem: bytes) -> None:
    # ssl only loads keys from files: use a private temp dir and delete at once.
    with tempfile.TemporaryDirectory(prefix="bastion-tls-") as tmp:
        os.chmod(tmp, 0o700)
        cert_path = os.path.join(tmp, "cert.pem")
        key_path = os.path.join(tmp, "key.pem")
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key_pem)
        with open(cert_path, "w", encoding="ascii") as f:
            f.write(cert_pem)
        ctx.load_cert_chain(cert_path, key_path)


def issue_receiver_identity(
    ca: CertificateAuthority, dns_names: list[str], validity_days: int = 30
) -> tuple[str, bytes]:
    """New in-memory key + server certificate for the receiver. The key is never stored."""
    key = ec.generate_private_key(ec.SECP256R1())
    issued = ca.issue_server_certificate(
        key.public_key(), dns_names=dns_names, validity_days=validity_days
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return issued.cert_pem, key_pem


class SyslogReceiver:
    def __init__(
        self,
        config: ReceiverConfig,
        ssl_context: ssl.SSLContext,
        resolver: IdentityResolver,
        sink: MessageSink,
    ) -> None:
        self.config = config
        self.ssl_context = ssl_context
        self.resolver = resolver
        self.metrics = ReceiverMetrics()
        self.dispatcher = Dispatcher(
            sink, queue_size=config.queue_per_server, batch_size=config.batch_size
        )
        self._per_server_conns: Counter[uuid.UUID] = Counter()
        self._buckets: dict[uuid.UUID, TokenBucket] = {}
        self._server: asyncio.Server | None = None
        self._handlers: set[asyncio.Task[None]] = set()

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("receiver not started")
        sock = self._server.sockets[0]
        return int(sock.getsockname()[1])

    async def start(self) -> None:
        self.dispatcher.start()
        self._server = await asyncio.start_server(
            self._on_connect,
            self.config.host,
            self.config.port,
            limit=self.config.hard_max_frame_bytes + 16,
        )
        log.info("receiver listening", extra={"port": self.port})

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
        for task in list(self._handlers):
            task.cancel()
        await asyncio.gather(*self._handlers, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()
        await self.dispatcher.close()

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._handlers.add(task)
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if peer else "?"
        conn_id = uuid.uuid4().hex[:12]
        self.metrics.connections_total += 1
        self.metrics.connections_open += 1
        identity: ServerIdentity | None = None
        try:
            if self.metrics.connections_open > self.config.max_connections:
                self._reject(ErrorKind.CONNECTION_LIMIT, conn_id, peer_ip)
                return
            try:
                await writer.start_tls(
                    self.ssl_context, ssl_handshake_timeout=self.config.handshake_timeout_s
                )
            except (ssl.SSLError, ConnectionError, TimeoutError, OSError) as exc:
                kind = (
                    ErrorKind.TIMEOUT if isinstance(exc, TimeoutError) else _classify_tls_error(exc)
                )
                self._reject(kind, conn_id, peer_ip)
                return
            ssl_obj = writer.get_extra_info("ssl_object")
            der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
            try:
                identity = await check_identity(der, self.resolver)
            except IdentityRejectedError as exc:
                self._reject(ErrorKind(exc.kind), conn_id, peer_ip, detail=str(exc))
                return
            if self._per_server_conns[identity.server_id] >= self.config.max_connections_per_server:
                identity_for_log = identity
                identity = None
                self._reject(
                    ErrorKind.CONNECTION_LIMIT,
                    conn_id,
                    peer_ip,
                    server_id=str(identity_for_log.server_id),
                )
                return
            self._per_server_conns[identity.server_id] += 1
            log.info(
                "server connected",
                extra={
                    "conn": conn_id,
                    "server_id": str(identity.server_id),
                    "tenant_id": str(identity.tenant_id),
                    "peer": peer_ip,
                },
            )
            await self._read_loop(reader, writer, identity, conn_id, der or b"")
        except asyncio.CancelledError:
            pass
        finally:
            if identity is not None:
                self._per_server_conns[identity.server_id] -= 1
            self.metrics.connections_open -= 1
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            if task is not None:
                self._handlers.discard(task)

    def _reject(
        self, kind: ErrorKind, conn_id: str, peer_ip: str, *, detail: str = "", **extra: str
    ) -> None:
        self.metrics.count(kind)
        log.warning(
            "connection rejected",
            extra={"conn": conn_id, "peer": peer_ip, "kind": kind.value, "detail": detail, **extra},
        )

    async def _read_loop(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        identity: ServerIdentity,
        conn_id: str,
        der: bytes,
    ) -> None:
        cfg = self.config
        conn = _Connection(self, identity, conn_id, der)
        try:
            is_relp, stream = await sniff_relp(
                reader, frame_timeout=cfg.frame_timeout_s, idle_timeout=cfg.idle_timeout_s
            )
        except TimeoutError:
            self._reject(ErrorKind.TIMEOUT, conn_id, "-", server_id=conn.sid)
            return
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            return
        if is_relp:
            self.metrics.relp_connections += 1
            await self._relp_loop(stream, writer, conn)
        else:
            await self._syslog_loop(stream, conn)

    def _frame_error(self, conn: _Connection, exc: BaseException) -> None:
        if isinstance(exc, FrameError):
            kind = ErrorKind.OVERSIZE if exc.kind == "oversize" else ErrorKind.MALFORMED_FRAME
            self._reject(kind, conn.conn_id, "-", detail=str(exc), server_id=conn.sid)
        elif isinstance(exc, TimeoutError):
            self._reject(ErrorKind.TIMEOUT, conn.conn_id, "-", server_id=conn.sid)

    async def _syslog_loop(self, stream: ByteStream, conn: _Connection) -> None:
        cfg = self.config
        while True:
            try:
                frame = await read_frame(
                    stream,
                    max_message=cfg.max_message_bytes,
                    hard_max=cfg.hard_max_frame_bytes,
                    frame_timeout=cfg.frame_timeout_s,
                    idle_timeout=cfg.idle_timeout_s,
                )
            except (FrameError, TimeoutError) as exc:
                self._frame_error(conn, exc)
                return
            except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                return
            if frame is None:
                log.info("server disconnected", extra={"conn": conn.conn_id, "server_id": conn.sid})
                return
            if frame.data and not await conn.accept(frame):
                return

    async def _relp_loop(
        self, stream: ByteStream, writer: asyncio.StreamWriter, conn: _Connection
    ) -> None:
        """RELP: answer each `syslog` command only once its message is stored.

        Answers go out in order from a separate task, so up to `relp_window`
        messages can be in flight while earlier ones are still being written.
        """
        cfg = self.config
        pending: asyncio.Queue[tuple[asyncio.Future[None] | None, bytes]] = asyncio.Queue(
            maxsize=cfg.relp_window
        )

        async def answer() -> None:
            while True:
                stored, rsp = await pending.get()
                if stored is not None:
                    await stored
                writer.write(rsp)
                await writer.drain()
                pending.task_done()

        answers = asyncio.create_task(answer(), name=f"relp-answers-{conn.conn_id}")
        opened = False
        try:
            while True:
                try:
                    frame = await read_relp_frame(
                        stream,
                        hard_max=cfg.hard_max_frame_bytes,
                        frame_timeout=cfg.frame_timeout_s,
                        idle_timeout=cfg.idle_timeout_s,
                    )
                except (FrameError, TimeoutError) as exc:
                    self._frame_error(conn, exc)
                    return
                except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                    return
                if frame is None:
                    log.info(
                        "server disconnected", extra={"conn": conn.conn_id, "server_id": conn.sid}
                    )
                    return
                if answers.done():  # the connection broke while answering
                    return
                if not opened:
                    if frame.command != "open":
                        self._frame_error(conn, FrameError("malformed_frame", "RELP without open"))
                        return
                    opened = True
                    await pending.put((None, relp.open_response(frame.txnr)))
                elif frame.command == "syslog":
                    stored: asyncio.Future[None] = asyncio.get_running_loop().create_future()
                    msg = cap_message(frame.data, cfg.max_message_bytes)
                    if not await conn.accept(msg, stored=stored):
                        writer.write(relp.SERVER_CLOSE)
                        return
                    await pending.put((stored, relp.response(frame.txnr)))
                elif frame.command == "close":
                    await pending.put((None, relp.response(frame.txnr, "")))
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(pending.join(), timeout=cfg.frame_timeout_s)
                    log.info(
                        "server disconnected", extra={"conn": conn.conn_id, "server_id": conn.sid}
                    )
                    return
                else:
                    await pending.put((None, relp.response(frame.txnr, "500 unknown command")))
        finally:
            answers.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await answers


class _Connection:
    """Per-connection state shared by the syslog and RELP loops."""

    def __init__(
        self, receiver: SyslogReceiver, identity: ServerIdentity, conn_id: str, der: bytes
    ) -> None:
        cfg = receiver.config
        self.receiver = receiver
        self.identity = identity
        self.conn_id = conn_id
        self.der = der
        self.sid = str(identity.server_id)
        bucket = receiver._buckets.get(identity.server_id)
        if bucket is None:
            bucket = TokenBucket(cfg.server_rate_msgs_per_s, cfg.server_burst_msgs)
            receiver._buckets[identity.server_id] = bucket
        self.server_bucket = bucket
        self.conn_bucket = TokenBucket(cfg.connection_rate_bytes_per_s, cfg.connection_burst_bytes)
        self.next_check = time.monotonic() + cfg.identity_recheck_s

    async def accept(self, frame: Frame, *, stored: asyncio.Future[None] | None = None) -> bool:
        """Rate-limit and queue one message. False when the server was revoked meanwhile."""
        r, cfg = self.receiver, self.receiver.config
        if time.monotonic() >= self.next_check:
            try:
                await check_identity(self.der, r.resolver)
            except IdentityRejectedError:
                r._reject(
                    ErrorKind.REVOKED_DURING_CONNECTION, self.conn_id, "-", server_id=self.sid
                )
                return False
            self.next_check = time.monotonic() + cfg.identity_recheck_s

        wait = max(self.server_bucket.wait_time(1), self.conn_bucket.wait_time(frame.original_size))
        if wait > 0:
            r.metrics.count(ErrorKind.RATE_LIMITED)
            await asyncio.sleep(wait)  # slow down reads; nothing is dropped

        if frame.truncated:
            r.metrics.count(ErrorKind.TRUNCATED)
        received_at = datetime.now(UTC)
        text = frame.data.decode("utf-8", errors="replace")
        await r.dispatcher.put(
            ReceivedMessage(
                tenant_id=self.identity.tenant_id,
                server_id=self.identity.server_id,
                connection_id=self.conn_id,
                received_at=received_at,
                raw=text,
                truncated=frame.truncated,
                original_size=frame.original_size,
                parsed=parse_syslog(text, received_at=received_at),
                stored=stored,
            )
        )
        r.metrics.accepted[self.identity.server_id] += 1
        return True
