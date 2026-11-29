"""Send fixture files to a receiver over mutual TLS, like rsyslog would.

  python -m app.ingest.replay --host logs.example --port 6514 \\
      --ca ca.pem --cert client.pem --key client.key fixtures/linux/debian-12/sshd.log

Lines starting with '#' and blank lines are skipped. Frames are octet-counted
(RFC 5425) unless --lf is given. --rate limits messages per second.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ssl
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path

from app.ingest.framing import encode_octet_counted


def fixture_lines(paths: Iterable[Path]) -> Iterator[str]:
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                yield line


def client_context(
    ca_pem: str, cert_file: str | None = None, key_file: str | None = None
) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=ca_pem)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert_file:
        ctx.load_cert_chain(cert_file, key_file)
    return ctx


async def send_lines(
    lines: Iterable[str],
    *,
    host: str,
    port: int,
    ctx: ssl.SSLContext,
    server_name: str | None = None,
    lf: bool = False,
    rate: float | None = None,
) -> int:
    reader, writer = await asyncio.open_connection(
        host, port, ssl=ctx, server_hostname=server_name or host
    )
    sent = 0
    try:
        for line in lines:
            data = line.encode("utf-8")
            writer.write(data + b"\n" if lf else encode_octet_counted(data))
            sent += 1
            if rate:
                await writer.drain()
                await asyncio.sleep(1 / rate)
            elif sent % 100 == 0:
                await writer.drain()
        await writer.drain()
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, ssl.SSLError):
            await writer.wait_closed()
    del reader
    return sent


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.ingest.replay", description=__doc__)
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=6514)
    p.add_argument("--server-name", help="TLS name to verify (default: --host)")
    p.add_argument("--ca", required=True, type=Path)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--lf", action="store_true", help="LF framing instead of octet counting")
    p.add_argument("--rate", type=float, help="messages per second")
    args = p.parse_args(argv)
    ctx = client_context(args.ca.read_text(encoding="ascii"), args.cert, args.key)
    sent = asyncio.run(
        send_lines(
            fixture_lines(args.files),
            host=args.host,
            port=args.port,
            ctx=ctx,
            server_name=args.server_name,
            lf=args.lf,
            rate=args.rate,
        )
    )
    print(f"sent {sent} messages", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
