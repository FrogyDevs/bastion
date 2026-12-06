# Syslog TLS receiver

`receiver` compose service, `python -m app.ingest.serve`, port 6514.
Code: `backend/app/ingest/` (`receiver.py`, `framing.py`, `relp.py`, `syslog.py`, `identity.py`, `sink.py`).

## What it accepts

- TLS 1.2 or 1.3, ECDHE with AES-GCM or ChaCha20, no compression or renegotiation.
- A client certificate is **required** and must chain to the Bastion CA.
- Its serial must be the current serial of an `active` or `silent` server, and
  its CN must be that server's id. Revoked servers and replaced certificates
  are turned away. The lookup is cached for `RECEIVER_IDENTITY_CACHE_S` (30 s),
  and open connections are re-checked every `RECEIVER_IDENTITY_RECHECK_S` (60 s),
  so a revocation takes effect within about a minute and a half.
- Framing: RELP (what the enrollment config sends, see below), octet counting (RFC 5425/6587) or
  LF-terminated lines.
- Formats: RFC 5424 and RFC 3164. Anything else is kept as `format=unknown` with the raw text.

Tenant and server come **only** from the certificate lookup. Hostname, app
name and everything else in a message are stored as untrusted data.

The receiver's own server certificate is issued by the CA at start-up for
`RECEIVER_HOST` (+ `RECEIVER_EXTRA_NAMES`), with a key that only lives in memory.
It is re-issued every third of its validity (30 days by default).

## Limits (all configurable, `RECEIVER_*`)

| Limit | Default | When hit |
|---|---|---|
| Message size | 16 KiB | kept, cut, flagged `truncated` |
| Frame size (hard) | 256 KiB | connection closed (`oversize`) |
| Connections total / per server | 1000 / 4 | new connection closed (`connection_limit`) |
| Messages per server | 500/s, burst 2000 | reads pause (`rate_limited`) |
| Bytes per connection | 2 MiB/s, burst 4 MiB | reads pause (`rate_limited`) |
| Queue per server | 1000 messages | reads pause until storage catches up |
| Handshake / partial frame / idle | 10 s / 30 s / 900 s | connection closed (`timeout`) |

Rate limits and full queues **slow reading down**; they never drop messages. TCP
backpressure makes rsyslog hold messages in its disk-assisted queue on the
server. A single writer drains the per-server queues round-robin, so one noisy
server can't delay the others. A failing sink is retried with the same batch.

## Acknowledged delivery (RELP)

Enrolled servers forward with RELP (rsyslog `omrelp`) on the same port and
the same mutual TLS; the receiver recognises a session by its opening
`<txnr> open` command and treats anything else as syslog framing. Every
`syslog` command is answered `200 OK` only **after** its message has been
written to storage, in order, with up to `relp_window` (1024) unanswered per
connection. rsyslog keeps unanswered messages in its disk-assisted queue and
sends them again after a reconnect; a message stored but not yet answered
comes back as an exact duplicate and is dropped by the `raw_events`
dedup key. So a receiver restart, crash or network break loses nothing.

Plain syslog over TLS is still accepted (older enrollments, the replay tool),
but it has no acknowledgement: whatever is in the socket buffers when a
connection breaks is lost without either side noticing. The 2026-12-06 stress
test lost 4,405 of 18,726 lines (24%) that way across a receiver restart, and
none with RELP. Re-run `enroll.sh` on older servers to switch them.

## Error taxonomy

Counted in `ReceiverMetrics` and logged as `connection rejected` with `kind`
(never with message content). A `receiver stats` line is logged every
`RECEIVER_STATS_INTERVAL_S`.

| kind | Meaning |
|---|---|
| `tls_no_client_cert` | client sent no certificate |
| `tls_untrusted_cert` | certificate not from our CA (or expired) |
| `tls_error` | other TLS failure, e.g. plain text instead of TLS |
| `bad_client_cert` | from our CA but not a valid server certificate (EKU, CN mismatch) |
| `unknown_or_revoked` | serial isn't the current one of an active server |
| `revoked_during_connection` | server revoked while connected |
| `malformed_frame` | invalid framing; connection closed |
| `oversize` | frame over the hard limit; connection closed |
| `truncated` | message over the size limit; kept and flagged |
| `rate_limited` | reads paused by a rate limit |
| `connection_limit` | too many connections |
| `timeout` | handshake, frame or idle timeout |

## Storage

Accepted messages are stored in `raw_events` by the database sink (see
docs/raw-events.md).

## Testing

- `backend/tests/test_receiver.py`: real TLS on localhost. It covers a valid
  client, a missing cert, a foreign CA, a revoked or unknown cert, a CN
  mismatch, revocation mid-connection, plain text, oversize, truncation,
  malformed frames, connection limits, flood fairness, sink retry and the
  flush on shutdown.
- `backend/tests/test_fixtures.py`: every fixture parses, contains no private
  data, and replays through the receiver without loss.
- `scripts/test-receiver-e2e.sh`: real rsyslog in Debian/Ubuntu containers,
  enrolled with the real install command. It checks that the server's messages
  are accepted, then that it is rejected after a revoke.
