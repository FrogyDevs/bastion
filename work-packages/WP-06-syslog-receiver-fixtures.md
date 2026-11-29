# WP-06 Syslog TLS receiver with fixtures and replay
Milestone: M1 · Depends on: WP-05 · Size: M

## Goal
One hardened receiver that accepts logs only from enrolled servers, plus recorded fixtures and a replay tool so every later test runs offline.

## Deliverables
- Receiver service (own compose service, port 6514): TLS 1.2+ with required client certs from the internal CA, revocation check, RFC 5425 octet-counted framing (and LF fallback), RFC 5424 and RFC 3164 parsing
- Server and tenant identity taken from the verified certificate only; hostname/app fields in messages are stored as untrusted data
- Limits: max message size, per-connection and per-server rate limits, connection caps, read timeouts; overflow counted and reported, never silently dropped
- Backpressure: if the DB is slow, slow down reads (rsyslog queues on the server side), don't lose accepted messages
- Recorded, anonymized fixture sets from Debian 12/13 and Ubuntu 22.04/24.04 for sshd, sudo, su, useradd/usermod/groupadd, cron, systemd, apt/dpkg, ufw/kernel, auditd
- `replay` tool that sends a fixture file to the receiver over TLS (for tests and demos)
- Error taxonomy: TLS/auth failure, revoked, malformed frame, oversize, rate-limited

## Decisions (2026-11-29)
- asyncio receiver, TLS handshake done by our own code so every failure is classified.
- Revocation = deny by default: only the current serial of an active server is accepted (cached 30 s, re-checked on open connections). No CRL file needed.
- The receiver issues its own server certificate from the CA at start-up; the key stays in memory.
- Accepted messages go to a pluggable sink; WP-06 ships a counting sink, WP-07 the `raw_events` sink.
- systemd, kernel/ufw and auditd fixtures are hand-written (`synthetic`): they can't run in unprivileged containers.

## Acceptance criteria
- Tests: valid client accepted; no cert, foreign-CA cert and revoked cert rejected; oversize and malformed frames handled without crashing
- A flood from one server can't starve others (tested)
- All later tests can run without real servers using fixtures and replay
- No real customer data in fixtures

## Out of scope
Parsing into event types (WP-07), detection.
