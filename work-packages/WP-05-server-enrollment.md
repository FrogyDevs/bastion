# WP-05 Server enrollment and internal CA
Milestone: M1 · Depends on: WP-03, WP-04 · Size: M

## Goal
A customer admin can enroll a Debian/Ubuntu server so it forwards logs to KMU-SOC over mutual TLS, test the connection, and revoke the server again.

## Deliverables
- `servers` table: tenant_id, name, hostname, OS/release, status (pending, active, silent, revoked), cert serial and fingerprint, enrolled_at, last_seen_at, silence threshold
- Internal CA per KMU-SOC install (key stored encrypted at rest, never logged); issues one client certificate per server (CN = server ID, short validity with renewal), and the receiver's server certificate
- Enrollment flow (backend service + endpoints): create server → one-time enrollment bundle (client cert/key, CA cert, generated rsyslog config) or a short-lived, single-use enrollment token for an install script
- `server-kit/`: rsyslog TLS forwarding template (`omfwd`, gtls, x509/name auth, disk-assisted queue), optional auditd rules (exec, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, `authorized_keys`) and the imfile config for apt/dpkg history
- Docs: enrollment guide for Debian and Ubuntu, with a table of everything installed or changed on the server and why
- Revoke flow: revoke cert (CRL/deny list checked by the receiver), mark server revoked
- Audit entries for enroll, bundle download, test, revoke

## Decisions (2026-11-29)
- Master key: a file mounted as a Docker secret (`deploy/secrets/master.key`), AES-256-GCM.
- Enrollment: one-time install command; the server generates its key and sends only a CSR (no downloadable bundle).
- Admin operations run from a CLI until the authenticated admin API exists (WP-21); the only public endpoints are the token-protected `/enroll` and `/enroll/install.sh`.
- Renewal: re-enroll (new token, new cert; the old cert stops working). Automatic renewal later.

## Acceptance criteria
- In a disposable Debian and Ubuntu container: enroll with the real install command, cert verifies, rsyslog accepts the generated config, KMU-SOC shows the server active; revoke, KMU-SOC no longer maps the cert to a server. (Sending and rejecting actual log traffic is tested with the receiver in WP-06.)
- Private keys never appear in logs, API responses (after the one-time bundle) or the DB in plaintext
- An enrollment token works once and expires
- A cert from tenant A can never be used to submit logs as tenant B

## Out of scope
Parsing logs (WP-07), response access to servers (WP-19).
