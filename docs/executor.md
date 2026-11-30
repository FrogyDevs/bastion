# Executing response actions (WP-19)

How an approved action reaches a server, and how it is undone. What may run
on the server, and why, is in [permissions.md](permissions.md); the catalog
and the policy engine are in [response.md](response.md).

```
approve() ──▶ ActionRun (approved)
                 │
Executor.run() ──┴─▶ PolicyEngine.authorize()  ── denied ──▶ failed (policy), nothing sent
                          │ AllowedAction
                          ▼
              Executor.execute(grant, run)   checks the grant matches the run exactly
                          │ run = running, committed, audited (exact command line)
                          ▼
              OpenSshTransport ──ssh──▶ bastion@server: forced command bastion-action
                          │                 └─ sudo bastion-action --root <action> <args>
                          ▼
              one JSON line ──▶ done / noop / dry_run / partial / failed (+ snapshot, audited)
```

## Rules

- **Nothing runs without an approved record and a fresh policy grant.** The
  executor loads the `ActionRun` (scoped to the tenant, row-locked), runs the
  policy engine in the execute phase, and only then executes. A grant for a
  different action, server, incident or parameters raises `PolicyBypassError`.
  Policy changes between approval and execution are honoured: for example, if
  response is switched off in between, the run fails with "policy denied".
- **The command line comes only from validated parameters**:
  `block_ip 203.0.113.7`, `remove_ssh_key deploy SHA256:…`,
  `isolate_server --dry-run`. It is the only thing sent to the server.
- **Failures never end up as done.** Only a well-formed answer from
  `bastion-action` for the same action, with a matching exit code, marks a run
  done, noop, dry_run or partial. A timeout, an SSH error (including a changed
  host key), a rejection, garbage or an exception in the transport all mark it
  failed, with the reason.
- **Idempotent retries.** A failed run can be run again; server actions check
  the current state first (an already blocked address is a noop). Finished runs
  are never sent twice. A run stuck in `running` for over 15 minutes (a crash)
  may be retried.
- **Dry-run** (the tenant default once response is on) sends `--dry-run`. The
  server validates the request and reads the current state, but changes
  nothing. The run ends as `dry_run`.
- **Snapshots.** The server's `before` state is stored on the run (redacted,
  capped at 16 KiB): whether an address was blocked, the account's lock state
  and expiry (never the password hash), the removed key lines, the cron file
  (content redacted), the unit state. The state used for undo stays on the
  server in `/var/lib/bastion`.
- **Undo** creates a new run for the action's undo (unblock_ip, unlock_user,
  restore_ssh_key, restore_cron, restore_unit, release_server). It goes
  through policy and is audited like any other action, and works on closed
  incidents. Only done or partial runs can be undone. A noop changed nothing,
  so undoing it could revert someone else's change. When the undo succeeds,
  the original run becomes `undone`. There is at most one undo per run.
- **Everything is audited**: approved, started (with the exact command line),
  executed or failed, undone.

## SSH

| | |
|-|-|
| Client | system OpenSSH (`/usr/bin/ssh`) with an argument list (no shell) and `-F /dev/null` (no config files) |
| Key | one Ed25519 key per tenant, created by Bastion. The private key is stored encrypted with the master key; the ciphertext is bound to the tenant, so copied to another tenant it does not decrypt. It is decrypted only for one call, into a private 0700 directory on tmpfs (`/dev/shm`), and deleted right after. |
| Host key | pinned per server: reported by `enroll.sh` with the single-use token, or set by the admin. No pinned key, no connection (no trust on first use). `StrictHostKeyChecking=yes`, `HostKeyAlgorithms` limited to the pinned type, no global known_hosts. |
| Options | `BatchMode`, `IdentitiesOnly`, `IdentityAgent=none`, no password or keyboard-interactive auth, no agent or X11 forwarding, `ClearAllForwardings`, no ControlMaster, no local command, no TTY |
| Limits | 10 s connect timeout, 120 s per command, 64 KiB of output (then the rest is dropped) |

## Commands

```
python -m app.cli tenant executor-key --tenant <slug> [--rotate]   # public key + install line
python -m app.cli server ssh --tenant <slug> --name web1 --host 10.0.0.5 [--port 22] \
       [--host-key "$(cat /etc/ssh/ssh_host_ed25519_key.pub)"]
python -m app.cli actions list --tenant <slug> [--incident <id>]
# approve, execute and undo go through the approval workflow: see approvals.md
```

On the server (as root, from a copy of `server-kit/`):

```
sh install-response.sh --public-key "ssh-ed25519 AAAA… bastion-executor" \
   --allow <bastion address>/32 [--allow <admin network>] [--from <bastion address>/32]
```

Runs are created and started only by the approval workflow ([approvals.md](approvals.md)):
the executor refuses any run whose proposal is not `executing`.

## Tests

- `tests/test_executor.py`: the executor with a mocked transport. It covers
  refusals (no approval, no grant, a wrong grant, policy denied, no host key,
  no key, another tenant), every failure shape, retries, partial results,
  redaction, undo, keys and host keys, the transport with a stand-in ssh
  binary (argv, pinned known_hosts, a 0600 key file deleted afterwards, the
  output cap, the timeout), and the CLI.
- `tests/test_bastion_action.py`: request parsing and injection attempts
  against the real script (no root needed), plus checks that the server and
  backend agree on actions, patterns and protected units, and that the sudoers
  rules cover exactly the catalog.
- `tests/test_server_kit_containers.py` (opt in with
  `BASTION_CONTAINER_TESTS=1`; CI job `server-kit`): installs the kit in
  disposable Debian 12 and Ubuntu 24.04 containers with systemd. It runs every
  action and its undo over real SSH, checks that the state is restored exactly
  (shadow entry, key file, cron owner/mode/hash, unit enabled/active state,
  nftables), and that blocks and isolation survive a reboot. It also covers
  the sudo hardening, uninstall, and the real `Executor` end to end, including
  a changed host key stopping it.
- A real test VM: [runbooks/response-test-vm.md](runbooks/response-test-vm.md).

## Source address of response actions

Monitored servers only accept the executor key from the networks given with
`install-response.sh --from` (and never block the `--allow` networks), so the
address SSH connections come from must not change:

- Servers elsewhere on your network see the **Bastion host's own address**
  (Docker NATs outgoing traffic). Use that for `--from`, `--allow` and the
  tenant's SOC networks.
- Containers on the compose network itself (lab and tests) see the api
  container, which keeps the fixed `API_ADDRESS` (default `172.30.10.10` in
  `BASTION_SUBNET` `172.30.10.0/24`; change both in `deploy/.env` if that
  subnet clashes with your LAN or VPN).

If the address does change, sshd on the server logs "not from a permitted host"
and the run fails with "Permission denied"; rerun `install-response.sh` with the
new `--from` and update `tenant response --soc-networks`.
