#!/bin/sh
# Bastion response actions for Debian and Ubuntu: run this ONLY when response is
# switched on for this server's tenant. Log forwarding (enroll.sh) does not need it.
#
#   sh install-response.sh --public-key "ssh-ed25519 AAAA... bastion-executor" \
#       --allow 192.0.2.10/32 [--allow <admin cidr> ...] [--from <cidr> ...]
#   sh install-response.sh --uninstall [--force]
#
# What it does (nothing else; docs/permissions.md explains every privilege):
#   1. Creates the system account `bastion` (no password, shell /bin/sh for sshd).
#   2. Installs Bastion's public key for it, restricted with `restrict` and the
#      forced command /usr/local/lib/bastion/bastion-action (optionally `from=`).
#      The key file is root-owned, so the account cannot change its own options.
#   3. Installs bastion-action (root-owned, 0755) and /etc/sudoers.d/bastion, which
#      lets `bastion` run only `bastion-action --root <action> <args>` with the same
#      argument patterns bastion-action checks itself (needs sudo >= 1.9.10).
#   4. Writes /etc/bastion/response.json: the --allow networks (Bastion and your
#      admins). They are never blocked and stay reachable during isolation.
#   5. Installs bastion-firewall.service, which restores Bastion's own nftables table
#      (`inet bastion`) after a reboot. Your existing firewall rules are not touched.
# Needs: python3, sudo >= 1.9.10, nftables, openssh-server (Debian 12+, Ubuntu 24.04+).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
LIB=/usr/local/lib/bastion
ACTION="$LIB/bastion-action"
HOME_DIR=/var/lib/bastion-home
STATE=/var/lib/bastion
CONF_DIR=/etc/bastion
SUDOERS=/etc/sudoers.d/bastion
UNIT=/etc/systemd/system/bastion-firewall.service
ACCOUNT=bastion

PUBKEY="" ALLOW="" FROM="" UNINSTALL=0 FORCE=0

die() { echo "bastion-response: $*" >&2; exit 1; }
info() { echo "bastion-response: $*"; }
have_systemd() { [ -d /run/systemd/system ]; }

valid_cidr() {
  python3 -I -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$1" 2>/dev/null
}

while [ $# -gt 0 ]; do
  case "$1" in
    --public-key) PUBKEY=${2:-}; shift 2 ;;
    --allow) valid_cidr "${2:-}" || die "--allow needs a network like 192.0.2.10/32"
             ALLOW="$ALLOW ${2}"; shift 2 ;;
    --from) valid_cidr "${2:-}" || die "--from needs a network like 192.0.2.10/32"
            FROM="$FROM ${2}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --force) FORCE=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root"

if [ "$UNINSTALL" -eq 1 ]; then
  pending=$(find "$STATE/accounts" "$STATE/keys" "$STATE/quarantine" "$STATE/units" \
    -type f -name '*.json' 2>/dev/null | wc -l)
  if [ "$pending" -gt 0 ] && [ "$FORCE" -ne 1 ]; then
    die "$pending saved state file(s) in $STATE (quarantined files, removed keys, locked accounts). Undo those actions first, or pass --force to delete them."
  fi
  if have_systemd; then systemctl disable --now bastion-firewall.service 2>/dev/null || true; fi
  command -v nft >/dev/null 2>&1 && nft delete table inet bastion 2>/dev/null || true
  rm -f "$SUDOERS" "$UNIT" "$CONF_DIR/response.json" "$ACTION"
  rmdir "$LIB" 2>/dev/null || true
  if id "$ACCOUNT" >/dev/null 2>&1; then
    pkill -KILL -u "$ACCOUNT" 2>/dev/null || true
    userdel "$ACCOUNT" || die "could not remove the $ACCOUNT account"
  fi
  rm -rf "$HOME_DIR" "$STATE"
  if have_systemd; then systemctl daemon-reload; fi
  info "removed Bastion response actions from this server"
  exit 0
fi

# --- checks -------------------------------------------------------------------------
[ -f "$HERE/bastion-action" ] || die "bastion-action must be next to this script"
[ -r /etc/os-release ] || die "/etc/os-release not found"
OS_ID=$(. /etc/os-release && echo "${ID:-}")
case "$OS_ID" in debian|ubuntu) ;; *) die "unsupported OS '$OS_ID'" ;; esac

echo "$PUBKEY" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{68}( [A-Za-z0-9@._-]{1,64})?$' \
  || die "--public-key must be the ssh-ed25519 key shown by 'tenant executor-key'"
[ -n "$ALLOW" ] || die "give at least one --allow network (the Bastion server's address)"

need=""
for pkg in python3 sudo nftables openssh-server; do
  dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" || need="$need $pkg"
done
if [ -n "$need" ]; then
  info "installing:$need"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  # shellcheck disable=SC2086 # word splitting of the package list is intended
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >/dev/null
fi

SUDO_VERSION=$(sudo -V | sed -n 's/^Sudo version \([0-9.]*\).*/\1/p' | head -n1)
python3 -I -c '
import sys
v = tuple(int(x) for x in sys.argv[1].split(".")[:3])
sys.exit(0 if v >= (1, 9, 10) else 1)' "$SUDO_VERSION" \
  || die "sudo $SUDO_VERSION is too old: response actions need sudo 1.9.10+ (Debian 12, Ubuntu 24.04)"

# --- account --------------------------------------------------------------------------
if ! id "$ACCOUNT" >/dev/null 2>&1; then
  useradd --system --home-dir "$HOME_DIR" --no-create-home --shell /bin/sh \
    --comment "Bastion response actions" "$ACCOUNT"
fi
usermod --password '*' --shell /bin/sh "$ACCOUNT"   # no password login, but not "locked"

install -d -o root -g root -m 0755 "$HOME_DIR" "$HOME_DIR/.ssh"
OPTS="restrict,command=\"$ACTION\""
if [ -n "$FROM" ]; then
  # shellcheck disable=SC2086 # word splitting of the network list is intended
  OPTS="$OPTS,from=\"$(echo $FROM | tr ' ' ',')\""
fi
umask 022
printf '%s %s\n' "$OPTS" "$PUBKEY" > "$HOME_DIR/.ssh/authorized_keys.new"
chown root:root "$HOME_DIR/.ssh/authorized_keys.new"
chmod 0644 "$HOME_DIR/.ssh/authorized_keys.new"
mv "$HOME_DIR/.ssh/authorized_keys.new" "$HOME_DIR/.ssh/authorized_keys"

# --- program, config, state ----------------------------------------------------------
install -d -o root -g root -m 0755 "$LIB"
install -o root -g root -m 0755 "$HERE/bastion-action" "$ACTION"
install -d -o root -g root -m 0700 "$STATE"
install -d -m 0755 "$CONF_DIR" 2>/dev/null || true
# shellcheck disable=SC2086 # word splitting of the network list is intended
python3 -I -c '
import ipaddress, json, sys
nets = sorted({str(ipaddress.ip_network(n, strict=False)) for n in sys.argv[1:]})
print(json.dumps({"v": 1, "allow": nets}))' $ALLOW > "$CONF_DIR/response.json.new"
chown root:root "$CONF_DIR/response.json.new"
chmod 0644 "$CONF_DIR/response.json.new"
mv "$CONF_DIR/response.json.new" "$CONF_DIR/response.json"

# --- sudo -----------------------------------------------------------------------------
# Regular expressions need sudo 1.9.10+. Inside them ',' and ':' must be escaped.
TMP_SUDOERS=$(mktemp)
trap 'rm -f "$TMP_SUDOERS"' EXIT
cat > "$TMP_SUDOERS" <<EOF
# Managed by Bastion (install-response.sh). Allows only bastion-action in root mode,
# with the same argument patterns bastion-action validates itself.
Defaults:$ACCOUNT !lecture, !requiretty, env_reset, !mail_badpass
Cmnd_Alias BASTION_IP = $ACTION ^--root (block_ip|unblock_ip)( --dry-run)? [0-9a-fA-F.\:]{2\,45}\$
Cmnd_Alias BASTION_USER = $ACTION ^--root (lock_user|unlock_user|kill_sessions)( --dry-run)? [a-z_][a-z0-9_-]{0\,31}[\\\$]?\$
Cmnd_Alias BASTION_KEY = $ACTION ^--root (remove_ssh_key|restore_ssh_key)( --dry-run)? [a-z_][a-z0-9_-]{0\,31}[\\\$]? SHA256\:[A-Za-z0-9+/]{43}\$
Cmnd_Alias BASTION_CRON = $ACTION ^--root (disable_cron|restore_cron)( --dry-run)? (/etc/cron[.]d/[A-Za-z0-9_-]{1\,100}|/var/spool/cron/crontabs/[a-z_][a-z0-9_-]{0\,31}[\\\$]?)\$
Cmnd_Alias BASTION_UNIT = $ACTION ^--root (disable_unit|restore_unit)( --dry-run)? [A-Za-z0-9@_.\:-]{1\,200}[.](service|timer)\$
Cmnd_Alias BASTION_HOST = $ACTION ^--root (isolate_server|release_server)( --dry-run)?\$
$ACCOUNT ALL=(root) NOPASSWD: BASTION_IP, BASTION_USER, BASTION_KEY, BASTION_CRON, BASTION_UNIT, BASTION_HOST
EOF
visudo -cqf "$TMP_SUDOERS" || die "visudo rejected the generated sudoers rules"
install -o root -g root -m 0440 "$TMP_SUDOERS" "$SUDOERS"

# --- firewall table after reboot ------------------------------------------------------
cat > "$UNIT" <<EOF
[Unit]
Description=Bastion firewall table (blocked addresses, isolation)
Wants=network-pre.target
Before=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$ACTION --boot

[Install]
WantedBy=multi-user.target
EOF
if have_systemd; then
  systemctl daemon-reload
  systemctl enable --now bastion-firewall.service >/dev/null
else
  "$ACTION" --boot
fi

HOSTKEY=/etc/ssh/ssh_host_ed25519_key.pub
if [ -r "$HOSTKEY" ]; then
  info "this server's SSH host key: $(ssh-keygen -lf "$HOSTKEY" | cut -d' ' -f2)"
  info "check it matches the host key Bastion shows for this server"
fi
info "response actions installed; Bastion may now run the approved actions listed in docs/permissions.md"
