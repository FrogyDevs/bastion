#!/bin/sh
# Bastion server enrollment for Debian and Ubuntu.
#
# Run as root with the command shown in Bastion (it pins this script's SHA-256):
#   sh enroll.sh --url https://soc.example.ch/api --token <one-time token> --ca-sha256 <fingerprint>
#
# What it does (nothing else):
#   1. Installs rsyslog + rsyslog-relp (and curl/openssl) if missing.
#   2. Generates a private key in /etc/bastion (it never leaves this server).
#   3. Sends a certificate request with the token; receives this server's
#      certificate, the Bastion CA certificate and the receiver address.
#   4. Checks the CA certificate against the fingerprint from the command.
#   5. Writes /etc/rsyslog.d/60-bastion.conf (forward auth, cron, daemon, kern, syslog,
#      apt history over RELP+TLS) and a 5-minute heartbeat timer, then restarts rsyslog.
# Optional: --with-auditd installs auditd with the Bastion watch rules.
# Undo:     sh enroll.sh --uninstall
set -eu

CONF_DIR=/etc/bastion
RSYSLOG_CONF=/etc/rsyslog.d/60-bastion.conf
AUDIT_RULES=/etc/audit/rules.d/60-bastion.rules
TIMER_DIR=/etc/systemd/system

URL="" TOKEN="" CA_SHA256="" WITH_AUDITD=0 UNINSTALL=0

die() { echo "bastion-enroll: $*" >&2; exit 1; }
info() { echo "bastion-enroll: $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL=${2:-}; shift 2 ;;
    --token) TOKEN=${2:-}; shift 2 ;;
    --ca-sha256) CA_SHA256=${2:-}; shift 2 ;;
    --with-auditd) WITH_AUDITD=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root"
have_systemd() { [ -d /run/systemd/system ]; }

if [ "$UNINSTALL" -eq 1 ]; then
  if have_systemd; then systemctl disable --now bastion-heartbeat.timer 2>/dev/null || true; fi
  rm -f "$RSYSLOG_CONF" "$AUDIT_RULES" \
    "$TIMER_DIR/bastion-heartbeat.service" "$TIMER_DIR/bastion-heartbeat.timer"
  rm -rf "$CONF_DIR"
  if have_systemd; then systemctl daemon-reload; systemctl restart rsyslog || true; fi
  info "removed Bastion forwarding from this server"
  exit 0
fi

# --- validate inputs ------------------------------------------------------------
echo "$URL" | grep -Eq '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._/-]*)?$' \
  || die "--url is missing or invalid"
echo "$TOKEN" | grep -Eq '^[A-Za-z0-9_-]{20,200}$' || die "--token is missing or invalid"
echo "$CA_SHA256" | grep -Eq '^[0-9a-f]{64}$' || die "--ca-sha256 is missing or invalid"
case "$URL" in
  http://*) info "WARNING: $URL is not HTTPS; use HTTPS outside of test setups" ;;
esac

[ -r /etc/os-release ] || die "/etc/os-release not found"
OS_ID=$(. /etc/os-release && echo "${ID:-}")
OS_PRETTY=$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")
case "$OS_ID" in
  debian|ubuntu) ;;
  *) die "unsupported OS '$OS_ID' (Bastion v1 supports Debian and Ubuntu)" ;;
esac

# --- packages ---------------------------------------------------------------------
need=""
for pkg in rsyslog rsyslog-relp curl openssl ca-certificates; do
  dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" || need="$need $pkg"
done
if [ "$WITH_AUDITD" -eq 1 ]; then
  for pkg in auditd audispd-plugins; do
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" || need="$need $pkg"
  done
fi
if [ -n "$need" ]; then
  info "installing:$need"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  # shellcheck disable=SC2086 # word splitting of the package list is intended
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >/dev/null
fi

# --- key and certificate request ----------------------------------------------------
umask 077
mkdir -p "$CONF_DIR"
chmod 0750 "$CONF_DIR"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/client.key"
openssl req -new -key "$WORK/client.key" -subj "/CN=bastion-enroll" -out "$WORK/client.csr"

# Reported values are display-only on the Bastion side; keep them plain.
HOSTNAME_REPORTED=$(hostname -f 2>/dev/null || hostname)
HOSTNAME_REPORTED=$(printf '%s' "$HOSTNAME_REPORTED" | tr -cd 'A-Za-z0-9._-' | cut -c1-200)
OS_REPORTED=$(printf '%s' "$OS_PRETTY" | tr -cd 'A-Za-z0-9._ ()/-' | cut -c1-200)
# The SSH host public key, so Bastion can pin it for response actions (WP-19).
SSH_HOST_KEY=""
if [ -r /etc/ssh/ssh_host_ed25519_key.pub ]; then
  SSH_HOST_KEY=$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub | head -n1)
  echo "$SSH_HOST_KEY" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{68}$' || SSH_HOST_KEY=""
fi

info "requesting certificate from $URL"
HTTP_CODE=$(curl -sS -o "$WORK/response" -w '%{http_code}' --max-time 30 \
  -X POST "$URL/enroll" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/pkcs10" \
  -H "X-Bastion-Hostname: $HOSTNAME_REPORTED" \
  -H "X-Bastion-Os: $OS_REPORTED" \
  -H "X-Bastion-Ssh-Host-Key: $SSH_HOST_KEY" \
  --data-binary "@$WORK/client.csr") || die "could not reach $URL"
[ "$HTTP_CODE" = "200" ] || die "enrollment failed (HTTP $HTTP_CODE): $(head -c 300 "$WORK/response")"

head -n1 "$WORK/response" | grep -qx 'BASTION-ENROLL v1' || die "unexpected response format"
field() { sed -n "s/^$1=//p" "$WORK/response" | head -n1; }
SERVER_ID=$(field server_id)
RECEIVER_HOST=$(field receiver_host)
RECEIVER_PORT=$(field receiver_port)
echo "$SERVER_ID" | grep -Eq '^[0-9a-f-]{36}$' || die "invalid server_id in response"
echo "$RECEIVER_HOST" | grep -Eq '^[A-Za-z0-9.-]{1,253}$' || die "invalid receiver_host in response"
echo "$RECEIVER_PORT" | grep -Eq '^[0-9]{1,5}$' || die "invalid receiver_port in response"

# First certificate block = this server, second = the CA.
awk '/-----BEGIN CERTIFICATE-----/{n++} n==1' "$WORK/response" \
  | sed '/-----END CERTIFICATE-----/q' > "$WORK/client.pem"
awk '/-----BEGIN CERTIFICATE-----/{n++} n==2' "$WORK/response" \
  | sed '/-----END CERTIFICATE-----/q' > "$WORK/ca.pem"

GOT_CA=$(openssl x509 -in "$WORK/ca.pem" -outform DER | sha256sum | cut -d' ' -f1)
[ "$GOT_CA" = "$CA_SHA256" ] || die "CA fingerprint mismatch (expected $CA_SHA256, got $GOT_CA)"
openssl verify -CAfile "$WORK/ca.pem" "$WORK/client.pem" >/dev/null \
  || die "issued certificate does not verify against the CA"
KEY_PUB=$(openssl pkey -in "$WORK/client.key" -pubout | sha256sum)
CERT_PUB=$(openssl x509 -in "$WORK/client.pem" -noout -pubkey | sha256sum)
[ "$KEY_PUB" = "$CERT_PUB" ] || die "issued certificate does not match the local key"

install -m 0644 "$WORK/ca.pem" "$CONF_DIR/ca.pem"
install -m 0644 "$WORK/client.pem" "$CONF_DIR/client.pem"
install -m 0600 "$WORK/client.key" "$CONF_DIR/client.key"
# Ubuntu's rsyslog drops privileges to the 'syslog' user; let it read the key.
if getent group syslog >/dev/null 2>&1; then
  chgrp syslog "$CONF_DIR" "$CONF_DIR/client.key"
  chmod 0640 "$CONF_DIR/client.key"
fi
printf 'server_id=%s\nreceiver=%s:%s\n' "$SERVER_ID" "$RECEIVER_HOST" "$RECEIVER_PORT" \
  > "$CONF_DIR/enrollment.conf"

# --- rsyslog forwarding ---------------------------------------------------------------
IMFILE_LOAD='module(load="imfile")'
if grep -Rqs 'load="imfile"' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null \
  && ! grep -qs 'load="imfile"' "$RSYSLOG_CONF"; then
  IMFILE_LOAD='# imfile is already loaded elsewhere'
fi
OMRELP_LOAD='module(load="omrelp")'
if grep -Rqs 'load="omrelp"' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null \
  && ! grep -qs 'load="omrelp"' "$RSYSLOG_CONF"; then
  OMRELP_LOAD='# omrelp is already loaded elsewhere'
fi

# RELP, not plain TCP: Bastion acknowledges each line once it is stored, and
# rsyslog keeps every unacknowledged line in its disk-assisted queue and sends
# it again. Plain TCP syslog silently loses what is in flight when a connection
# breaks (24% of a burst across a receiver restart in the 2026-12-06 stress test).
umask 022
cat > "$RSYSLOG_CONF" <<EOF
# Managed by Bastion (server $SERVER_ID). Remove with: sh enroll.sh --uninstall
$IMFILE_LOAD
$OMRELP_LOAD
input(type="imfile" File="/var/log/apt/history.log" Tag="apt-history" Facility="local6" Severity="info")
input(type="imfile" File="/var/log/dpkg.log" Tag="dpkg" Facility="local6" Severity="info")

if prifilt("auth,authpriv.*;cron.*;daemon.*;kern.*;syslog.*;local6.*;user.notice") then {
  action(type="omrelp" target="$RECEIVER_HOST" port="$RECEIVER_PORT"
         tls="on" tls.authMode="name" tls.permittedPeer=["$RECEIVER_HOST"]
         tls.caCert="$CONF_DIR/ca.pem"
         tls.myCert="$CONF_DIR/client.pem"
         tls.myPrivKey="$CONF_DIR/client.key"
         template="RSYSLOG_SyslogProtocol23Format"
         queue.type="LinkedList" queue.filename="bastion_fwd" queue.maxDiskSpace="1g"
         queue.saveOnShutdown="on" action.resumeRetryCount="-1")
}
EOF

rsyslogd -N1 -f /etc/rsyslog.conf >/dev/null 2>&1 || die "rsyslog rejected the generated config ($RSYSLOG_CONF)"

# --- heartbeat (lets Bastion tell a quiet server from a silenced one) -----------------
# It also reports log lines journald could not hand to rsyslog (its socket overflows
# under a burst, and journald's own "missed N messages" notice is often lost too).
# The window is 15 min, three heartbeats, so one lost heartbeat loses no count.
# Read-only: it only reads journald's own messages. Runs as root (journal access).
cat > "$CONF_DIR/heartbeat.sh" <<'EOF'
#!/bin/sh
# Managed by Bastion. Says "alive" plus lines journald dropped in the last 15 minutes.
missed=$(journalctl -q -o cat -u systemd-journald --since "-15min" 2>/dev/null \
  | sed -n 's/^Forwarding to syslog missed \([0-9]\{1,9\}\) messages\.$/\1/p' \
  | awk '{ s += $1 } END { print s + 0 }')
exec /usr/bin/logger -p daemon.info -t bastion-heartbeat "alive syslog_missed=${missed:-0} window_min=15"
EOF
chmod 0755 "$CONF_DIR/heartbeat.sh"
cat > "$TIMER_DIR/bastion-heartbeat.service" <<EOF
[Unit]
Description=Bastion log forwarding heartbeat

[Service]
Type=oneshot
ExecStart=$CONF_DIR/heartbeat.sh
EOF
cat > "$TIMER_DIR/bastion-heartbeat.timer" <<'EOF'
[Unit]
Description=Bastion log forwarding heartbeat every 5 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
EOF

# --- optional auditd --------------------------------------------------------------------
if [ "$WITH_AUDITD" -eq 1 ]; then
  cat > "$AUDIT_RULES" <<'EOF'
# Managed by Bastion
-w /etc/passwd -p wa -k bastion_identity
-w /etc/shadow -p wa -k bastion_identity
-w /etc/group -p wa -k bastion_identity
-w /etc/sudoers -p wa -k bastion_sudoers
-w /etc/sudoers.d/ -p wa -k bastion_sudoers
-w /root/.ssh/ -p wa -k bastion_ssh_keys
-w /etc/ssh/sshd_config -p wa -k bastion_sshd_config
-w /etc/systemd/system/ -p wa -k bastion_persistence
-w /etc/cron.d/ -p wa -k bastion_persistence
-w /var/spool/cron/ -p wa -k bastion_persistence
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k bastion_exec
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k bastion_exec_root
-a always,exit -F arch=b64 -S truncate,ftruncate,unlink,unlinkat,rename,renameat -F dir=/var/log -F auid>=1000 -F auid!=unset -k bastion_log_tamper
EOF
  for f in /etc/audit/plugins.d/syslog.conf /etc/audisp/plugins.d/syslog.conf; do
    [ -f "$f" ] && sed -i 's/^active *=.*/active = yes/' "$f"
  done
fi

if have_systemd; then
  systemctl daemon-reload
  systemctl enable --now bastion-heartbeat.timer >/dev/null
  if [ "$WITH_AUDITD" -eq 1 ]; then augenrules --load >/dev/null || true; systemctl restart auditd || true; fi
  systemctl restart rsyslog
  logger -p daemon.info -t bastion-heartbeat "enrolled"
else
  info "systemd is not running here: restart rsyslog yourself to start forwarding"
fi

info "enrolled as server $SERVER_ID, forwarding to $RECEIVER_HOST:$RECEIVER_PORT"
