#!/usr/bin/env bash
# Record real syslog fixtures from disposable Debian/Ubuntu containers.
#
#   DOCKER="sudo docker" scripts/record-fixtures.sh [image ...]
#
# Each target container runs rsyslog (writing RFC 5424, the format the
# enrollment config forwards), sshd, cron and sudo, then plays a fixed set of
# scenarios: logins and failures over SSH from a second "attacker" container,
# sudo/su success and failure, account and group changes, cron, apt/dpkg.
# The capture is anonymised and split per log source by
# scripts/fixtures_anonymize.py into fixtures/linux/<distro>/.
#
# Everything here is made-up test data in throwaway containers: no real
# customer or personal data. systemd, kernel/ufw and auditd can't run in an
# unprivileged container; those fixtures are hand-written (fixtures/linux/synthetic).
set -euo pipefail

DOCKER=${DOCKER:-docker}
IMAGES=${*:-"debian:12 debian:13 ubuntu:22.04 ubuntu:24.04"}
NET=bastion-fixtures
OUT=${OUT:-fixtures/linux}
RAW=$(mktemp -d)
trap 'rm -rf "$RAW"; $DOCKER rm -f bastion-fx-attacker >/dev/null 2>&1 || true' EXIT

$DOCKER network inspect "$NET" >/dev/null 2>&1 || $DOCKER network create "$NET" >/dev/null
$DOCKER rm -f bastion-fx-attacker >/dev/null 2>&1 || true
$DOCKER run -d --name bastion-fx-attacker --network "$NET" --hostname attacker debian:12 sleep infinity >/dev/null
$DOCKER exec bastion-fx-attacker bash -ec '
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sshpass openssh-client >/dev/null
  ssh-keygen -q -t ed25519 -N "" -f /root/alice_key -C fixture-key'
PUBKEY=$($DOCKER exec bastion-fx-attacker cat /root/alice_key.pub)

for image in $IMAGES; do
  distro=$(echo "$image" | tr ':' '-')
  host="srv-$distro"
  name="bastion-fx-$distro"
  echo "=== $image -> $OUT/$distro"
  $DOCKER rm -f "$name" >/dev/null 2>&1 || true
  $DOCKER run -d --name "$name" --network "$NET" --hostname "$host" "$image" sleep infinity >/dev/null

  $DOCKER exec -e PUBKEY="$PUBKEY" "$name" bash -ec '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq rsyslog openssh-server sudo cron >/dev/null
    sed -i "/imklog/s/^/#/" /etc/rsyslog.conf
    cat > /etc/rsyslog.d/00-capture.conf <<EOF
module(load="imfile")
input(type="imfile" File="/var/log/apt/history.log" Tag="apt-history" Facility="local6" Severity="info")
input(type="imfile" File="/var/log/dpkg.log" Tag="dpkg" Facility="local6" Severity="info")
*.* action(type="omfile" file="/var/log/capture.log" template="RSYSLOG_SyslogProtocol23Format")
EOF
    : > /var/log/apt/history.log; : > /var/log/dpkg.log
    rsyslogd
    mkdir -p /run/sshd && /usr/sbin/sshd
    cron
    sleep 1

    # accounts and groups
    useradd -m -s /bin/bash alice && echo "alice:Alice-Fixture-1" | chpasswd
    useradd -m -s /bin/bash bob && echo "bob:Bob-Fixture-1" | chpasswd
    usermod -aG sudo alice
    groupadd deploy && gpasswd -a bob deploy
    useradd -m mallory && usermod -L mallory && userdel -r mallory 2>/dev/null
    install -d -m 700 -o alice -g alice /home/alice/.ssh
    echo "$PUBKEY" > /home/alice/.ssh/authorized_keys
    chown alice:alice /home/alice/.ssh/authorized_keys

    # sudo: success, wrong password, not in sudoers, reading a sensitive file
    su alice -c "echo Alice-Fixture-1 | sudo -S -k true" 2>/dev/null
    su alice -c "echo wrong-password | sudo -S -k true" 2>/dev/null || true
    su bob -c "echo Bob-Fixture-1 | sudo -S -k id" 2>/dev/null || true
    su alice -c "echo Alice-Fixture-1 | sudo -S -k cat /etc/shadow" >/dev/null 2>&1

    # su: from root, then bob with a wrong and a right password (needs a tty)
    su alice -c true
    su bob -c "printf \"wrong\n\" | timeout 15 script -qec \"su - alice -c true\" /dev/null" >/dev/null 2>&1 || true
    su bob -c "printf \"Alice-Fixture-1\n\" | timeout 15 script -qec \"su - alice -c true\" /dev/null" >/dev/null 2>&1 || true

    # cron: system job and a user crontab change
    echo "* * * * * root /bin/true" > /etc/cron.d/bastion-fixture
    echo "*/5 * * * * /bin/date" | crontab -u alice -

    # packages
    apt-get install -y -qq nano >/dev/null && apt-get remove -y -qq nano >/dev/null
  '

  # SSH from the attacker: spray, invalid users, then real logins.
  $DOCKER exec -e T="$host" bastion-fx-attacker bash -c '
    O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
    for u in root admin oracle test alice; do
      sshpass -p wrong-password ssh $O -o PreferredAuthentications=password -o PubkeyAuthentication=no "$u@$T" true 2>/dev/null
    done
    sshpass -p Alice-Fixture-1 ssh $O -o PreferredAuthentications=password -o PubkeyAuthentication=no "alice@$T" true
    ssh $O -i /root/alice_key -o PreferredAuthentications=publickey "alice@$T" true
    true'

  echo "    waiting for a cron run"
  $DOCKER exec "$name" bash -c 'for i in $(seq 1 80); do grep -q "CMD (/bin/true)" /var/log/capture.log && exit 0; sleep 1; done; echo "no cron run seen" >&2'
  sleep 2
  $DOCKER exec "$name" cat /var/log/capture.log > "$RAW/$distro.log"
  ips=$($DOCKER inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}' "$name" bastion-fx-attacker | tr '\n' ' ')
  echo "$ips" > "$RAW/$distro.ips"
  $DOCKER rm -f "$name" >/dev/null
done

for f in "$RAW"/*.log; do
  distro=$(basename "$f" .log)
  (cd backend && PYTHONPATH=. uv run python ../scripts/fixtures_anonymize.py "$f" "../$OUT/$distro" \
    --ips "$(cat "$RAW/$distro.ips")" --image "$distro")
done
echo "done: $OUT"
