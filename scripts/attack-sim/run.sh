#!/usr/bin/env bash
# Live attack simulation against the running compose stack.
#
# Every scenario in scenarios.tsv gets its own disposable target container(s), enrolled
# into a throwaway tenant exactly like a customer server (enroll.sh, RELP over mTLS),
# and its own attacker container with a fixed address. The attack runs for real (SSH
# guessing, sudo abuse, persistence, log tampering ...). After the settle time the
# server is revoked and its containers removed. At the end the alerts Bastion raised
# are compared with the expectations by check.py.
#
#   DOCKER="sudo docker" scripts/attack-sim/run.sh [ID ...]     (default: all scenarios)
#
# Env: PARALLEL (6), OUT (report dir), KEEP=1 keeps the tenant (default: it stays anyway,
# servers are revoked). Needs the stack from scripts/test-enrollment-e2e.sh (PUBLIC_URL
# and RECEIVER_HOST set). Never points at a real server; never approves an action.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)   # run from the checkout that has deploy/.env
DOCKER=${DOCKER:-docker}
COMPOSE="$DOCKER compose -f deploy/docker-compose.yml"
NET=${NETWORK:-deploy_default}
EXT_NET=asim-ext0 EXT_PREFIX=172.30.77   # A08; K3 switches to asim-ext1
NET_PREFIX=$($DOCKER network inspect "$NET" -f '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-3)
DIST_PREFIX=$NET_PREFIX
PARALLEL=${PARALLEL:-6}
RUN=$(date -u +%Y%m%d%H%M%S)
TENANT=asim-$RUN
OUT=${OUT:-/tmp/asim-$RUN}
mkdir -p "$OUT"
source "$HERE/scenarios.sh"

cli() { $COMPOSE exec -T api python -m app.cli "$@"; }
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }

# Targets must resolve the receiver's TLS name on the compose network. Recreating the
# receiver container drops a hand-added alias, and then every scenario fails silently.
RECEIVER_NAME=$($COMPOSE exec -T receiver printenv RECEIVER_HOST | tr -d '\r')
if ! $DOCKER run --rm --network "$NET" --entrypoint getent asim-target:debian hosts "$RECEIVER_NAME" >/dev/null; then
  echo "targets cannot resolve $RECEIVER_NAME on $NET; add it as an alias of the receiver:" >&2
  echo "  docker network disconnect $NET deploy-receiver-1 && docker network connect --alias receiver --alias $RECEIVER_NAME $NET deploy-receiver-1" >&2
  exit 1
fi

# "Other" networks for new-source logins. R04 history is per user across the whole
# tenant, so each scenario that needs a never-seen network gets its own.
for i in 0 1; do
  $DOCKER network inspect "asim-ext$i" >/dev/null 2>&1 \
    || $DOCKER network create --subnet "172.30.$((77 + i)).0/24" "asim-ext$i" >/dev/null
done
$DOCKER ps -aq --filter label=asim=1 | xargs -r $DOCKER rm -f >/dev/null

setup_target() {   # accounts, sshd and keys, before enrollment (not forwarded, so no alerts)
  local c=$1 a=$2
  on "$c" '
    set -e
    for u in alice bob carol dave erin; do useradd -m -s /bin/bash "$u"; echo "$u:Pw-$u-1" | chpasswd; done
    usermod -aG sudo alice
    echo "dave ALL=(root) /usr/bin/id" > /etc/sudoers.d/dave && chmod 440 /etc/sudoers.d/dave
    echo "root:Pw-root-1" | chpasswd
    usermod -s /bin/bash www-data && echo "www-data:Pw-www-data-1" | chpasswd
    mkdir -p /etc/ssh/sshd_config.d
    printf "PasswordAuthentication yes\nPermitRootLogin yes\nMaxAuthTries 10\nMaxStartups 200:30:300\n" > /etc/ssh/sshd_config.d/00-sim.conf
    systemctl restart ssh 2>/dev/null || systemctl restart sshd
    for u in alice carol; do install -d -o "$u" -g "$u" -m 700 "/home/$u/.ssh"; done'
  local k1 k2; k1=$($DOCKER exec "$a" cat /root/k1.pub); k2=$($DOCKER exec "$a" cat /root/k2.pub)
  on "$c" "printf '%s\n%s\n' '$k1' '$k2' > /home/alice/.ssh/authorized_keys; echo '$k1' > /home/carol/.ssh/authorized_keys
           chown alice: /home/alice/.ssh/authorized_keys; chown carol: /home/carol/.ssh/authorized_keys"
}

start_target() {   # name image silence -> container running, set up and enrolled
  local name=$1 image=$2 silence=$3 c=asim-$1
  $DOCKER run -d --name "$c" --hostname "$name" --label asim=1 --network "$NET" \
    --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
    --tmpfs /run --tmpfs /run/lock --cgroupns private \
    --entrypoint sh "asim-target:$image" -c 'mount -o remount,rw /sys/fs/cgroup && exec /sbin/init' >/dev/null
  local i; for i in $(seq 30); do on "$c" 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' && break; sleep 1; done
  setup_target "$c" "$A"
  cli server add --tenant "$TENANT" --name "$name" --silence-threshold "$silence" >/dev/null
  local cmd; cmd=$(cli server enroll --tenant "$TENANT" --name "$name" | grep '^f=\$(mktemp)')
  on "$c" "$cmd" >/dev/null 2>&1 || { log "$name: enrollment failed"; return 1; }
  for i in $(seq 30); do
    [ "$(cli server list --tenant "$TENANT" | awk -v n="$name" '$1==n {print $2}')" = active ] && return 0
    sleep 2
  done
  log "$name: not active after enrollment"; return 1
}

addr() { $DOCKER inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$1"; }

run_one() {   # one scenario, in a subshell
  local id=$1 servers=$2 image=$3 silence=$4 settle=$5 n=$6
  local name; name=$(echo "$id" | tr 'A-Z' 'a-z')
  N=$n A=asim-$name-atk AIP=$NET_PREFIX.$((120 + n)) EXTRA=()
  $DOCKER run -d --name "$A" --label asim=1 --network "$NET" --ip "$AIP" asim-attacker >/dev/null
  local extra=$(( servers - 1 ))
  start_target "$name" "$image" "$silence" || return 1
  T=asim-$name TIP=$(addr "asim-$name")
  if (( extra >= 1 )); then start_target "$name-b" "$image" "$silence" || return 1; T2=asim-$name-b TIP2=$(addr "$T2"); fi
  if (( extra >= 2 )); then start_target "$name-c" "$image" "$silence" || return 1; T3=asim-$name-c TIP3=$(addr "$T3"); fi
  sleep 5
  echo "$id	$AIP	$(date -u +%FT%TZ)" >> "$OUT/attackers.tsv"
  log "$id: attack ($AIP -> $TIP)"
  "scn_$id" > "$OUT/$id.log" 2>&1 || log "$id: attack script exited non-zero (see $OUT/$id.log)"
  log "$id: done, settling ${settle}s"
  sleep "$settle"
  local s; for s in "$name" "$name-b" "$name-c"; do
    $DOCKER inspect "asim-$s" >/dev/null 2>&1 || continue
    cli server revoke --tenant "$TENANT" --name "$s" --reason "attack simulation finished" >/dev/null
    $DOCKER rm -f "asim-$s" >/dev/null
  done
  $DOCKER rm -f "$A" "${EXTRA[@]}" >/dev/null 2>&1
  log "$id: cleaned up"
}

cli tenant create --name "Attack simulation $RUN" --slug "$TENANT" >/dev/null
log "tenant $TENANT, report in $OUT"
n=0
while IFS=$'\t' read -r id servers image silence expect want forbid settle technique title; do
  [[ -z "$id" || "$id" == \#* ]] && continue
  n=$((n + 1))
  if (( $# > 0 )) && [[ " $* " != *" $id "* ]]; then continue; fi
  while (( $(jobs -rp | wc -l) >= PARALLEL )); do wait -n; done
  ( run_one "$id" "$servers" "$image" "$silence" "$settle" "$n" ) < /dev/null &
  sleep 3
done < "$HERE/scenarios.tsv"
wait
log "all scenarios done; waiting 90s for the last detection and grouping runs"
sleep 90

q() { $DOCKER exec -i deploy-db-1 sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA -F "	" -v slug="$1"' _ "$TENANT"; }
q > "$OUT/alerts.tsv" <<'SQL'
SELECT coalesce(s.name, '-'), a.rule_id, a.severity, replace(a.title, E'\t', ' '),
       coalesce(a.incident_id::text, '-'), a.entities::text, a.first_seen, a.last_seen
FROM alerts a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN servers s ON s.id = a.server_id
WHERE t.slug = :'slug' ORDER BY a.id;
SQL
q > "$OUT/proposals.tsv" <<'SQL'
SELECT s.name, p.action, p.params::text, p.status
FROM action_proposals p JOIN tenants t ON t.id = p.tenant_id JOIN servers s ON s.id = p.server_id
WHERE t.slug = :'slug' ORDER BY p.created_at;
SQL
python3 "$HERE/check.py" "$HERE/scenarios.tsv" "$OUT" "$@" | tee "$OUT/report.md"
